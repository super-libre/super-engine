// SPDX-License-Identifier: GPL-3.0-only
//! Windows sandbox lifecycle for subprocess backends: the backend runs in an
//! `AppContainer` of its own, inside a job object.
//!
//! This is the Windows counterpart to `super::systemd` and
//! `super::sandbox_exec`:
//!
//! | job | Windows |
//! |---|---|
//! | confinement | an `AppContainer` with no capabilities ([`crate::win::sandbox`]) |
//! | teardown | terminate the job |
//! | logs | a log file the child's output is handed to |
//! | orphan sweep | nothing to sweep: the job dies with the daemon |
//!
//! What the container confines, set against the Linux unit:
//!
//! - **No network**, loopback included: the container has no capabilities,
//!   as the unit has `PrivateNetwork=yes`.
//! - **Files:** the backend reads and runs its own folder, which holds its
//!   models, and reads and writes its cache folder and its scratch folder.
//!   Nothing else in the user's profile is open to it. That is stricter than
//!   Linux and macOS, whose backends may read the rest of the filesystem.
//!   System folders stay readable, as they are to every app container.
//!   Windows also gives every container a folder of its own,
//!   `%LOCALAPPDATA%\Packages\<container>\AC`, which `GetTempPath` returns
//!   inside it; it goes with the container's profile.
//! - **Its pipe:** the daemon creates it, with an ACL for this user and the
//!   container, and hands the first instance down. The backend makes the
//!   next instances of that pipe, and can make no other.
//!
//! The job ties the backend's life to the daemon's:
//! `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` kills it when the daemon's handle to
//! the job closes, which happens however the daemon exits. The backend is put
//! in the job before it runs, so nothing it starts is ever outside it.
//!
//! When any of this cannot be set up, the backend does not start, and the
//! error says which part failed.

use std::ffi::OsString;
use std::path::PathBuf;

use anyhow::{Context, Result};
use log::{info, warn};

use super::{Sandbox, backend_env};
use crate::win::job::KillOnCloseJob;
use crate::win::sandbox::{AppContainer, BackendPipe, ContainedProcess, Launch, container_name};

/// How long a backend gets to exit once its job is terminated before the
/// daemon stops waiting for it.
const KILL_GRACE: std::time::Duration = std::time::Duration::from_secs(3);

/// Lines of backend log kept for a diagnostic. Matches the `journalctl -n 30`
/// the Linux side asks for.
const LOG_TAIL_LINES: usize = 30;

/// The contract variable that carries the handle of the pipe instance the
/// daemon hands down, under each of the product's prefixes.
const PIPE_HANDLE_VAR: &str = "BACKEND_PIPE_HANDLE";

/// A running backend, its container and the job that holds it.
pub(super) struct Jobbed {
    /// Instance name, used in log lines and to derive the sibling file paths.
    label: String,
    /// The backend's process. `None` once it has been stopped.
    process: Option<ContainedProcess>,
    job: KillOnCloseJob,
    /// Where the child's stdout and stderr are pointed.
    log_path: PathBuf,
    /// The backend's private scratch folder (its `%TEMP%`).
    tmp_dir: PathBuf,
}

/// The name of the `AppContainer` the backend in `s.backend_dir` runs in.
fn container_for(s: &Sandbox<'_>) -> Result<String> {
    let dir_name = s
        .backend_dir
        .file_name()
        .and_then(|n| n.to_str())
        .context("the backend folder has no name to name its sandbox after")?;
    Ok(container_name(s.product.slug, dir_name))
}

/// Start the backend in an `AppContainer` and a job of its own, its output in
/// `<label>.log` beside its socket path.
pub(super) async fn spawn_sandboxed(s: &Sandbox<'_>) -> Result<Jobbed> {
    let label = s.instance;
    let name = container_for(s)?;
    let refused = |what: &str| format!("cannot start backend {label} in its sandbox: {what}");

    let container = AppContainer::open(&name)
        .with_context(|| refused(&format!("the AppContainer profile {name} cannot be made")))?;
    container.grant_read(s.backend_dir).with_context(|| {
        refused(&format!(
            "{} cannot be opened to it",
            s.backend_dir.display()
        ))
    })?;
    container
        .grant_write(s.cache_dir)
        .with_context(|| refused(&format!("{} cannot be opened to it", s.cache_dir.display())))?;

    container
        .grant_desktop()
        .with_context(|| refused("the window station cannot be opened to it"))?;

    let tmp_dir = s.socket_dir.join(format!("{label}.tmp"));
    let _ = tokio::fs::remove_dir_all(&tmp_dir).await;
    tokio::fs::create_dir_all(&tmp_dir)
        .await
        .with_context(|| format!("create backend scratch folder {}", tmp_dir.display()))?;
    container
        .grant_write(&tmp_dir)
        .with_context(|| refused(&format!("{} cannot be opened to it", tmp_dir.display())))?;

    let log_path = s.socket_dir.join(format!("{label}.log"));
    let log = std::fs::File::create(&log_path)
        .with_context(|| format!("create backend log {}", log_path.display()))?;

    let pipe_name = super_engine_protocol::runtime::pipe_name(s.socket);
    let pipe = BackendPipe::create(&pipe_name, &container).with_context(|| {
        refused(&format!(
            "the pipe {pipe_name} cannot be created. If another program holds it, close it"
        ))
    })?;

    let job = KillOnCloseJob::new().with_context(|| refused("its job object cannot be made"))?;

    let handle = pipe.handle_value().to_string();
    let mut env: Vec<(OsString, OsString)> =
        backend_env(s.product, s.socket, s.backend_dir, s.cache_dir)
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
    env.extend(
        std::iter::once(s.product.env_prefix)
            .chain(s.product.former_env_prefixes.iter().copied())
            .map(|prefix| {
                (
                    format!("{prefix}_{PIPE_HANDLE_VAR}").into(),
                    handle.clone().into(),
                )
            }),
    );
    env.push(("TMP".into(), tmp_dir.clone().into()));
    env.push(("TEMP".into(), tmp_dir.clone().into()));

    let process = crate::win::sandbox::start(
        &container,
        &job,
        &Launch {
            program: s.binary,
            current_dir: s.backend_dir,
            env,
            log: &log,
            pipe: &pipe,
        },
    )
    .with_context(|| refused(&format!("{} cannot be started", s.binary.display())))?;
    // The backend holds its own copy of the pipe now; this one goes.
    drop(pipe);

    info!(
        "spawned sandboxed backend {label} (pid {}) in AppContainer {}",
        process.pid(),
        container.name()
    );
    Ok(Jobbed {
        label: label.to_string(),
        process: Some(process),
        job,
        log_path,
        tmp_dir,
    })
}

/// Remove the `AppContainer` profile of the backend installed in the folder
/// named `dir_name`, when it is uninstalled.
pub(super) fn remove_sandbox(slug: &str, dir_name: &str) -> std::io::Result<()> {
    AppContainer::remove(&container_name(slug, dir_name))
}

impl Jobbed {
    pub(super) fn label(&self) -> &str {
        &self.label
    }

    /// The backend's process, while it runs. The handle held here keeps its
    /// id from being handed out again.
    pub(super) fn pid(&self) -> Option<u32> {
        self.process
            .as_ref()
            .filter(|p| p.wait(std::time::Duration::ZERO).is_none())
            .map(ContainedProcess::pid)
    }

    /// The backend's last lines of output, and its exit code when it has
    /// exited: a backend the sandbox stops before `main` writes nothing, and
    /// its code (`0xC0000135`, a DLL it cannot open, say) is then all there
    /// is to go on.
    pub(super) fn logs(&self) -> String {
        let contents = std::fs::read_to_string(&self.log_path).unwrap_or_default();
        let lines: Vec<&str> = contents.lines().collect();
        let tail = lines.len().saturating_sub(LOG_TAIL_LINES);
        let mut logs = lines[tail..].join("\n");
        if let Some(code) = self
            .process
            .as_ref()
            .and_then(|p| p.wait(std::time::Duration::ZERO))
        {
            use std::fmt::Write as _;
            let _ = write!(logs, "\nthe backend exited with code {code:#010x}");
        }
        logs
    }

    /// Whether process `pid`, which serves the backend's pipe, is the
    /// backend: a process in its job, or this daemon, which created the
    /// first instance and handed it down.
    pub(super) fn runs(&self, pid: u32) -> bool {
        pid == std::process::id()
            || self.job.contains(pid).unwrap_or_else(|e| {
                warn!(
                    "cannot tell whether pid {pid} is backend {}: {e}",
                    self.label
                );
                false
            })
    }

    /// Kill the backend and wait for it to exit. Windows has no `SIGTERM` to
    /// ask a process without a console to stop, and a backend holds nothing
    /// that needs a clean exit, so this is a kill.
    pub(super) async fn stop(&mut self) {
        let Some(process) = self.process.take() else {
            return;
        };
        self.job.terminate();
        let label = self.label.clone();
        let waited = tokio::task::spawn_blocking(move || process.wait(KILL_GRACE)).await;
        match waited {
            Ok(Some(code)) => info!("backend {label} exited with code {code}"),
            Ok(None) => warn!("backend {label} did not exit within {KILL_GRACE:?}"),
            Err(e) => warn!("waiting on backend {label} failed: {e}"),
        }
        let _ = tokio::fs::remove_dir_all(&self.tmp_dir).await;
    }
}

impl Drop for Jobbed {
    fn drop(&mut self) {
        if self.process.take().is_some() {
            self.job.terminate();
        }
        let _ = std::fs::remove_dir_all(&self.tmp_dir);
    }
}
