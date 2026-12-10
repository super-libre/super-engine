// SPDX-License-Identifier: GPL-3.0-only
//! Windows lifecycle for subprocess backends: the backend runs as a plain
//! child process in a job object of its own.
//!
//! **Not a sandbox.** Linux runs a backend as a `systemd --user` unit with no
//! network and a read-only system, and macOS under `sandbox-exec`. On
//! Windows the backend runs with the daemon's own rights; an `AppContainer`
//! or a restricted token would be the counterpart, and neither is done yet.
//! The job only ties the backend's life to the daemon's:
//! `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` kills it when the daemon's handle to
//! the job closes, which happens however the daemon exits, so no backend is
//! left behind for a later daemon to sweep.
//!
//! | job | Windows |
//! |---|---|
//! | confinement | none |
//! | teardown | terminate the job |
//! | logs | a log file the child's stdio is pointed at |
//! | orphan sweep | nothing to sweep: the job dies with the daemon |
//!
//! The backend serves its HTTP on the named pipe its socket path names
//! ([`pipe_name`](super_engine_protocol::runtime::pipe_name)), which
//! `<PREFIX>_BACKEND_SOCKET` carries, and the daemon talks to the pipe only
//! when a process in the backend's job serves it.

use std::path::PathBuf;

use anyhow::{Context, Result};
use log::{info, warn};

use super::{Sandbox, backend_env};
use crate::win::job::KillOnCloseJob;

/// How long a backend gets to exit once its job is terminated before the
/// daemon stops waiting for it.
const KILL_GRACE: std::time::Duration = std::time::Duration::from_secs(3);

/// Lines of backend log kept for a diagnostic. Matches the `journalctl -n 30`
/// the Linux side asks for.
const LOG_TAIL_LINES: usize = 30;

/// `CREATE_NO_WINDOW`: no console window for the backend.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// A running backend and the job that holds it.
pub(super) struct Jobbed {
    /// Instance name, used in log lines and to derive the sibling file paths.
    label: String,
    /// The backend's process. `None` once it has been stopped.
    child: Option<tokio::process::Child>,
    job: KillOnCloseJob,
    /// Where the child's stdout and stderr are pointed.
    log_path: PathBuf,
    /// The backend's private scratch folder (its `%TEMP%`).
    tmp_dir: PathBuf,
}

/// Start the backend in a job of its own, its output in `<label>.log` beside
/// its socket path.
pub(super) async fn spawn_sandboxed(s: &Sandbox<'_>) -> Result<Jobbed> {
    let label = s.instance;

    let tmp_dir = s.socket_dir.join(format!("{label}.tmp"));
    let _ = tokio::fs::remove_dir_all(&tmp_dir).await;
    tokio::fs::create_dir_all(&tmp_dir)
        .await
        .with_context(|| format!("create backend scratch folder {}", tmp_dir.display()))?;

    let log_path = s.socket_dir.join(format!("{label}.log"));
    let log = std::fs::File::create(&log_path)
        .with_context(|| format!("create backend log {}", log_path.display()))?;
    let log_err = log
        .try_clone()
        .context("duplicate the backend log handle for stderr")?;

    let job = KillOnCloseJob::new().context("create the backend's job object")?;

    let mut cmd = tokio::process::Command::new(s.binary);
    cmd.envs(backend_env(s.product, s.socket, s.backend_dir, s.cache_dir))
        .env("TMP", &tmp_dir)
        .env("TEMP", &tmp_dir)
        .current_dir(s.backend_dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(log_err))
        .creation_flags(CREATE_NO_WINDOW)
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawn backend {label} ({})", s.binary.display()))?;
    let pid = child
        .id()
        .context("backend child had no pid immediately after spawn")?;
    // From the spawn to here the backend runs outside the job: a daemon that
    // dies in that moment leaves it running. It has had no time to start a
    // process of its own, and what it starts later is in the job too.
    if let Err(e) = job.assign(pid) {
        let _ = child.start_kill();
        return Err(anyhow::anyhow!(
            "could not put backend {label} (pid {pid}) in a job object, so it could outlive \
             the daemon; it was stopped: {e}"
        ));
    }
    info!("spawned backend {label} (pid {pid}) in a job object; NOT sandboxed on Windows");
    Ok(Jobbed {
        label: label.to_string(),
        child: Some(child),
        job,
        log_path,
        tmp_dir,
    })
}

impl Jobbed {
    pub(super) fn label(&self) -> &str {
        &self.label
    }

    pub(super) fn logs(&self) -> String {
        let Ok(contents) = std::fs::read_to_string(&self.log_path) else {
            return String::new();
        };
        let lines: Vec<&str> = contents.lines().collect();
        let tail = lines.len().saturating_sub(LOG_TAIL_LINES);
        lines[tail..].join("\n")
    }

    /// Whether process `pid` is the backend, or a process it started.
    pub(super) fn runs(&self, pid: u32) -> bool {
        self.job.contains(pid).unwrap_or_else(|e| {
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
        let Some(mut child) = self.child.take() else {
            return;
        };
        self.job.terminate();
        match tokio::time::timeout(KILL_GRACE, child.wait()).await {
            Ok(Ok(status)) => info!("backend {} exited with {status}", self.label),
            Ok(Err(e)) => warn!("waiting on backend {} failed: {e}", self.label),
            Err(_) => warn!("backend {} did not exit within {KILL_GRACE:?}", self.label),
        }
        let _ = tokio::fs::remove_dir_all(&self.tmp_dir).await;
    }
}

impl Drop for Jobbed {
    fn drop(&mut self) {
        if self.child.take().is_some() {
            self.job.terminate();
        }
        let _ = std::fs::remove_dir_all(&self.tmp_dir);
    }
}
