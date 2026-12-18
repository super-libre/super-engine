// SPDX-License-Identifier: GPL-3.0-only
//! Backends shipped as sandboxed native subprocesses (feature `subprocess`).
//!
//! [`SubprocessBackend`] spawns a backend's binary into a sandbox, waits for
//! it to answer on its pathname Unix socket (the named pipe that path names,
//! on Windows), has it load one model, and then
//! carries the product's `/v1` requests to it. What those requests are — a
//! transcription, a synthesis — is the product's. This module knows only the
//! part of the contract every product shares: `/v1/ping`, `/v1/prepare`,
//! `/v1/load`, `/v1/status`, and the secret/option headers every request
//! carries. The model's files are provisioned by the product, a prepare's
//! before the prepare and the rest before the load (see [`crate::download`]);
//! the backend itself shares no code with the daemon.
//!
//! The sandbox is the one genuinely per-platform part: a hardened
//! `systemd-run --user` transient unit on Linux (`systemd`), a `sandbox-exec`
//! profile on macOS (`sandbox_exec`), and an `AppContainer` in a job object on
//! Windows (`job`). Each exposes the same handle — spawn, label, logs, stop —
//! so everything else here is the same code on all three. Their module docs
//! set out what each confines, and where each is weaker or stricter than the
//! others. A backend whose sandbox cannot be set up does not start: there is
//! no unsandboxed fallback on any platform.
//!
//! Everything named after the product — the unit names, the environment the
//! backend reads, the directories — comes from the [`ProductSpec`] passed in.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use log::{info, warn};
use super_engine_protocol::ProductSpec;
use super_engine_protocol::models::load_progress::LoadProgress;
use super_engine_spec::manifest::Device;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;

mod websocket;
pub use websocket::BackendSocket;

#[cfg(windows)]
mod job;
#[cfg(target_os = "macos")]
mod sandbox_exec;
#[cfg(target_os = "linux")]
mod systemd;

/// The platform's handle to a running, sandboxed backend.
#[cfg(windows)]
use job::Jobbed as Supervisor;
#[cfg(target_os = "macos")]
use sandbox_exec::Sandboxed as Supervisor;
#[cfg(target_os = "linux")]
use systemd::Unit as Supervisor;

#[cfg(windows)]
use job::spawn_sandboxed;
#[cfg(target_os = "macos")]
use sandbox_exec::spawn_sandboxed;
#[cfg(target_os = "linux")]
use systemd::spawn_sandboxed;

/// A running, sandboxed subprocess backend serving one model, which it has
/// loaded once [`Self::load`] returns.
pub struct SubprocessBackend {
    /// What the sandbox was spawned from, kept so that a backend whose
    /// process has died can be spawned again exactly as it was. See
    /// [`Self::load`].
    instance: Instance,
    /// Starts the sandbox: [`Platform`], or a test's stand-in.
    spawner: Arc<dyn Spawn>,
    /// Handle to the sandbox the backend runs in. Dropping it stops the
    /// backend, which is why teardown needs no `Drop` impl of its own here.
    supervisor: Box<dyn Supervise>,
    /// The `POST /v1/load` body, fixed when the backend starts. See
    /// [`load_body`].
    load_body: serde_json::Value,
    /// Device label reported by the backend's `/v1/status` (e.g. `"cuda"`).
    device: String,
    /// The secret/option pairs injected on every `/v1` request, per the
    /// contract's request-header section. Resolved from the user's settings
    /// at spawn, and replaced in place by [`Self::set_context_headers`] when
    /// those settings change.
    ///
    /// Behind a lock rather than owned outright because the request paths
    /// hold only `&self`, and because the alternative to swapping it is
    /// reloading the model — which for a subprocess backend means tearing
    /// down the sandbox and re-provisioning the weights to change a header.
    context_headers: RwLock<Vec<(String, String)>>,
    /// This instance's hold on its name, released once the backend has
    /// stopped. Last, so a drop releases it only after the supervisor above
    /// has stopped the backend.
    claim: Option<Claim>,
}

/// The sockets a live [`SubprocessBackend`] in this process holds, one per
/// instance.
static RUNNING: LazyLock<parking_lot::Mutex<HashSet<String>>> = LazyLock::new(Default::default);

/// A hold on one instance name, for as long as the backend behind it runs.
///
/// An instance's name is its socket path and its sandbox's name, both fixed by
/// the backend and the model, so a second spawn of a running instance cannot
/// get its own: it would unlink the live backend's socket, and then either be
/// refused its sandbox name — stranding the live backend, running but
/// unreachable — or stop the live backend to take the name, after which the
/// first handle's teardown, which stops by name, stops the replacement.
/// Refusing the second spawn outright, before it touches anything, is the one
/// answer that leaves every handle speaking for the backend it started.
///
/// This is only about backends a handle in this daemon still holds. A sandbox
/// left behind with no handle — a spawn cancelled halfway, a stop that did
/// not take — is the platform spawner's to clear, and it does.
struct Claim(String);

impl Claim {
    /// Hold `instance`, or `None` when a live backend already holds it.
    fn take(instance: &str) -> Option<Self> {
        RUNNING
            .lock()
            .insert(instance.to_string())
            .then(|| Self(instance.to_string()))
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        RUNNING.lock().remove(&self.0);
    }
}

/// What [`SubprocessBackend::spawn`] starts, and the model it has it load.
pub struct Launch<'a> {
    /// The backend's install directory: `backend.toml`, the binary, and the
    /// model's files, already provisioned.
    pub backend_dir: &'a Path,
    /// The binary, relative to `backend_dir`: the manifest's `entrypoint`.
    pub entrypoint: &'a str,
    /// The model to load.
    pub model: &'a str,
    /// The model's declared `provider`, echoed on `/v1/load` (see
    /// [`load_body`]).
    pub provider: Option<&'a str>,
    /// The model's declared `supported_devices`. They decide whether the
    /// sandbox is granted the GPU.
    pub devices: &'a [Device],
    /// The resolved accelerator (`"cpu"`, `"cuda"`, `"rocm"`, `"metal"`,
    /// `"vulkan"`), or empty when none resolved, which leaves the backend to
    /// select for itself.
    pub device_pref: &'a str,
    /// The already-formed secret/option header pairs to inject on every
    /// request.
    pub context_headers: Vec<(String, String)>,
    /// Called with the backend's own report of its load each time it changes:
    /// its phase, its step, how far through the step it is. See
    /// [`LoadProgress`]. A daemon passes it on to its clients.
    pub on_load_progress: Option<&'a (dyn Fn(LoadProgress) + Send + Sync)>,
}

/// What [`SubprocessBackend::start`] starts: [`Launch`] without the load's
/// progress callback, which [`SubprocessBackend::load`] takes instead.
pub struct Start<'a> {
    /// The backend's install directory: `backend.toml` and the binary.
    pub backend_dir: &'a Path,
    /// The binary, relative to `backend_dir`: the manifest's `entrypoint`.
    pub entrypoint: &'a str,
    /// The model the backend serves. With `backend_dir`, it names the
    /// instance.
    pub model: &'a str,
    /// The model's declared `provider`, echoed on `/v1/load` (see
    /// [`load_body`]).
    pub provider: Option<&'a str>,
    /// The model's declared `supported_devices`. They decide whether the
    /// sandbox is granted the GPU.
    pub devices: &'a [Device],
    /// The resolved accelerator (`"cpu"`, `"cuda"`, `"rocm"`, `"metal"`,
    /// `"vulkan"`), or empty when none resolved, which leaves the backend to
    /// select for itself.
    pub device_pref: &'a str,
    /// The already-formed secret/option header pairs to inject on every
    /// request.
    pub context_headers: Vec<(String, String)>,
}

/// Starts the sandbox a backend instance runs in.
///
/// [`Platform`] in a daemon. A trait rather than a direct call so that a test
/// can serve a backend in-process, and kill it, with no sandbox at all.
trait Spawn: Send + Sync {
    fn spawn<'a>(&'a self, sandbox: &'a Sandbox<'a>) -> BoxFuture<'a, Result<Box<dyn Supervise>>>;
}

/// A running backend's sandbox, as this module drives it.
trait Supervise: Send + Sync {
    /// The instance's name, for log lines and error messages.
    fn label(&self) -> &str;
    /// Recent backend output, for a diagnostic.
    fn logs(&self) -> String;
    /// Stop the backend, awaiting its exit. Dropping the handle stops it too,
    /// blocking.
    fn stop(&mut self) -> BoxFuture<'_, ()>;
    /// The backend's own process while it runs, see
    /// [`SubprocessBackend::pid`].
    fn pid(&self) -> Option<u32>;
    /// Whether process `pid` may serve the backend's pipe: the backend, one
    /// it started, or the daemon, which made the first instance. Windows asks
    /// it of each connection, since another program of this user could make
    /// an instance of the pipe too; a Unix socket sits in a folder only this
    /// user can write.
    #[cfg(windows)]
    fn runs(&self, pid: u32) -> bool;
}

/// The platform's sandbox: a `systemd --user` unit on Linux, `sandbox-exec`
/// on macOS, an `AppContainer` in a job object on Windows.
struct Platform;

impl Spawn for Platform {
    fn spawn<'a>(&'a self, sandbox: &'a Sandbox<'a>) -> BoxFuture<'a, Result<Box<dyn Supervise>>> {
        Box::pin(async move {
            let supervisor: Box<dyn Supervise> = Box::new(spawn_sandboxed(sandbox).await?);
            Ok(supervisor)
        })
    }
}

impl Supervise for Supervisor {
    fn label(&self) -> &str {
        Supervisor::label(self)
    }

    fn logs(&self) -> String {
        Supervisor::logs(self)
    }

    fn stop(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(Supervisor::stop(self))
    }

    fn pid(&self) -> Option<u32> {
        Supervisor::pid(self)
    }

    #[cfg(windows)]
    fn runs(&self, pid: u32) -> bool {
        Supervisor::runs(self, pid)
    }
}

/// Everything a platform spawner needs to start one backend instance.
struct Sandbox<'a> {
    product: &'a ProductSpec,
    /// Names the instance: its socket, its sandbox, its sibling files. See
    /// [`instance_key`].
    instance: &'a str,
    binary: &'a Path,
    backend_dir: &'a Path,
    /// Writable: the backend binds its socket here.
    socket_dir: &'a Path,
    /// Writable and durable: see [`backend_cache_dir`].
    cache_dir: &'a Path,
    socket: &'a Path,
    /// Unread on macOS, where there are no GPU device nodes to withhold (see
    /// `sandbox_exec::spawn_sandboxed`), and on Windows, where the container
    /// is granted nothing per device: what a GPU runtime needs there is yet
    /// to be tried on GPU hardware.
    #[cfg_attr(any(target_os = "macos", windows), allow(dead_code))]
    devices: &'a [Device],
}

/// A [`Sandbox`], owned: what [`SubprocessBackend::start`] spawned, for as
/// long as the backend runs.
struct Instance {
    product: &'static ProductSpec,
    /// See [`instance_key`].
    key: String,
    binary: PathBuf,
    backend_dir: PathBuf,
    socket_dir: PathBuf,
    cache_dir: PathBuf,
    socket: PathBuf,
    devices: Vec<Device>,
}

impl Instance {
    fn sandbox(&self) -> Sandbox<'_> {
        Sandbox {
            product: self.product,
            instance: &self.key,
            binary: &self.binary,
            backend_dir: &self.backend_dir,
            socket_dir: &self.socket_dir,
            cache_dir: &self.cache_dir,
            socket: &self.socket,
            devices: &self.devices,
        }
    }
}

impl SubprocessBackend {
    /// Spawn the sandboxed backend and have it load `launch.model`: a
    /// [`start`](Self::start) and then a [`load`](Self::load).
    ///
    /// The model's files must already be on disk under `launch.backend_dir`.
    ///
    /// # Errors
    /// As [`start`](Self::start) and [`load`](Self::load).
    pub async fn spawn(product: &'static ProductSpec, launch: Launch<'_>) -> Result<Self> {
        let Launch {
            backend_dir,
            entrypoint,
            model,
            provider,
            devices,
            device_pref,
            context_headers,
            on_load_progress,
        } = launch;
        let mut backend = Self::start(
            product,
            Start {
                backend_dir,
                entrypoint,
                model,
                provider,
                devices,
                device_pref,
                context_headers,
            },
        )
        .await?;
        backend.load(on_load_progress).await?;
        Ok(backend)
    }

    /// Spawn the sandboxed backend and wait for it to answer, without loading
    /// anything yet.
    ///
    /// The backend needs only its binary to start, so a product can start it
    /// while the model's files are still downloading, and [`load`](Self::load)
    /// once they are on disk.
    ///
    /// # Errors
    /// Returns an error if this instance — this backend serving this model —
    /// is already started in this daemon, if the socket or cache directory
    /// cannot be made, the binary is missing, the sandbox refuses to start, or
    /// the backend does not answer within 30 seconds.
    pub async fn start(product: &'static ProductSpec, start: Start<'_>) -> Result<Self> {
        Self::start_with(product, start, Arc::new(Platform)).await
    }

    /// [`start`](Self::start), with the sandbox started by `spawner`.
    async fn start_with(
        product: &'static ProductSpec,
        start: Start<'_>,
        spawner: Arc<dyn Spawn>,
    ) -> Result<Self> {
        let Start {
            backend_dir,
            entrypoint,
            model,
            provider,
            devices,
            device_pref,
            context_headers,
        } = start;

        // Socket under the runtime dir (pathname socket — survives
        // PrivateNetwork). Routed through the validated helper so it gets the
        // same traversal/prefix/length guards as the daemon's own sockets,
        // instead of a raw `$XDG_RUNTIME_DIR` join.
        //
        // Keyed by backend directory *and* model, not by model alone: a
        // daemon may run two backend instances at once, and two backends may
        // legitimately serve the same model name. Keyed by model alone, the
        // second spawn would unlink the live instance's socket and either
        // teardown would take out the other's.
        let socket_dir = super_engine_protocol::runtime::secure_runtime_path(product, "backends");
        std::fs::create_dir_all(&socket_dir)?;
        // Canonicalize now that the directory exists. The runtime dir is
        // reached through a symlink on macOS (`/var` -> `/private/var`), and
        // the eight bytes that adds are eight bytes of the `sun_path` budget
        // below — budgeting against the pre-canonical spelling would mint a
        // name the kernel then refuses to bind. On Windows the resolved path
        // is spelled `\\?\C:\...`, which C code a backend links may not
        // open, so it is handed over plain.
        let socket_dir = std::fs::canonicalize(&socket_dir)
            .map_or(socket_dir, super_engine_protocol::runtime::plain_path);

        let instance = instance_key(backend_dir, model, max_instance_key(&socket_dir)?);
        let socket = socket_dir.join(format!("{instance}.sock"));
        // Before anything is touched: the socket and the sandbox name are the
        // running instance's until it is released. "Loading or loaded",
        // because a second request for a model whose first load is still in
        // flight lands here too, and the answer then is to wait.
        //
        // Held by the socket's path, not the instance key alone: the socket is
        // under this product's runtime directory, so two products in one
        // process whose backends share an id and a model hold two claims, as
        // they hold two sockets and two sandboxes.
        let claim = Claim::take(&socket.to_string_lossy()).with_context(|| {
            format!(
                "{model} is already loading or loaded as {instance}. Wait for it, or unload it \
                 before loading it again."
            )
        })?;

        let binary = crate::backends::entrypoint_path(backend_dir, entrypoint);
        anyhow::ensure!(
            binary.exists(),
            "backend binary not found: {}",
            binary.display()
        );

        // The one writable, durable path the sandbox grants. Created here
        // rather than by the backend: the sandbox's grant needs the directory
        // to exist when it spawns.
        let cache_dir = backend_cache_dir(product, backend_dir)?;
        std::fs::create_dir_all(&cache_dir)
            .with_context(|| format!("creating backend cache dir {}", cache_dir.display()))?;
        // The NVIDIA driver creates its own cache directory, but only where it
        // is allowed to: created here so it is in place before the backend
        // starts, exactly as the parent above is.
        std::fs::create_dir_all(cache_dir.join(NV_CACHE_DIR))
            .with_context(|| format!("creating driver cache dir under {}", cache_dir.display()))?;
        // Resolved for the same reason as the socket directory: macOS matches
        // a sandbox profile's paths against the resolved path, and a cache
        // under `/var/folders` is really under `/private/var/folders`.
        let cache_dir = std::fs::canonicalize(&cache_dir)
            .map_or(cache_dir, super_engine_protocol::runtime::plain_path);

        let instance = Instance {
            product,
            key: instance,
            binary,
            backend_dir: backend_dir.to_path_buf(),
            socket_dir,
            cache_dir,
            socket,
            devices: devices.to_vec(),
        };
        let supervisor = spawner.spawn(&instance.sandbox()).await?;

        let backend = Self {
            instance,
            spawner,
            supervisor,
            load_body: load_body(model, provider, device_pref),
            device: "unknown".to_string(),
            context_headers: RwLock::new(context_headers),
            claim: Some(claim),
        };

        backend.wait_for_ping(START_TIMEOUT).await?;
        Ok(backend)
    }

    /// Have the backend build what its first load needs, from the files
    /// already on disk, while the product downloads the rest.
    ///
    /// Only for a model that declares
    /// [`prepare_files`](super_engine_spec::manifest::ModelEntry::prepare_files),
    /// once those files are on disk. The body is the load's. The backend
    /// answers at once and prepares in the background, and [`load`](Self::load)
    /// carries on from wherever the prepare got to, so nothing here waits for
    /// the prepare to finish.
    ///
    /// Best effort, so it does not fail. A backend that refuses, does not
    /// answer, or cannot be reached is logged, and its load does the whole
    /// setup itself, as it would have with no prepare.
    pub async fn prepare(&self) {
        let label = self.label();
        let body = self.load_body.to_string().into_bytes();
        let answer = tokio::time::timeout(
            PREPARE_TIMEOUT,
            self.request("POST", "/v1/prepare", &json_headers(), body),
        )
        .await;
        match answer {
            Ok(Ok((202 | 200, _))) => info!("backend {label} is preparing its first load"),
            Ok(Ok((status, resp))) => warn!(
                "backend {label} answered {status} to the prepare, so its load will do the whole \
                 setup: {}",
                String::from_utf8_lossy(&resp)
            ),
            Ok(Err(e)) => warn!(
                "could not ask backend {label} to prepare, so its load will do the whole setup: \
                 {e:#}"
            ),
            Err(_) => warn!(
                "backend {label} did not answer the prepare within {} seconds, so its load will \
                 do the whole setup",
                PREPARE_TIMEOUT.as_secs()
            ),
        }
    }

    /// Start the backend again if its process has died since it started.
    ///
    /// A product may spend minutes downloading weights between the start and
    /// the load, with the backend preparing all the while, and a driver fault
    /// in that prepare takes the process with it. Nothing reports that until
    /// the load, so the load asks first. The kernel cache the backend was
    /// writing is in its cache directory, which outlives the process, so the
    /// restart costs the start and whatever the prepare had not yet written.
    async fn restart_if_gone(&mut self) -> Result<()> {
        if self.is_alive().await {
            return Ok(());
        }
        warn!(
            "backend {} stopped answering before its load; starting it again. Its recent \
             output:\n{}",
            self.label(),
            self.logs()
        );
        // Before the new one is spawned: the two share a name, so the old
        // handle's teardown, which stops by name, would otherwise stop its
        // replacement.
        self.supervisor.stop().await;
        self.supervisor = self.spawner.spawn(&self.instance.sandbox()).await?;
        self.wait_for_ping(START_TIMEOUT).await
    }

    /// Whether the backend answers `/v1/ping`, asked once.
    ///
    /// Once rather than polled as at the start: a backend that has started
    /// keeps its socket for as long as it runs, so one that does not answer
    /// now is not about to.
    async fn is_alive(&self) -> bool {
        let ping = self.request("GET", "/v1/ping", &[], Vec::new());
        matches!(
            tokio::time::timeout(ALIVE_TIMEOUT, ping).await,
            Ok(Ok((200, _)))
        )
    }

    /// Poll `/v1/ping` until the backend is serving or the deadline passes.
    async fn wait_for_ping(&self, timeout: Duration) -> Result<()> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if let Ok((200, _)) = self.request("GET", "/v1/ping", &[], Vec::new()).await {
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                bail!(
                    "backend {} did not start within {timeout:?}.\n{}",
                    self.supervisor.label(),
                    self.logs()
                );
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// Have the backend load the model it was started for: `POST /v1/load`,
    /// then poll `/v1/status` until `ready` (or `error`), capturing the device
    /// label the backend reports, and passing each change in the backend's own
    /// account of the load to `on_load_progress`.
    ///
    /// The model's files must be on disk by now. Call it once.
    ///
    /// A backend whose process has died since it started, in a prepare say,
    /// is started again first, so a prepare that fails cannot fail the load
    /// however it fails.
    ///
    /// How long a load may take depends on whether the backend reports
    /// progress. One that does is held to [`STALL_TIMEOUT`] without its
    /// report moving, and to nothing else, so a slow first load on a slow
    /// card is not cut off while it is visibly working. One that does not
    /// gets [`LOAD_TIMEOUT`] in all.
    ///
    /// # Errors
    /// Returns an error if a backend that died cannot be started again, or if
    /// the backend refuses the load, reports `error`, stops answering, or
    /// stalls or runs out of time as above.
    pub async fn load(
        &mut self,
        on_load_progress: Option<&(dyn Fn(LoadProgress) + Send + Sync)>,
    ) -> Result<()> {
        self.restart_if_gone().await?;
        let body = self.load_body.to_string().into_bytes();
        let (status, resp) = self
            .request("POST", "/v1/load", &json_headers(), body)
            .await?;
        anyhow::ensure!(
            status == 202 || status == 200,
            "/v1/load returned {status}: {}",
            String::from_utf8_lossy(&resp)
        );

        let started = std::time::Instant::now();
        let mut watch = LoadWatch::new(started);
        loop {
            let (_, resp) = self
                .request("GET", "/v1/status", &[], Vec::new())
                .await
                .map_err(|e| {
                    self.load_failure(&format!("stopped answering while loading ({e:#})"))
                })?;
            let json: serde_json::Value = serde_json::from_slice(&resp)?;
            let state = json.get("state").and_then(|v| v.as_str());
            let now = std::time::Instant::now();
            if let Some(report) = watch.observe(LoadProgress::from_status(&json), now)
                && let Some(on_load_progress) = on_load_progress
            {
                on_load_progress(report);
            }
            match state {
                Some("ready") => {
                    let device = json.get("device").and_then(|v| v.as_str()).unwrap_or("?");
                    info!("backend ready (device={device})");
                    self.device = device.to_string();
                    return Ok(());
                }
                Some("error") => bail!(
                    "backend load failed: {}",
                    json.get("reason")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                ),
                _ => {}
            }
            if watch.stalled(now) {
                return Err(self.load_failure(&format!(
                    "stopped making progress: its load has not moved in {} seconds{}",
                    STALL_TIMEOUT.as_secs(),
                    watch.last_position()
                )));
            }
            if !watch.reports_progress() && now.duration_since(started) >= LOAD_TIMEOUT {
                return Err(self.load_failure(&format!(
                    "did not finish loading within {} minutes, and still reports `{}`",
                    LOAD_TIMEOUT.as_secs() / 60,
                    state.unwrap_or("no state")
                )));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// A load that ended without the backend saying why, with the backend's
    /// own recent output attached.
    ///
    /// A backend that reports `error` names its reason, and that is the whole
    /// story. This is for the other endings: the backend exited, or went on
    /// reporting `loading` after its load could no longer finish — a model
    /// thread that panicked, say. Its status says nothing either way, but its
    /// output usually holds the panic, and a bare "timed out" names neither.
    fn load_failure(&self, what: &str) -> anyhow::Error {
        anyhow::anyhow!(
            "backend {} {what}. Its recent output:\n{}",
            self.label(),
            self.logs()
        )
    }

    /// Device label the backend reported at load time (e.g. `"cuda"`).
    #[must_use]
    pub fn device(&self) -> &str {
        &self.device
    }

    /// The instance's name, for log lines and error messages.
    #[must_use]
    pub fn label(&self) -> &str {
        self.supervisor.label()
    }

    /// The backend's own process while it runs, for a product that measures
    /// what it uses. Not a wrapper around it, such as `systemd-run`.
    ///
    /// `None` once the process has exited.
    #[must_use]
    pub fn pid(&self) -> Option<u32> {
        self.supervisor.pid()
    }

    /// Recent backend output, for a diagnostic.
    #[must_use]
    pub fn logs(&self) -> String {
        self.supervisor.logs()
    }

    /// Swap the injected secret/option pairs. The next `/v1` request carries
    /// them; one already in flight keeps the set it was built with.
    pub fn set_context_headers(&self, headers: Vec<(String, String)>) {
        *self
            .context_headers
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = headers;
    }

    /// The secret/option pairs to inject on this request.
    ///
    /// Cloned rather than borrowed so the guard is dropped before the socket
    /// round-trip: these are a handful of short strings, and holding a read
    /// guard across a request would block a settings write for as long as the
    /// request runs.
    fn context_headers(&self) -> Vec<(String, String)> {
        self.context_headers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// One HTTP request over the backend's Unix socket, carrying `headers`
    /// plus the secret/option context every `/v1` request gets, with the
    /// response body read in full. A context header `headers` names itself
    /// is sent with the request's value instead, for this request alone.
    ///
    /// # Errors
    /// Returns an error if the socket dial, the request, or reading the body
    /// fails. A non-2xx status is not an error here; it is returned.
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: Vec<u8>,
    ) -> Result<(u16, Vec<u8>)> {
        let (resp, _connection) = self.send(method, path, headers, body).await?;
        let status = resp.status().as_u16();
        let bytes = resp.into_body().collect().await?.to_bytes().to_vec();
        Ok((status, bytes))
    }

    /// [`Self::request`], with the response handed back as soon as its head
    /// arrives and its body left to stream.
    ///
    /// For a backend that writes its answer as it produces it — audio, say —
    /// so the daemon can use the start of it before the end exists. The
    /// [`Connection`] is what keeps the body arriving: hold it until the body
    /// is read.
    ///
    /// # Errors
    /// Returns an error if the socket dial or the request fails.
    pub async fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: Vec<u8>,
    ) -> Result<(hyper::Response<hyper::body::Incoming>, Connection)> {
        let (mut sender, connection) = self.dial().await?;
        let req = self
            .request_builder(method, path, headers)
            .body(Full::new(Bytes::from(body)))?;

        let resp = sender.send_request(req).await?;
        Ok((resp, connection))
    }

    /// An HTTP/1 connection to the backend, with the task that drives it.
    /// The task must keep running while a body streams. It serves upgrades,
    /// which a plain request never asks for; after one, hyper ends the task
    /// by handing over the socket.
    async fn dial(
        &self,
    ) -> Result<(
        hyper::client::conn::http1::SendRequest<Full<Bytes>>,
        Connection,
    )> {
        let stream = self.connect().await?;
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        let connection = Connection(tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        }));
        Ok((sender, connection))
    }

    /// A request to the backend with its headers: `headers`, plus the
    /// instance's context headers that `headers` does not name.
    fn request_builder(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
    ) -> hyper::http::request::Builder {
        let mut builder = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("host", "backend.local");
        let context = self.context_headers();
        for (k, v) in request_headers(headers, &context) {
            builder = builder.header(k.as_str(), v.as_str());
        }
        builder
    }

    /// Open a WebSocket session to the backend at `path`, carrying `headers`
    /// and the instance's context as [`Self::request`] does.
    ///
    /// # Errors
    /// Returns an error if the socket dial or the handshake fails, if the
    /// backend answers anything but `101`, or if its accept key is wrong.
    pub async fn websocket(
        &self,
        path: &str,
        headers: &[(String, String)],
    ) -> Result<BackendSocket> {
        let (mut sender, connection) = self.dial().await?;
        let key = generate_key();
        let req = self
            .request_builder("GET", path, headers)
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", key.as_str())
            .body(Full::new(Bytes::new()))?;
        let mut resp = sender.send_request(req).await?;
        let status = resp.status();
        if status != hyper::StatusCode::SWITCHING_PROTOCOLS {
            // The status says why; a body that cannot be read adds nothing.
            let body = resp
                .into_body()
                .collect()
                .await
                .map_or_else(|_| Bytes::new(), http_body_util::Collected::to_bytes);
            bail!(
                "the backend refused the WebSocket upgrade of {path} with {status}: {}",
                String::from_utf8_lossy(&body)
            );
        }
        let accepted = resp
            .headers()
            .get("sec-websocket-accept")
            .and_then(|v| v.to_str().ok());
        if accepted != Some(derive_accept_key(key.as_bytes()).as_str()) {
            bail!("the backend's answer to the WebSocket upgrade of {path} has a wrong accept key");
        }
        let upgraded = hyper::upgrade::on(&mut resp)
            .await
            .with_context(|| format!("upgrade {path} to a WebSocket"))?;
        let ws = WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Client, None).await;
        Ok(BackendSocket::new(ws, connection))
    }

    /// Open a connection to the backend's socket.
    #[cfg(unix)]
    async fn connect(&self) -> Result<UnixStream> {
        let socket = &self.instance.socket;
        UnixStream::connect(socket)
            .await
            .with_context(|| format!("connect {}", socket.display()))
    }

    /// Open a connection to the backend's named pipe, once it is shown to be
    /// the backend's: the process serving it must be in the backend's job,
    /// or be this daemon, which made the instance the backend was handed.
    #[cfg(windows)]
    async fn connect(&self) -> Result<tokio::net::windows::named_pipe::NamedPipeClient> {
        let socket = &self.instance.socket;
        let (pipe, server) = crate::win::pipe::connect_backend(socket)
            .await
            .with_context(|| format!("connect {}", socket.display()))?;
        anyhow::ensure!(
            self.supervisor.runs(server),
            "the pipe of backend {} is served by process {server}, which the daemon did not \
             start, so the daemon will not talk to it. Close the program that holds \
             {}, then load the model again.",
            self.label(),
            super_engine_protocol::runtime::pipe_name(socket),
        );
        Ok(pipe)
    }

    /// Stop the sandboxed backend, awaiting its exit, and remove the socket
    /// file.
    ///
    /// Call this before dropping the backend: it gives a real `.await`
    /// instead of blocking the runtime in `Drop`. After it returns, `Drop` is
    /// a no-op (the supervisor records that it already stopped) and stays for
    /// crash paths and tests.
    pub async fn shutdown(&mut self) {
        self.supervisor.stop().await;
        let _ = std::fs::remove_file(&self.instance.socket);
        self.claim = None;
    }
}

impl Drop for SubprocessBackend {
    fn drop(&mut self) {
        // Stopping the backend is the supervisor's own `Drop`, which runs
        // when the field is dropped — synchronously, and idempotently after
        // an awaited `shutdown`. All that is left here is the socket file,
        // which neither supervisor knows about.
        let _ = std::fs::remove_file(&self.instance.socket);
    }
}

/// How long a backend gets to answer `/v1/ping` once its sandbox has started.
const START_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a backend that has started gets to answer `/v1/ping` before its
/// load takes it for dead and starts it again.
///
/// A ping is answered at once by a backend that is working, preparing
/// included, so this only has to outlast a busy machine.
const ALIVE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a backend gets to answer `POST /v1/prepare`.
///
/// The contract has it answer at once and prepare in the background, so this
/// only bounds a backend that never answers. A prepare is best effort, and the
/// download it overlaps must not wait on one.
const PREPARE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a load may take before the daemon gives up on it, when the
/// backend does not report its progress.
///
/// Generous on purpose: a backend that compiles its GPU kernels at runtime
/// does it during the load, which can take minutes on a cold cache, and
/// `ready` is what the daemon starts sending requests against. Without
/// progress, a stalled load and a slow one look the same, so this is the only
/// bound there is.
const LOAD_TIMEOUT: Duration = Duration::from_mins(10);

/// How long a load that reports progress may go without it moving.
///
/// The contract asks a backend to move `step` or `progress` at least once a
/// minute while it works, and this is twice that. Measured on a cold first
/// load (voxtral on an RTX 3090), the longest healthy gap was 3 s on CUDA and
/// 1.6 s on Vulkan when compiled kernels are counted with tuning results, and
/// 23 s when only tuning results are; a slower card stretches every gap.
const STALL_TIMEOUT: Duration = Duration::from_mins(2);

/// What a load's status polls have seen of the backend's own account of its
/// load, to tell a stalled load from a slow one.
struct LoadWatch {
    /// The last report, to tell a change from a repeat.
    last: Option<LoadProgress>,
    /// When the report last changed, or the load started.
    moved_at: std::time::Instant,
    /// Whether the backend has reported `progress` during this load. Only
    /// then does its standing still mean anything: a backend that never
    /// reports progress is not stalled for keeping quiet.
    reports_progress: bool,
}

impl LoadWatch {
    fn new(now: std::time::Instant) -> Self {
        Self {
            last: None,
            moved_at: now,
            reports_progress: false,
        }
    }

    /// Take one poll's report, returning it when it differs from the last.
    fn observe(
        &mut self,
        report: Option<LoadProgress>,
        now: std::time::Instant,
    ) -> Option<LoadProgress> {
        if report == self.last {
            return None;
        }
        self.moved_at = now;
        self.reports_progress |= report.as_ref().is_some_and(|r| r.progress.is_some());
        self.last.clone_from(&report);
        report
    }

    fn reports_progress(&self) -> bool {
        self.reports_progress
    }

    /// Whether the load has stopped moving: the backend reported progress,
    /// and then nothing it reports has changed for [`STALL_TIMEOUT`].
    fn stalled(&self, now: std::time::Instant) -> bool {
        self.reports_progress && now.duration_since(self.moved_at) >= STALL_TIMEOUT
    }

    /// Where the load was when it stopped, for the error: `" (building_kernels,
    /// at 45%)"`, or nothing when the backend said too little to name it.
    fn last_position(&self) -> String {
        let Some(last) = &self.last else {
            return String::new();
        };
        let step = last.step.as_deref().or(last.phase.as_deref());
        match (step, last.progress) {
            (Some(step), Some(p)) => format!(" ({step}, at {:.0}%)", p * 100.0),
            (Some(step), None) => format!(" ({step})"),
            (None, Some(p)) => format!(" (at {:.0}%)", p * 100.0),
            (None, None) => String::new(),
        }
    }
}

/// The task driving one connection to a backend. Dropping it closes the
/// connection.
pub struct Connection(tokio::task::JoinHandle<()>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The `content-type` header of a JSON request body.
#[must_use]
pub fn json_headers() -> Vec<(String, String)> {
    vec![("content-type".to_string(), "application/json".to_string())]
}

/// Build the `POST /v1/load` body. `name` is always present; `device` only
/// when the daemon resolved an accelerator to name, and `provider` only when
/// the model's manifest declares one.
///
/// `provider` is a compatibility echo (see [`ModelEntry::provider`]): backends
/// released against the earlier `(name, provider)` identity answer
/// `400 invalid_model` for a load body that omits it, so whatever the manifest
/// declares is forwarded verbatim.
///
/// [`ModelEntry::provider`]: super_engine_spec::manifest::ModelEntry::provider
fn load_body(name: &str, provider: Option<&str>, device_pref: &str) -> serde_json::Value {
    let mut load = serde_json::json!({ "name": name });
    if let Some(provider) = provider {
        load["provider"] = serde_json::json!(provider);
    }
    if !device_pref.is_empty() {
        load["device"] = serde_json::json!(device_pref);
    }
    load
}

/// Stop backends left behind by a previous daemon run.
///
/// Call it at daemon startup, as defense against a previous daemon that
/// exited without shutting its backends down (SIGKILL, a panic,
/// `std::process::exit` skipping `Drop`). Those backends keep a model
/// resident — gigabytes of VRAM — and nothing else will reach them. What
/// "left behind" means, and how one is found again, is per-platform: see
/// `systemd::cleanup_orphan_units` and `sandbox_exec::sweep_orphans`. Windows
/// has none: a backend is in a job that ends with the daemon that started it.
#[cfg_attr(
    windows,
    expect(clippy::unused_async, reason = "awaits on Linux and macOS")
)]
pub async fn cleanup_orphans(product: &ProductSpec) {
    #[cfg(windows)]
    let _ = product;
    #[cfg(target_os = "linux")]
    systemd::cleanup_orphan_units(product).await;
    #[cfg(target_os = "macos")]
    sandbox_exec::sweep_orphans(&super_engine_protocol::runtime::secure_runtime_path(
        product, "backends",
    ))
    .await;
}

/// Remove what a backend's sandbox keeps after the backend in the folder
/// named `dir_name` is uninstalled. Call it once the folder is gone.
///
/// Windows keeps the backend's `AppContainer` profile, and this removes it.
/// Linux and macOS keep nothing: a unit and a profile last only as long as
/// the backend runs.
///
/// # Errors
/// When there is a profile to remove and it cannot be removed.
pub fn remove_sandbox(product: &ProductSpec, dir_name: &str) -> std::io::Result<()> {
    #[cfg(windows)]
    return job::remove_sandbox(product.slug, dir_name);
    #[cfg(not(windows))]
    {
        let _ = (product, dir_name);
        Ok(())
    }
}

/// Where the NVIDIA driver keeps its PTX-to-SASS translations, relative to the
/// cache directory the sandbox grants.
const NV_CACHE_DIR: &str = "nv";

/// How large that cache may grow, in bytes.
///
/// Set rather than left to the driver's own default, which is around a
/// gigabyte: the cache is per backend, so the default would be inherited once
/// per installed backend and a few of them would quietly cost several
/// gigabytes. 512 MiB is sized from measurement — one cold load of a 0.6B model
/// wrote 1192 entries totalling 108 MB — so it holds several models before the
/// driver starts evicting the least recently used.
const NV_CACHE_MAXSIZE: u64 = 512 * 1024 * 1024;

/// The environment the backend is spawned with.
///
/// Split out and tested because every line here is silent when it goes
/// missing. The backend keeps working and merely pays for something on every
/// load, which is exactly the kind of regression that survives review.
///
/// The cache directory is handed over three ways, because three different
/// consumers look for it three different ways:
///
/// - `<PREFIX>_BACKEND_CACHE_DIR`, for a backend that reads the contract.
/// - `XDG_CACHE_HOME`, for a library that resolves its own cache the XDG way,
///   so it lands here rather than under the read-only `$HOME`.
/// - `CUDA_CACHE_PATH`, because the NVIDIA driver does neither: it hardcodes
///   `$HOME/.nv/ComputeCache` and ignores XDG, which makes it the one consumer
///   the line above misses. A read-only `$HOME` then lets it *read* a cache
///   it can never write, so on any machine that has not run this backend
///   outside the sandbox the PTX-to-SASS translation is redone on every load,
///   forever. That is below `CubeCL`'s own cache and invisible to it. Inert
///   where there is no NVIDIA driver.
///
/// Per backend rather than shared between them, deliberately. Sharing would
/// only pay between backends pinned to the same `CubeCL` revision, since the
/// driver keys on the PTX itself, and it would make one sandbox's writes
/// readable as executable GPU code by another — which is the isolation the
/// per-backend cache directory exists to provide.
fn backend_env(
    product: &ProductSpec,
    socket: &Path,
    backend_dir: &Path,
    cache_dir: &Path,
) -> Vec<(String, String)> {
    let path = |p: &Path| p.display().to_string();
    let socket_env = socket_env(socket);
    // The contract's three, under the product's own prefix and under each
    // prefix of a product it continues, whose backends read those names.
    let mut env: Vec<(String, String)> = std::iter::once(product.env_prefix)
        .chain(product.former_env_prefixes.iter().copied())
        .flat_map(|prefix| {
            [
                (format!("{prefix}_BACKEND_SOCKET"), socket_env.clone()),
                (format!("{prefix}_BACKEND_DIR"), path(backend_dir)),
                (format!("{prefix}_BACKEND_CACHE_DIR"), path(cache_dir)),
            ]
        })
        .collect();
    env.extend([
        ("XDG_CACHE_HOME".to_string(), path(cache_dir)),
        (
            "CUDA_CACHE_PATH".to_string(),
            path(&cache_dir.join(NV_CACHE_DIR)),
        ),
        (
            "CUDA_CACHE_MAXSIZE".to_string(),
            NV_CACHE_MAXSIZE.to_string(),
        ),
        ("RUST_LOG".to_string(), "info".to_string()),
    ]);
    env
}

/// What `<PREFIX>_BACKEND_SOCKET` carries: the socket's path, or on Windows
/// the name of the pipe that path names, which is what the backend serves.
fn socket_env(socket: &Path) -> String {
    if cfg!(windows) {
        super_engine_protocol::runtime::pipe_name(socket)
    } else {
        socket.display().to_string()
    }
}

/// The writable, durable cache directory granted to a backend's sandbox.
///
/// Everything else the sandbox exposes is read-only or discarded: the backend
/// directory and `$HOME` are read-only, and the writable scratch directory
/// dies with the backend. A backend with nothing to keep never notices. One
/// that compiles its GPU kernels at runtime does: `CubeCL` (the Burn backends)
/// spends about twenty seconds compiling a few hundred kernels, caches them
/// keyed by build and device, and without a durable home pays that on *every*
/// load rather than once per install.
///
/// Keyed on the backend directory's name — the backend id the installer names
/// it after — so backends never share a cache, and an in-place upgrade keeps
/// the one it warmed. [`sanitize`] is what keeps a directory name from
/// steering the path anywhere else.
fn backend_cache_dir(product: &ProductSpec, backend_dir: &Path) -> Result<PathBuf> {
    let key = backend_dir
        .file_name()
        .and_then(|n| n.to_str())
        .context("backend directory has no name to key its cache on")?;
    Ok(super_engine_protocol::paths::cache_dir(product)
        .join("backends")
        .join(sanitize(key)))
}

/// Hex digits in the disambiguating hash appended to a truncated key.
const DIGEST_LEN: usize = 16;

/// Shortest instance key worth minting: a one-character head, a separator,
/// and the full digest. Below this the key is all hash and the truncation
/// carries no hint of what it names, so a socket directory this deep is
/// reported as an error rather than papered over.
const MIN_INSTANCE_KEY: usize = DIGEST_LEN + 2;

/// Upper bound on an instance key regardless of how much room the socket
/// path leaves.
///
/// Keys are almost always far shorter; this bounds the tail case, since a
/// backend `id` — which names the install directory — may be up to 255 bytes
/// on its own, and a 255-byte file name is unreadable in a log line whether
/// or not it fits.
const MAX_INSTANCE_KEY: usize = 64;

/// Longest instance key that still leaves room for the socket path in
/// `socket_dir`.
///
/// A pathname Unix socket must fit in `sun_path`, terminator included — 108
/// bytes on Linux, **104 on macOS**. Computed from the real directory rather
/// than assumed, because the room left over differs by platform by more than
/// those four bytes: Linux binds under `/run/user/<uid>/<short name>/backends/`,
/// about 30 bytes, while the macOS per-user runtime directory is
/// `/private/var/folders/<xx>/<28-char hash>/T/<short name>/backends/` — around
/// 70, leaving less than half as much for the name.
///
/// # Errors
/// When the directory is so deep that not even [`MIN_INSTANCE_KEY`] fits.
/// That is a misconfigured runtime directory, and failing here names it,
/// where binding would fail later with `EINVAL` and name nothing.
fn max_instance_key(socket_dir: &Path) -> Result<usize> {
    const SUFFIX: usize = ".sock".len();
    const SEPARATOR: usize = 1; // the `/` between the directory and the name
    let budget = super_engine_protocol::runtime::SUN_PATH_MAX
        .saturating_sub(socket_dir.as_os_str().len() + SEPARATOR + SUFFIX + 1);
    if budget < MIN_INSTANCE_KEY {
        bail!(
            "backend socket directory {} is too deep: it leaves {budget} bytes for a socket \
             name, and the shortest usable one is {MIN_INSTANCE_KEY}",
            socket_dir.display()
        );
    }
    Ok(budget.min(MAX_INSTANCE_KEY))
}

/// The name that identifies one running backend instance — its socket file and
/// its sandbox. Derived from the backend's install directory and the model
/// it serves, so two instances running at once never collide, including when
/// two backends serve the same model name.
///
/// A key over `max_len` is truncated with a hash of the full value appended,
/// so an over-long backend id yields a short name that is still unique and
/// still the same on every spawn — rather than a socket path the kernel
/// refuses to bind. `max_len` comes from [`max_instance_key`].
fn instance_key(backend_dir: &Path, model_name: &str, max_len: usize) -> String {
    let dir = backend_dir
        .file_name()
        .map_or_else(String::new, |n| sanitize(&n.to_string_lossy()));
    let key = format!("{dir}-{}", sanitize(model_name));
    if key.len() <= max_len {
        return key;
    }
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    std::hash::Hash::hash(&key, &mut hasher);
    let digest = format!("{:0DIGEST_LEN$x}", std::hash::Hasher::finish(&hasher));
    // `max_len` total: the truncated head, a separator, and the digest.
    let head = &key[..max_len - digest.len() - 1];
    format!("{head}-{digest}")
}

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

/// The headers one request is sent with: its own, then each of the
/// instance's context headers it does not name itself. A request that brings
/// its own value for one, like the context of a single dictation, replaces
/// the instance's for that request alone. Names match as HTTP's do, without
/// regard to case.
fn request_headers<'a>(
    own: &'a [(String, String)],
    context: &'a [(String, String)],
) -> impl Iterator<Item = &'a (String, String)> {
    own.iter().chain(context.iter().filter(|(name, _)| {
        !own.iter()
            .any(|(own_name, _)| own_name.eq_ignore_ascii_case(name))
    }))
}

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "lifecycle_tests.rs"]
mod lifecycle_tests;
