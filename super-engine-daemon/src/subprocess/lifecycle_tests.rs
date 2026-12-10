// SPDX-License-Identifier: GPL-3.0-only
//! A backend's lifecycle — start, prepare, load — driven against a backend
//! served in-process, which stands in for the sandbox and can be killed.
//!
//! Everything but the sandbox is the real path: the claim, the socket and
//! cache directories, the requests over the Unix socket (the named pipe on
//! Windows), the status polls.

use std::sync::atomic::{AtomicUsize, Ordering};

use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use super_engine_protocol::test_product::TEST;

use super::*;

/// Where the stand-in serves: the Unix socket at its path.
#[cfg(unix)]
struct Listener(tokio::net::UnixListener);

#[cfg(unix)]
impl Listener {
    fn bind(socket: &Path) -> std::io::Result<Self> {
        tokio::net::UnixListener::bind(socket).map(Self)
    }

    async fn accept(&mut self) -> std::io::Result<tokio::net::UnixStream> {
        self.0.accept().await.map(|(stream, _)| stream)
    }
}

/// Where the stand-in serves on Windows: the named pipe its socket path
/// names, as a backend serves it.
#[cfg(windows)]
struct Listener {
    name: String,
    next: tokio::net::windows::named_pipe::NamedPipeServer,
}

#[cfg(windows)]
impl Listener {
    fn bind(socket: &Path) -> std::io::Result<Self> {
        let name = super_engine_protocol::runtime::pipe_name(socket);
        let next = tokio::net::windows::named_pipe::ServerOptions::new().create(&name)?;
        Ok(Self { name, next })
    }

    async fn accept(
        &mut self,
    ) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
        self.next.connect().await?;
        let next = tokio::net::windows::named_pipe::ServerOptions::new().create(&self.name)?;
        Ok(std::mem::replace(&mut self.next, next))
    }
}

/// A test's stand-in backend: how it answers a prepare, and what it was
/// asked across every time it was started. Cloned into each server it runs,
/// so a test reads what all of them saw.
#[derive(Clone, Default)]
struct Fake(Arc<Seen>);

/// How the stand-in answers `POST /v1/prepare`.
#[derive(Clone, Copy, Default)]
enum Prepare {
    /// `202`, then `preparing` until the load, which carries on from it.
    #[default]
    Accepts,
    /// Refuses with this status: `404` from a backend without the route,
    /// `409` from one already loading, `500` from one that failed.
    Refuses(u16),
    /// Closes the connection without answering.
    HangsUp,
    /// Dies on it without answering, the way a driver fault in a prepare
    /// takes the process with it.
    Dies,
}

#[derive(Default)]
struct Seen {
    prepare: Prepare,
    /// How many times the backend has been started.
    starts: AtomicUsize,
    /// Each `POST`, in order: its path, its body, and which start it reached.
    posts: parking_lot::Mutex<Vec<Post>>,
    /// The server of the latest start, while it runs.
    running: parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

#[derive(Debug, Clone, PartialEq)]
struct Post {
    path: String,
    body: serde_json::Value,
    /// 1 for the first start, 2 for the one after a restart.
    start: usize,
}

/// One start of the stand-in, which a restart begins afresh.
struct Process {
    /// 1 for the first start, 2 for the one after a restart.
    start: usize,
    state: parking_lot::Mutex<State>,
    socket: PathBuf,
    /// Ends the server, once [`Self::die`] has made the backend unreachable.
    died: tokio::sync::Notify,
}

impl Process {
    /// Stop answering at once, as a process that exited would: nothing is
    /// listening on the socket any more, and the server goes.
    fn die(&self) {
        let _ = std::fs::remove_file(&self.socket);
        self.died.notify_one();
    }
}

#[derive(Clone, Copy)]
enum State {
    Starting,
    Preparing,
    Ready,
}

impl Fake {
    fn new(prepare: Prepare) -> Self {
        Self(Arc::new(Seen {
            prepare,
            ..Seen::default()
        }))
    }

    fn posts(&self) -> Vec<Post> {
        self.0.posts.lock().clone()
    }

    fn starts(&self) -> usize {
        self.0.starts.load(Ordering::SeqCst)
    }

    /// Answer one request the way a backend would, or `None` to hang up.
    fn answer(
        &self,
        process: &Process,
        method: &hyper::Method,
        path: &str,
        body: &[u8],
    ) -> Option<(u16, serde_json::Value)> {
        if method == hyper::Method::POST {
            self.0.posts.lock().push(Post {
                path: path.to_string(),
                body: serde_json::from_slice(body).unwrap_or_default(),
                start: process.start,
            });
        }
        let mut state = process.state.lock();
        Some(match (path, *state, self.0.prepare) {
            ("/v1/ping", ..) => (200, serde_json::json!({ "status": "success" })),
            ("/v1/prepare", _, Prepare::HangsUp) => return None,
            ("/v1/prepare", _, Prepare::Dies) => {
                process.die();
                return None;
            }
            ("/v1/prepare", _, Prepare::Refuses(code)) => (code, error("refused")),
            ("/v1/prepare", State::Starting | State::Preparing, Prepare::Accepts) => {
                *state = State::Preparing;
                (202, accepted("Preparing started"))
            }
            ("/v1/load", State::Starting | State::Preparing, _) => {
                *state = State::Ready;
                (202, accepted("Loading started"))
            }
            ("/v1/prepare" | "/v1/load", State::Ready, _) => (409, error("already_loading")),
            ("/v1/status", State::Starting, _) => (200, status("starting")),
            ("/v1/status", State::Preparing, _) => (
                200,
                serde_json::json!({ "status": "success", "state": "preparing",
                    "phase": "initial_setup", "step": "building_kernels", "progress": 0.5 }),
            ),
            ("/v1/status", State::Ready, _) => (
                200,
                serde_json::json!({ "status": "success", "state": "ready", "device": "cpu" }),
            ),
            _ => (404, error("not_found")),
        })
    }

    /// Serve one start of the backend on `socket` until it is killed.
    fn serve(&self, socket: &Path) -> Result<tokio::task::JoinHandle<()>> {
        let start = self.0.starts.fetch_add(1, Ordering::SeqCst) + 1;
        // What the platform spawners do too: a socket left by an earlier start
        // would refuse the bind.
        let _ = std::fs::remove_file(socket);
        let mut listener = Listener::bind(socket)?;
        let process = Arc::new(Process {
            start,
            state: parking_lot::Mutex::new(State::Starting),
            socket: socket.to_path_buf(),
            died: tokio::sync::Notify::new(),
        });
        let fake = self.clone();
        Ok(tokio::spawn(async move {
            // Owned here, so the connections go when the server does.
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let stream = tokio::select! {
                    accepted = listener.accept() => match accepted {
                        Ok(stream) => stream,
                        Err(_) => return,
                    },
                    () = process.died.notified() => return,
                };
                let fake = fake.clone();
                let process = Arc::clone(&process);
                let service = service_fn(move |req: Request<Incoming>| {
                    let fake = fake.clone();
                    let process = Arc::clone(&process);
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().path().to_string();
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(http_body_util::Collected::to_bytes)
                            .unwrap_or_default();
                        // An error from the service is how hyper is told to
                        // drop the connection without a response.
                        let (status, json) = fake
                            .answer(&process, &method, &path, &body)
                            .ok_or("hung up")?;
                        Response::builder()
                            .status(status)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(json.to_string())))
                            .map_err(|_| "a response from parts that are valid")
                    }
                });
                connections.spawn(async move {
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        }))
    }

    /// Kill the running backend, the way a driver fault would: it stops
    /// answering, and nothing is left listening on its socket.
    async fn kill(&self, socket: &Path) {
        let running = self.0.running.lock().take();
        if let Some(server) = running {
            server.abort();
            let _ = server.await;
        }
        let _ = std::fs::remove_file(socket);
    }
}

fn accepted(message: &str) -> serde_json::Value {
    serde_json::json!({ "status": "success", "message": message })
}

fn status(state: &str) -> serde_json::Value {
    serde_json::json!({ "status": "success", "state": state })
}

fn error(message: &str) -> serde_json::Value {
    serde_json::json!({ "status": "error", "message": message })
}

impl Spawn for Fake {
    fn spawn<'a>(&'a self, sandbox: &'a Sandbox<'a>) -> BoxFuture<'a, Result<Box<dyn Supervise>>> {
        Box::pin(async move {
            let server = self.serve(sandbox.socket)?;
            *self.0.running.lock() = Some(server);
            let supervisor: Box<dyn Supervise> = Box::new(FakeSupervisor {
                label: sandbox.instance.to_string(),
                fake: self.clone(),
                socket: sandbox.socket.to_path_buf(),
            });
            Ok(supervisor)
        })
    }
}

/// The handle to one start of a [`Fake`].
struct FakeSupervisor {
    label: String,
    fake: Fake,
    socket: PathBuf,
}

impl Supervise for FakeSupervisor {
    fn label(&self) -> &str {
        &self.label
    }

    fn logs(&self) -> String {
        "the stand-in backend writes no output".to_string()
    }

    fn stop(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(self.fake.kill(&self.socket))
    }

    /// The stand-in serves from this process.
    #[cfg(windows)]
    fn runs(&self, pid: u32) -> bool {
        pid == std::process::id()
    }
}

/// A backend directory for one test, with the binary `start` checks for, and
/// the cache directory `start` makes for it removed again at the end.
struct BackendDir {
    /// Holds the directory, which goes when it drops.
    _root: tempfile::TempDir,
    path: PathBuf,
}

impl BackendDir {
    /// Named after the test, and this process, so that tests running at once
    /// — here or in another checkout — never hold the same instance.
    fn new(test: &str) -> Self {
        let root = tempfile::tempdir().expect("a temp dir");
        let path = root
            .path()
            .join(format!("app.super-test.{test}-{}", std::process::id()));
        std::fs::create_dir_all(&path).expect("the backend dir");
        // Named as the daemon looks for it: `fake-backend.exe` on Windows.
        std::fs::write(crate::backends::entrypoint_path(&path, ENTRYPOINT), "")
            .expect("the backend binary");
        Self { _root: root, path }
    }

    fn start(&self) -> Start<'_> {
        Start {
            backend_dir: &self.path,
            entrypoint: ENTRYPOINT,
            model: MODEL,
            provider: Some("local_fake"),
            devices: &[Device::Cpu],
            device_pref: "cpu",
            context_headers: Vec::new(),
        }
    }
}

impl Drop for BackendDir {
    fn drop(&mut self) {
        if let Ok(cache) = backend_cache_dir(&TEST, &self.path) {
            let _ = std::fs::remove_dir_all(cache);
        }
    }
}

const ENTRYPOINT: &str = "fake-backend";
const MODEL: &str = "fake-model";

/// The body every `POST` names the model with.
fn model_body() -> serde_json::Value {
    load_body(MODEL, Some("local_fake"), "cpu")
}

/// Start and load is what [`SubprocessBackend::spawn`] does in one call, and
/// the load names the model the backend was started for.
#[tokio::test]
async fn a_started_backend_loads_the_model_it_was_started_for() {
    let dir = BackendDir::new("start-then-load");
    let fake = Fake::default();
    let mut backend = SubprocessBackend::start_with(&TEST, dir.start(), Arc::new(fake.clone()))
        .await
        .expect("the backend starts");
    assert!(
        fake.posts().is_empty(),
        "a start must not load anything: {:?}",
        fake.posts()
    );

    backend.load(None).await.expect("the backend loads");
    assert_eq!(backend.device(), "cpu");
    assert_eq!(
        fake.posts(),
        [Post {
            path: "/v1/load".into(),
            body: model_body(),
            start: 1
        }]
    );
    backend.shutdown().await;
}

/// A started backend holds its instance exactly as a loaded one does: the
/// product may still be downloading, and a second start would take the
/// socket out from under it.
#[tokio::test]
async fn a_started_backend_holds_its_instance() {
    let dir = BackendDir::new("start-holds");
    let fake = Fake::default();
    let mut first = SubprocessBackend::start_with(&TEST, dir.start(), Arc::new(fake.clone()))
        .await
        .expect("the backend starts");
    let Err(second) =
        SubprocessBackend::start_with(&TEST, dir.start(), Arc::new(fake.clone())).await
    else {
        panic!("a second start of a started instance must be refused");
    };
    assert!(
        second.to_string().contains("already loading or loaded"),
        "{second:#}"
    );
    assert_eq!(
        fake.starts(),
        1,
        "the refused start must not spawn anything"
    );
    first.shutdown().await;
}

/// The order a product drives a model with `prepare_files` in: start, prepare
/// while the rest downloads, load. The prepare carries the load's body, and
/// the load goes to the same backend, which carries on from its prepare.
#[tokio::test]
async fn a_prepare_goes_before_the_load_with_the_load_body() {
    let dir = BackendDir::new("prepare-then-load");
    let fake = Fake::new(Prepare::Accepts);
    let mut backend = SubprocessBackend::start_with(&TEST, dir.start(), Arc::new(fake.clone()))
        .await
        .expect("the backend starts");

    backend.prepare().await;
    backend
        .load(None)
        .await
        .expect("the prepared backend loads");

    assert_eq!(backend.device(), "cpu");
    assert_eq!(
        fake.posts(),
        [
            Post {
                path: "/v1/prepare".into(),
                body: model_body(),
                start: 1
            },
            Post {
                path: "/v1/load".into(),
                body: model_body(),
                start: 1
            },
        ]
    );
    assert_eq!(fake.starts(), 1, "a live backend is not started again");
    backend.shutdown().await;
}

/// A prepare is best effort. Whatever the backend answers, and whether it
/// answers at all, the load still goes ahead and does the whole setup itself.
#[tokio::test]
async fn a_prepare_that_fails_does_not_fail_the_load() {
    for (name, prepare) in [
        ("not-served", Prepare::Refuses(404)),
        ("already-loading", Prepare::Refuses(409)),
        ("failed", Prepare::Refuses(500)),
        ("hung-up", Prepare::HangsUp),
    ] {
        let dir = BackendDir::new(&format!("prepare-{name}"));
        let fake = Fake::new(prepare);
        let mut backend = SubprocessBackend::start_with(&TEST, dir.start(), Arc::new(fake.clone()))
            .await
            .expect("the backend starts");

        backend.prepare().await;
        backend
            .load(None)
            .await
            .unwrap_or_else(|e| panic!("{name}: a failed prepare must not fail the load: {e:#}"));

        let paths: Vec<String> = fake.posts().into_iter().map(|p| p.path).collect();
        assert_eq!(paths, ["/v1/prepare", "/v1/load"], "{name}");
        backend.shutdown().await;
    }
}

/// A backend that died while the product was downloading is started again
/// for its load, with the same instance, and the load goes to the new one.
#[tokio::test]
async fn a_backend_that_died_after_its_start_is_started_again_for_its_load() {
    let dir = BackendDir::new("died-before-load");
    let fake = Fake::new(Prepare::Accepts);
    let mut backend = SubprocessBackend::start_with(&TEST, dir.start(), Arc::new(fake.clone()))
        .await
        .expect("the backend starts");

    fake.kill(&backend.instance.socket).await;
    backend
        .load(None)
        .await
        .expect("the load starts the backend again and loads");

    assert_eq!(fake.starts(), 2, "the dead backend is started once more");
    assert_eq!(
        fake.posts(),
        [Post {
            path: "/v1/load".into(),
            body: model_body(),
            start: 2
        }]
    );
    let held = SubprocessBackend::start_with(&TEST, dir.start(), Arc::new(fake.clone())).await;
    assert!(
        held.is_err(),
        "the restarted backend still holds its instance"
    );
    backend.shutdown().await;
}

/// The case the restart is for: a driver fault in the prepare takes the
/// process with it. The prepare reports nothing, as ever, and the load starts
/// the backend again and does the whole setup there.
#[tokio::test]
async fn a_backend_that_dies_in_its_prepare_still_loads() {
    let dir = BackendDir::new("died-in-prepare");
    let fake = Fake::new(Prepare::Dies);
    let mut backend = SubprocessBackend::start_with(&TEST, dir.start(), Arc::new(fake.clone()))
        .await
        .expect("the backend starts");

    backend.prepare().await;
    backend
        .load(None)
        .await
        .expect("a backend that died in its prepare still loads");

    assert_eq!(backend.device(), "cpu");
    assert_eq!(fake.starts(), 2);
    assert_eq!(
        fake.posts(),
        [
            Post {
                path: "/v1/prepare".into(),
                body: model_body(),
                start: 1
            },
            Post {
                path: "/v1/load".into(),
                body: model_body(),
                start: 2
            },
        ]
    );
    backend.shutdown().await;
}
