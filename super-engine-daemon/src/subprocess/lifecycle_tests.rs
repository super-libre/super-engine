// SPDX-License-Identifier: GPL-3.0-only
//! A backend's lifecycle — start, prepare, load — driven against a backend
//! served in-process, which stands in for the sandbox and can be killed.
//!
//! Everything but the sandbox is the real path: the claim, the socket and
//! cache directories, the requests over the Unix socket (the named pipe on
//! Windows), the status polls.

use std::sync::atomic::{AtomicUsize, Ordering};

use futures_util::{SinkExt, StreamExt};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;

use crate::realtime::WsFrame;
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
    /// The headers of the latest upgrade request to `/v1/echo`.
    upgrade_headers: parking_lot::Mutex<Vec<(String, String)>>,
    /// What the latest echo session's client closed with: `None` while it has
    /// not, then `Some(code)`, where the code is `None` for a close without one.
    echo_closed: parking_lot::Mutex<Option<Option<u16>>>,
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

    /// A header of the latest upgrade request, by name.
    fn header(&self, name: &str) -> Option<String> {
        self.0
            .upgrade_headers
            .lock()
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    }

    /// Answer `GET /v1/echo` with an upgrade to a WebSocket that echoes text
    /// and binary frames, and closes after echoing the text `bye`.
    fn upgrade(&self, mut req: Request<Incoming>) -> Option<Response<Full<Bytes>>> {
        let key = req.headers().get("sec-websocket-key")?.as_bytes().to_vec();
        *self.0.upgrade_headers.lock() = req
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.to_string(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        let upgraded = hyper::upgrade::on(&mut req);
        let fake = self.clone();
        tokio::spawn(async move {
            let Ok(upgraded) = upgraded.await else { return };
            let mut ws =
                WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None).await;
            while let Some(Ok(message)) = ws.next().await {
                if let Message::Close(close) = &message {
                    *fake.0.echo_closed.lock() = Some(close.as_ref().map(|c| c.code.into()));
                }
                let bye = matches!(&message, Message::Text(t) if t.as_str() == "bye");
                if matches!(message, Message::Text(_) | Message::Binary(_)) {
                    let _ = ws.send(message).await;
                }
                if bye {
                    let _ = ws.close(None).await;
                    return;
                }
            }
        });
        Response::builder()
            .status(101)
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-accept", derive_accept_key(&key))
            .body(Full::new(Bytes::new()))
            .ok()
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
                        if req.method() == hyper::Method::GET && req.uri().path() == "/v1/echo" {
                            return fake.upgrade(req).ok_or("an upgrade request");
                        }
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
                        .with_upgrades()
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
                pid: u32::try_from(self.starts()).unwrap_or(u32::MAX),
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
    /// Which start this is, standing in for its process.
    pid: u32,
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

    fn pid(&self) -> Option<u32> {
        Some(self.pid)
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

    assert_eq!(backend.pid(), Some(1));
    fake.kill(&backend.instance.socket).await;
    backend
        .load(None)
        .await
        .expect("the load starts the backend again and loads");

    assert_eq!(fake.starts(), 2, "the dead backend is started once more");
    assert_eq!(backend.pid(), Some(2), "its process is the new one");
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

/// A started, loaded backend on the stand-in, with one context header.
async fn loaded_backend(test: &str) -> (BackendDir, Fake, SubprocessBackend) {
    let dir = BackendDir::new(test);
    let fake = Fake::default();
    let mut start = dir.start();
    start.context_headers = vec![("x-test-secret".into(), "s".into())];
    let mut backend = SubprocessBackend::start_with(&TEST, start, Arc::new(fake.clone()))
        .await
        .expect("the backend starts");
    backend.load(None).await.expect("the backend loads");
    (dir, fake, backend)
}

/// A WebSocket session over the backend's own socket carries text and binary
/// frames both ways, ends with the peer's close, and sends the request's
/// headers with the instance's context.
#[tokio::test]
async fn a_websocket_session_carries_frames_both_ways() {
    let (_dir, fake, mut backend) = loaded_backend("ws-frames").await;
    let mut socket = backend
        .websocket("/v1/echo", &[("x-test-model".into(), "m".into())])
        .await
        .unwrap();
    socket.send(WsFrame::Text("hello".into())).await.unwrap();
    socket.send(WsFrame::Binary(vec![1, 2])).await.unwrap();
    socket.send(WsFrame::Text("bye".into())).await.unwrap();
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        WsFrame::Text("hello".into())
    );
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        WsFrame::Binary(vec![1, 2])
    );
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        WsFrame::Text("bye".into())
    );
    assert!(matches!(socket.next().await, Some(Ok(WsFrame::Close(_)))));
    assert!(socket.next().await.is_none());
    assert_eq!(fake.header("x-test-model"), Some("m".into()));
    assert_eq!(fake.header("x-test-secret"), Some("s".into()));
    backend.shutdown().await;
}

/// An upgrade the backend refuses is no session.
#[tokio::test]
async fn a_refused_upgrade_is_an_error() {
    let (_dir, _fake, mut backend) = loaded_backend("ws-refused").await;
    let err = backend
        .websocket("/v1/missing", &[])
        .await
        .err()
        .expect("a 404 is no session");
    assert!(err.to_string().contains("404"), "got: {err}");
    backend.shutdown().await;
}

/// A close with no status code on the wire is 1005 to the one who reads it,
/// but 1005 must never be sent, so the peer gets a close with no code.
#[tokio::test]
async fn a_close_without_a_code_is_sent_without_one() {
    let (_dir, fake, mut backend) = loaded_backend("ws-close-1005").await;
    let mut socket = backend.websocket("/v1/echo", &[]).await.unwrap();
    socket
        .send(WsFrame::Close(crate::realtime::CloseFrame {
            code: 1005,
            reason: String::new(),
        }))
        .await
        .unwrap();
    assert!(matches!(socket.next().await, Some(Ok(WsFrame::Close(_)))));
    assert_eq!(*fake.0.echo_closed.lock(), Some(None));
    backend.shutdown().await;
}
