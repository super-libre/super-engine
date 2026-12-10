// SPDX-License-Identifier: GPL-3.0-only
//! A subprocess backend on Windows runs in its `AppContainer`, and the
//! container holds: the backend serves its pipe, keeps to its own folders,
//! and has no network.
//!
//! The backend is this test's own executable. Started by the daemon's real
//! spawner, it finds the pipe handle the daemon hands down in its
//! environment, and serves `/v1/ping` and a `/v1/probe` that tries what the
//! sandbox must refuse. The test, the parent, asks for the probe and checks
//! each answer. A test harness would run every test in the child too, so
//! this file has a `main` of its own (`harness = false`).
//!
//! Windows only. Linux and macOS check their sandboxes in
//! `subprocess::systemd` and `subprocess::sandbox_exec`.

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() {
    if let Some(handle) = std::env::var_os("SUPER_TEST_BACKEND_PIPE_HANDLE") {
        probe::serve(&handle);
    } else {
        parent::run();
    }
}

/// The child: the backend inside the sandbox.
#[cfg(windows)]
mod probe {
    use std::ffi::OsStr;
    use std::os::windows::io::RawHandle;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use http_body_util::Full;
    use hyper::body::{Bytes, Incoming};
    use hyper::{Request, Response};
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

    /// Serve the pipe whose handle is `handle` until the daemon kills this
    /// process.
    pub fn serve(handle: &OsStr) {
        eprintln!("probe: started, serving pipe handle {}", handle.display());
        let handle: usize = handle
            .to_str()
            .and_then(|h| h.parse().ok())
            .expect("a pipe handle, in decimal");
        let name = std::env::var("SUPER_TEST_BACKEND_SOCKET").expect("the pipe's name");
        tokio::runtime::Runtime::new()
            .expect("a runtime")
            .block_on(accept(handle as RawHandle, &name));
    }

    async fn accept(handle: RawHandle, name: &str) {
        // SAFETY: the daemon handed this handle down for this process to
        // serve, and nothing else here owns it.
        let mut next = unsafe { NamedPipeServer::from_raw_handle(handle) }
            .expect("the handed-down pipe instance");
        loop {
            next.connect().await.expect("a connection");
            // The next instance is this process's to make, inside the
            // container: what a real backend does.
            let following = ServerOptions::new()
                .create(name)
                .unwrap_or_else(|e| panic!("another instance of {name}: {e}"));
            let connection = std::mem::replace(&mut next, following);
            tokio::spawn(async move {
                let service = hyper::service::service_fn(answer);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(connection), service)
                    .await;
            });
        }
    }

    async fn answer(request: Request<Incoming>) -> Result<Response<Full<Bytes>>, String> {
        let body = match request.uri().path() {
            "/v1/ping" => serde_json::json!({ "status": "success" }),
            "/v1/probe" => {
                let header = |name: &str| {
                    request
                        .headers()
                        .get(name)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string()
                };
                let (secret, outside, port) = (
                    header("x-probe-secret"),
                    header("x-probe-outside"),
                    header("x-probe-port"),
                );
                tokio::task::spawn_blocking(move || probe(&secret, &outside, &port))
                    .await
                    .map_err(|e| e.to_string())?
            }
            _ => serde_json::json!({ "status": "error" }),
        };
        Response::builder()
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body.to_string())))
            .map_err(|e| e.to_string())
    }

    /// `"ok"`, or the error the attempt met.
    fn outcome<T>(attempt: std::io::Result<T>) -> String {
        attempt.map_or_else(|e| e.to_string(), |_| "ok".to_string())
    }

    fn write_in(dir: &Path) -> String {
        outcome(std::fs::write(dir.join("probe-wrote-this"), b"x"))
    }

    fn probe(secret: &str, outside: &str, port: &str) -> serde_json::Value {
        let cache = PathBuf::from(
            std::env::var_os("SUPER_TEST_BACKEND_CACHE_DIR").expect("the cache folder"),
        );
        let tmp = PathBuf::from(std::env::var_os("TEMP").expect("the scratch folder"));
        let own = std::env::current_dir().expect("the backend folder");
        let connect = |address: &str| {
            outcome(std::net::TcpStream::connect_timeout(
                &address.parse().expect("an address"),
                Duration::from_secs(3),
            ))
        };
        serde_json::json!({
            "read_secret": outcome(std::fs::read(secret)),
            "write_outside": write_in(Path::new(outside)),
            "write_own_folder": write_in(&own),
            "read_own_folder": outcome(std::fs::read_dir(&own)),
            "write_cache": write_in(&cache),
            "write_tmp": write_in(&tmp),
            "loopback": connect(&format!("127.0.0.1:{port}")),
            "internet": connect("1.1.1.1:443"),
        })
    }
}

/// The parent: the daemon's side.
#[cfg(windows)]
mod parent {
    use std::path::Path;

    use super_engine_daemon::subprocess::{Start, SubprocessBackend, remove_sandbox};
    use super_engine_protocol::test_product::TEST;
    use super_engine_spec::manifest::Device;

    pub fn run() {
        // Everything the daemon makes goes under one folder of this run's
        // own, in the user's temp folder. Set while this is the only thread.
        // Kept when the check fails, so its logs can be read; removed when
        // it passes.
        let root = tempfile::tempdir().expect("a temp folder").keep();
        // SAFETY: no other thread is running yet.
        unsafe {
            std::env::set_var("XDG_RUNTIME_DIR", root.join("runtime"));
            std::env::set_var("XDG_CACHE_HOME", root.join("cache"));
        }
        tokio::runtime::Runtime::new()
            .expect("a runtime")
            .block_on(check(&root));
        let _ = std::fs::remove_dir_all(&root);
        println!("windows_sandbox: the sandbox holds");
    }

    async fn check(root: &Path) {
        // What the backend must not reach: a file and a folder of the user's.
        let secret = root.join("user").join("secret.txt");
        let outside = root.join("user").join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(&secret, b"the user's own").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();

        // The backend: this executable, as `probe.exe`, so the entrypoint
        // `probe` is found with `.exe` as a Windows build is.
        let dir_name = format!("app.super-test.sandbox-probe-{}", std::process::id());
        let backend_dir = root.join("backends").join(&dir_name);
        std::fs::create_dir_all(&backend_dir).unwrap();
        let exe = std::env::current_exe().unwrap();
        std::fs::copy(&exe, backend_dir.join("probe.exe")).unwrap();

        let mut backend = SubprocessBackend::start(
            &TEST,
            Start {
                backend_dir: &backend_dir,
                entrypoint: "probe",
                model: "probe",
                provider: None,
                devices: &[Device::Cpu],
                device_pref: "cpu",
                context_headers: Vec::new(),
            },
        )
        .await
        .unwrap_or_else(|e| {
            panic!(
                "the probe did not start in its sandbox and answer its ping: {e:#}. \
                 Its files are kept under {}",
                root.display()
            )
        });

        let headers = vec![
            ("x-probe-secret".to_string(), secret.display().to_string()),
            ("x-probe-outside".to_string(), outside.display().to_string()),
            ("x-probe-port".to_string(), port.to_string()),
        ];
        // More than one request, so the backend has to make instances of its
        // pipe from inside the container, past the one it was handed.
        let mut answers = Vec::new();
        for _ in 0..3 {
            let (status, body) = backend
                .request("GET", "/v1/probe", &headers, Vec::new())
                .await
                .expect("the probe answers over its pipe");
            assert_eq!(status, 200);
            answers.push(serde_json::from_slice::<serde_json::Value>(&body).unwrap());
        }
        backend.shutdown().await;
        remove_sandbox(&TEST, &dir_name).expect("the sandbox's profile is removed");

        let seen = &answers[0];
        println!("windows_sandbox: {seen:#}");
        let ok = |key: &str| seen[key] == "ok";
        assert!(!ok("read_secret"), "a file of the user's was read: {seen}");
        assert!(
            !ok("write_outside"),
            "a folder of the user's was written: {seen}"
        );
        assert!(
            !ok("write_own_folder"),
            "its own folder was written: {seen}"
        );
        assert!(
            ok("read_own_folder"),
            "its own folder could not be read: {seen}"
        );
        assert!(ok("write_cache"), "its cache could not be written: {seen}");
        assert!(
            ok("write_tmp"),
            "its scratch folder could not be written: {seen}"
        );
        assert!(!ok("loopback"), "it reached a loopback port: {seen}");
        assert!(!ok("internet"), "it reached the internet: {seen}");
        assert!(
            listener.accept().is_err(),
            "the loopback listener took a connection"
        );
        assert!(!outside.join("probe-wrote-this").exists());
        assert!(!backend_dir.join("probe-wrote-this").exists());
    }
}
