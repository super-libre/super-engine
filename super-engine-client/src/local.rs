// SPDX-License-Identifier: GPL-3.0-only
//! The connection to a daemon's local endpoint: its Unix socket, or on
//! Windows the named pipe [`pipe_name`] derives from the same path.
//!
//! Every connection a client opens goes through [`connect`], so the two
//! platforms differ here and nowhere else. The HTTP on top is the same.
//!
//! [`pipe_name`]: super_engine_protocol::runtime::pipe_name

use std::path::Path;

/// A connected local stream.
#[cfg(unix)]
pub type LocalStream = tokio::net::UnixStream;
/// A connected local stream.
#[cfg(windows)]
pub type LocalStream = tokio::net::windows::named_pipe::NamedPipeClient;

/// Connect to the daemon serving `socket_path`.
///
/// # Errors
/// `NotFound` or `ConnectionRefused` when no daemon serves it, so a caller
/// can tell "not running" from other failures on every platform.
#[cfg(unix)]
pub async fn connect(socket_path: &Path) -> std::io::Result<LocalStream> {
    tokio::net::UnixStream::connect(socket_path).await
}

/// Connect to the daemon serving `socket_path`.
///
/// For a moment after the daemon accepts a connection, every instance of its
/// pipe can be taken, until it creates the next one. Opening the pipe then
/// fails with `ERROR_PIPE_BUSY`, so this waits and tries again, for up to
/// [`PIPE_BUSY_WAIT`].
///
/// # Errors
/// `NotFound` when no daemon serves the pipe, and the last error when every
/// instance stayed busy.
#[cfg(windows)]
pub async fn connect(socket_path: &Path) -> std::io::Result<LocalStream> {
    use tokio::net::windows::named_pipe::ClientOptions;
    /// `ERROR_PIPE_BUSY`.
    const PIPE_BUSY: i32 = 231;
    /// How long to wait between tries.
    const RETRY: std::time::Duration = std::time::Duration::from_millis(20);

    let name = super_engine_protocol::runtime::pipe_name(socket_path);
    let deadline = tokio::time::Instant::now() + PIPE_BUSY_WAIT;
    loop {
        match ClientOptions::new().open(&name) {
            Err(e)
                if e.raw_os_error() == Some(PIPE_BUSY)
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(RETRY).await;
            }
            result => return result,
        }
    }
}

/// How long [`connect`] waits for a free instance of a busy pipe.
#[cfg(windows)]
pub const PIPE_BUSY_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
