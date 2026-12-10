// SPDX-License-Identifier: GPL-3.0-only
//! The daemon's named pipe, and who is on the other end of each connection.

use std::io;
use std::os::windows::io::AsRawHandle as _;
use std::path::Path;

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::{RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_QUERY};
use windows_sys::Win32::System::Pipes::{
    GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, ImpersonateNamedPipeClient,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

use super::security::SecurityDescriptor;
use super::{Handle, UserSid, daemon_user};
use crate::http::PeerInfo;

/// The daemon's named-pipe listener. One instance of the pipe always waits
/// for the next client, as a Unix listener's backlog would.
pub struct PipeListener {
    name: String,
    security: SecurityDescriptor,
    next: NamedPipeServer,
}

impl PipeListener {
    /// Create the pipe [`pipe_name`] names for `socket_path`, open only to
    /// this user and `SYSTEM`, and to no other machine.
    ///
    /// The first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so
    /// when some other process already holds a pipe of this name, this fails
    /// instead of sharing it.
    ///
    /// [`pipe_name`]: super_engine_protocol::runtime::pipe_name
    ///
    /// # Errors
    /// When the pipe exists already, or cannot be created.
    pub fn bind(socket_path: &Path) -> io::Result<Self> {
        let name = super_engine_protocol::runtime::pipe_name(socket_path);
        let security = SecurityDescriptor::current_user_only()?;
        let next = create(&name, &security, true).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "cannot create the named pipe {name}: {e}. If another daemon is running, \
                     stop it first."
                ),
            )
        })?;
        Ok(Self {
            name,
            security,
            next,
        })
    }

    /// The pipe's name, for the log.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Wait for the next client, and return its connection with what the
    /// daemon knows about it.
    ///
    /// Cancel safe: a client that connects while another branch of a
    /// `select!` wins is still there on the next call.
    ///
    /// # Errors
    /// When the connect fails, or the next instance cannot be created.
    pub async fn accept(&mut self) -> io::Result<(NamedPipeServer, PeerInfo)> {
        self.next.connect().await?;
        let next = create(&self.name, &self.security, false)?;
        let connection = std::mem::replace(&mut self.next, next);
        let peer = peer_of(connection.as_raw_handle());
        Ok((connection, peer))
    }
}

/// Create one instance of the pipe `name`, with `security`, refusing remote
/// clients.
fn create(name: &str, security: &SecurityDescriptor, first: bool) -> io::Result<NamedPipeServer> {
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
        lpSecurityDescriptor: security.as_ptr(),
        bInheritHandle: 0,
    };
    // SAFETY: `attributes`, and the descriptor it points to, outlive the call.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(name, (&raw mut attributes).cast())
    }
}

/// What the daemon knows about the client on `pipe`: its process id, and
/// whether it runs as this daemon's user, as a [`PeerInfo`] the auth layer
/// reads like a Unix peer's.
fn peer_of(pipe: HANDLE) -> PeerInfo {
    let mut pid = 0u32;
    // SAFETY: `pipe` is a connected server end; `pid` is an out pointer.
    let pid = (unsafe { GetNamedPipeClientProcessId(pipe, &raw mut pid) } != 0 && pid != 0)
        .then_some(pid);
    let same_user = match client_user(pipe) {
        Ok(client) => daemon_user().is_ok_and(|me| me.is(&client)),
        Err(e) => {
            log::warn!("cannot read the user of pipe client pid {pid:?}: {e}; refusing it");
            false
        }
    };
    PeerInfo::pipe(pid, same_user)
}

/// The user the client on `pipe` runs as, read from the connection.
///
/// The daemon impersonates the client for as long as it takes to open its
/// token. That works whatever the client's integrity level, where opening an
/// elevated client's process from a daemon that is not elevated is refused.
/// The client connects at the identification level (tokio's default), which
/// lets the daemon read its token and nothing more.
fn client_user(pipe: HANDLE) -> io::Result<UserSid> {
    // SAFETY: `pipe` is a connected server end. The impersonation ends below,
    // before anything else runs on this thread.
    if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `token` is an out pointer. `OpenAsSelf` is 1: the token is
    // opened with the daemon's own rights, not the client's.
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &raw mut token) };
    let open_error = io::Error::last_os_error();
    // SAFETY: ends the impersonation started above.
    if unsafe { RevertToSelf() } == 0 {
        // This thread would go on running as the client. Microsoft's advice
        // is to end the process rather than carry on.
        log::error!(
            "cannot stop impersonating a pipe client: {}; exiting",
            io::Error::last_os_error()
        );
        std::process::abort();
    }
    if opened == 0 {
        return Err(open_error);
    }
    let token = Handle(token);
    UserSid::of_token(token.0)
}

/// Connect to the pipe a subprocess backend serves for `socket_path`, and
/// return it with the id of the process serving it.
///
/// For a moment after the backend accepts a connection, every instance of
/// its pipe can be taken. Opening it then fails with `ERROR_PIPE_BUSY`, so
/// this waits and tries again for up to a second, as a client's connect to
/// the daemon does.
///
/// # Errors
/// `NotFound` when nothing serves the pipe, the last error when every
/// instance stayed busy, or the error asking for the server's process id.
#[cfg(feature = "subprocess")]
pub async fn connect_backend(
    socket_path: &Path,
) -> io::Result<(tokio::net::windows::named_pipe::NamedPipeClient, u32)> {
    use tokio::net::windows::named_pipe::ClientOptions;
    /// `ERROR_PIPE_BUSY`.
    const PIPE_BUSY: i32 = 231;
    const BUSY_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
    const RETRY: std::time::Duration = std::time::Duration::from_millis(20);

    let name = super_engine_protocol::runtime::pipe_name(socket_path);
    let deadline = tokio::time::Instant::now() + BUSY_WAIT;
    let pipe = loop {
        match ClientOptions::new().open(&name) {
            Err(e)
                if e.raw_os_error() == Some(PIPE_BUSY)
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(RETRY).await;
            }
            result => break result?,
        }
    };
    let mut server = 0u32;
    // SAFETY: `pipe` is a connected client end; `server` is an out pointer.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &raw mut server) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((pipe, server))
}
