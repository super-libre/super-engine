// SPDX-License-Identifier: GPL-3.0-only
//! Windows: who is on the other end of the daemon's named pipe, the job a
//! backend runs in, and the handles, tokens and SIDs they are built from.
//!
//! - [`pipe`]: the daemon's named pipe, with an ACL that admits only this
//!   user and `SYSTEM`, and what the daemon learns about each client.
//! - [`security`]: the pipe's security descriptor, and the owner and ACL of
//!   a file the daemon trusts by its location.
//! - [`job`]: the job object a subprocess backend runs in.
//! - [`sandbox`]: the `AppContainer` a subprocess backend runs in.
//!
//! On Unix the kernel names a socket's peer (`SO_PEERCRED`). A named pipe
//! does the same through `GetNamedPipeClientProcessId`, and its client's user
//! is read from the connection by impersonating the client for one token
//! query.

#[cfg(feature = "subprocess")]
pub mod job;
pub mod pipe;
#[cfg(feature = "subprocess")]
pub mod sandbox;
pub mod security;

use std::io;
use std::path::PathBuf;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

/// An owned kernel handle, closed on drop.
struct Handle(HANDLE);

// SAFETY: a kernel handle is a process-wide value, usable from any thread.
unsafe impl Send for Handle {}
// SAFETY: as above; every call made with it is thread safe.
unsafe impl Sync for Handle {}

impl Handle {
    /// Take ownership of `handle`, or the last OS error when it is null.
    fn new(handle: HANDLE) -> io::Result<Self> {
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is ours and is closed once, here.
        unsafe { CloseHandle(self.0) };
    }
}

/// Open process `pid` with `access`.
fn open_process(pid: u32, access: u32) -> io::Result<Handle> {
    // SAFETY: a plain call; a null return is the error.
    Handle::new(unsafe { OpenProcess(access, 0, pid) })
}

/// A user's SID, kept in the `TOKEN_USER` it was read from.
struct UserSid(Vec<u64>);

impl UserSid {
    /// The user of `token`, which must be open for `TOKEN_QUERY`.
    fn of_token(token: HANDLE) -> io::Result<Self> {
        let mut len = 0u32;
        // SAFETY: a size query with no buffer, as documented. It fails with
        // `ERROR_INSUFFICIENT_BUFFER` and sets `len`.
        unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &raw mut len) };
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        // `u64`s, so the buffer is aligned for the `TOKEN_USER` it holds.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: `buf` holds at least `len` bytes.
        let ok = unsafe {
            GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &raw mut len)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(buf))
    }

    /// This process's user.
    fn current() -> io::Result<Self> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: the pseudo handle needs no closing; `token` is an out
        // pointer, closed by `Handle` below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Handle(token);
        Self::of_token(token.0)
    }

    fn psid(&self) -> PSID {
        // SAFETY: the buffer holds the `TOKEN_USER` `GetTokenInformation`
        // wrote, whose `Sid` points into the same buffer.
        unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    /// Whether `self` and `other` are the same user.
    fn is(&self, other: &Self) -> bool {
        // SAFETY: both SIDs point into live `TOKEN_USER` buffers.
        unsafe { EqualSid(self.psid(), other.psid()) != 0 }
    }

    /// The SID's string form, `S-1-5-21-…`.
    fn to_string_sid(&self) -> io::Result<String> {
        sid_string(self.psid())
    }
}

/// The string form of `sid`, `S-1-5-21-…`.
fn sid_string(sid: PSID) -> io::Result<String> {
    let mut out: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid` is valid; `out` is an out pointer, freed below.
    if unsafe { ConvertSidToStringSidW(sid, &raw mut out) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `out` is the NUL-terminated string the call above allocated.
    let string = unsafe { from_wide_nul(out) };
    // SAFETY: allocated by the system with `LocalAlloc`, and freed once.
    unsafe { LocalFree(out.cast()) };
    Ok(string)
}

/// The NUL-terminated UTF-16 string at `ptr`.
///
/// # Safety
/// `ptr` must point to a NUL-terminated UTF-16 string.
unsafe fn from_wide_nul(ptr: *const u16) -> String {
    let mut len = 0;
    // SAFETY: the caller promises a terminator, which ends the walk.
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: the `len` units before the terminator are the string.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// `s` as a NUL-terminated UTF-16 string, for a `W` function.
fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt as _;
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// This daemon's user, read once.
fn daemon_user() -> io::Result<&'static UserSid> {
    static USER: OnceLock<UserSid> = OnceLock::new();
    if let Some(user) = USER.get() {
        return Ok(user);
    }
    let user = UserSid::current()?;
    Ok(USER.get_or_init(|| user))
}

/// This daemon's user, as a string SID (`S-1-5-21-…`).
///
/// # Errors
/// When the daemon's own token cannot be read.
pub fn daemon_user_sid() -> io::Result<String> {
    daemon_user()?.to_string_sid()
}

/// Whether a process with this id is running. One this daemon may not open,
/// another user's, is running too: leaving its files is better than removing
/// a live process's.
#[cfg(feature = "wasm")]
#[must_use]
pub fn process_is_running(pid: u32) -> bool {
    use windows_sys::Win32::System::Threading::GetExitCodeProcess;
    /// `ERROR_INVALID_PARAMETER`: no process has this id.
    const NO_SUCH_PROCESS: i32 = 87;
    /// `STILL_ACTIVE`: the exit code of a process that has not exited.
    const STILL_ACTIVE: u32 = 259;

    match open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION) {
        Ok(process) => {
            let mut code = 0u32;
            // SAFETY: the handle is live; `code` is an out pointer.
            let asked = unsafe { GetExitCodeProcess(process.0, &raw mut code) } != 0;
            // A process that has exited can still be opened while a handle
            // to it is held somewhere.
            !asked || code == STILL_ACTIVE
        }
        Err(e) => e.raw_os_error() != Some(NO_SUCH_PROCESS),
    }
}

/// The full path of the executable process `pid` runs, as Windows reports it
/// (`QueryFullProcessImageNameW`).
///
/// The path follows the file: Windows refuses to delete or overwrite a
/// running executable, so the only way to put another file at its path is to
/// rename it away first, and then this reports the new name. A token bound
/// to the old path stops matching, as a Linux peer's `(deleted)` path does.
///
/// # Errors
/// When the process cannot be opened or asked: it has exited, or Windows
/// denies this daemon access to it, which is what an elevated process gets
/// from a daemon that is not elevated.
pub fn process_exe(pid: u32) -> io::Result<PathBuf> {
    let process = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    // The longest path Windows has, in UTF-16 units.
    let mut buf = vec![0u16; 32_768];
    let mut len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    // SAFETY: `buf` holds `len` UTF-16 units; `len` is updated to the length
    // written, without the terminator.
    let ok = unsafe {
        QueryFullProcessImageNameW(
            process.0,
            PROCESS_NAME_WIN32,
            buf.as_mut_ptr(),
            &raw mut len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(len as usize);
    Ok(PathBuf::from(String::from_utf16_lossy(&buf)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_process_is_its_own_user() {
        let me = UserSid::current().unwrap();
        assert!(me.is(daemon_user().unwrap()));
        assert!(me.to_string_sid().unwrap().starts_with("S-1-5-"));
    }

    #[test]
    fn this_process_runs_the_test_binary() {
        let exe = process_exe(std::process::id()).unwrap();
        assert_eq!(
            exe.canonicalize().unwrap(),
            std::env::current_exe().unwrap().canonicalize().unwrap()
        );
    }

    /// The case `process_exe` relies on to see a swapped executable: a
    /// running program renamed away reads as its new name.
    #[test]
    fn a_renamed_executable_reads_as_its_new_path() {
        use std::os::windows::process::CommandExt as _;
        /// No console window for the child.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("waits.exe");
        let system = std::env::var_os("SystemRoot").expect("%SystemRoot%");
        std::fs::copy(PathBuf::from(system).join(r"System32\PING.EXE"), &exe).unwrap();
        // Pings itself for a minute, long enough to rename it while it runs.
        let mut child = std::process::Command::new(&exe)
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        let before = process_exe(child.id());
        let moved = dir.path().join("moved.exe");
        let renamed = std::fs::rename(&exe, &moved);
        let after = process_exe(child.id());
        let _ = child.kill();
        let _ = child.wait();

        assert_eq!(before.unwrap().file_name().unwrap(), "waits.exe");
        renamed.unwrap();
        assert_eq!(after.unwrap().file_name().unwrap(), "moved.exe");
    }
}
