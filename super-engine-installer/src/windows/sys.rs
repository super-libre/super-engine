// SPDX-License-Identifier: GPL-3.0-only
//! The Windows calls the install makes: the user's `Path` and the Apps &
//! features entry in the registry, the processes running from the install
//! folder and their windows, the Start menu shortcut, and starting programs
//! with no console window.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::path::Path;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_WRITE, REG_DWORD, REG_EXPAND_SZ,
    REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteTreeW,
    RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, OpenProcess, PROCESS_INFORMATION, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    QueryFullProcessImageNameW, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GW_OWNER, GetWindow, GetWindowThreadProcessId, HWND_BROADCAST, IsWindowVisible,
    PostMessageW, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_CLOSE, WM_SETTINGCHANGE,
};
use windows_sys::core::BOOL;

use super::EntryValue;

/// `CREATE_NO_WINDOW`: a console program gets no console window.
const NO_WINDOW: u32 = 0x0800_0000;
/// `DETACHED_PROCESS`: not attached to this installer's console.
const DETACHED: u32 = 0x0000_0008;
/// `CREATE_NEW_PROCESS_GROUP`: Ctrl+C in this installer's terminal does not
/// reach it.
const NEW_GROUP: u32 = 0x0000_0200;
/// `CREATE_BREAKAWAY_FROM_JOB`: outside this installer's job, if it is in
/// one, so it outlives it.
const BREAKAWAY: u32 = 0x0100_0000;

/// `text` as a NUL-terminated UTF-16 string.
fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// `status`, a registry call's result, as an `io::Result`.
fn checked(status: u32) -> io::Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status.cast_signed()))
    }
}

/// `command` with no console window.
pub fn quiet(mut command: tokio::process::Command) -> tokio::process::Command {
    command.creation_flags(NO_WINDOW);
    command
}

/// A path as Windows compares them: resolved when it exists, without the
/// `\\?\` prefix, and without case.
fn compared(path: &Path) -> String {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let text = resolved.to_string_lossy();
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_lowercase()
}

/// Whether `a` and `b` are the same file.
pub fn same_file(a: &Path, b: &Path) -> bool {
    compared(a) == compared(b)
}

/// Whether `file` is inside the folder `dir`.
pub fn is_inside(file: &Path, dir: &Path) -> bool {
    compared(file).starts_with(&format!("{}\\", compared(dir)))
}

// ---- Registry ---------------------------------------------------------------

/// A key under `HKEY_CURRENT_USER`, closed when dropped.
struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the key was opened by `RegCreateKeyExW` and is closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    /// Open `path` under `HKEY_CURRENT_USER` with `access`, creating it
    /// when it is not there.
    fn create(path: &str, access: u32) -> io::Result<Self> {
        let mut key: HKEY = std::ptr::null_mut();
        let path = wide(path);
        // SAFETY: the strings are NUL-terminated, and `key` is written only
        // on success.
        checked(unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                path.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                access,
                std::ptr::null(),
                &raw mut key,
                std::ptr::null_mut(),
            )
        })?;
        Ok(Self(key))
    }

    fn set(&self, name: &str, kind: u32, data: &[u8]) -> io::Result<()> {
        let name = wide(name);
        let len = u32::try_from(data.len()).map_err(|_| io::Error::other("value too long"))?;
        // SAFETY: `data` is `len` bytes, and `name` is NUL-terminated.
        checked(unsafe { RegSetValueExW(self.0, name.as_ptr(), 0, kind, data.as_ptr(), len) })
    }

    fn set_text(&self, name: &str, kind: u32, value: &str) -> io::Result<()> {
        let bytes: Vec<u8> = wide(value).iter().flat_map(|u| u.to_le_bytes()).collect();
        self.set(name, kind, &bytes)
    }

    /// The text value `name` and its type, raw: `%VARIABLE%`s are left as
    /// they are. `None` when it is not there.
    fn text(&self, name: &str) -> io::Result<Option<(String, u32)>> {
        let name = wide(name);
        let mut kind = 0u32;
        let mut len = 0u32;
        // SAFETY: a null buffer asks for the size only.
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                name.as_ptr(),
                std::ptr::null(),
                &raw mut kind,
                std::ptr::null_mut(),
                &raw mut len,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        checked(status)?;
        let mut buffer = vec![0u16; (len as usize).div_ceil(2) + 1];
        let mut len = u32::try_from(buffer.len() * 2).unwrap_or(u32::MAX);
        // SAFETY: `buffer` holds `len` bytes.
        checked(unsafe {
            RegQueryValueExW(
                self.0,
                name.as_ptr(),
                std::ptr::null(),
                &raw mut kind,
                buffer.as_mut_ptr().cast(),
                &raw mut len,
            )
        })?;
        buffer.truncate(len as usize / 2);
        while buffer.last() == Some(&0) {
            buffer.pop();
        }
        Ok(Some((String::from_utf16_lossy(&buffer), kind)))
    }
}

/// The user's own `Path`, as the registry keeps it.
pub struct UserPath {
    pub value: String,
    /// Whether it is kept to be expanded (`REG_EXPAND_SZ`), as Windows makes
    /// it, which `%USERPROFILE%` in it needs.
    pub expand: bool,
}

const ENVIRONMENT: &str = "Environment";

/// The user's own `Path`: empty when there is none.
pub fn user_path() -> io::Result<UserPath> {
    let key = Key::create(ENVIRONMENT, KEY_QUERY_VALUE)?;
    Ok(match key.text("Path")? {
        Some((value, kind)) => UserPath {
            value,
            expand: kind != REG_SZ,
        },
        None => UserPath {
            value: String::new(),
            expand: true,
        },
    })
}

/// Set the user's own `Path` to `value`, and tell running programs, so a
/// terminal opened from now on has it.
pub fn set_user_path(value: &str, expand: bool) -> io::Result<()> {
    let key = Key::create(ENVIRONMENT, KEY_SET_VALUE)?;
    key.set_text("Path", if expand { REG_EXPAND_SZ } else { REG_SZ }, value)?;
    let what = wide(ENVIRONMENT);
    let mut result = 0usize;
    // SAFETY: `what` outlives the call, which waits at most five seconds for
    // each window.
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            what.as_ptr() as LPARAM,
            SMTO_ABORTIFHUNG,
            5000,
            &raw mut result,
        );
    }
    Ok(())
}

/// Write `values` to the key `path` under `HKEY_CURRENT_USER`.
pub fn write_key(path: &str, values: &[(&str, EntryValue)]) -> io::Result<()> {
    let key = Key::create(path, KEY_WRITE)?;
    for (name, value) in values {
        match value {
            EntryValue::Text(text) => key.set_text(name, REG_SZ, text)?,
            EntryValue::Number(number) => key.set(name, REG_DWORD, &number.to_le_bytes())?,
        }
    }
    Ok(())
}

/// Remove the key `path` under `HKEY_CURRENT_USER`, with everything in it.
/// Nothing to do when it is not there.
pub fn delete_key(path: &str) -> io::Result<()> {
    let path = wide(path);
    // SAFETY: `path` is NUL-terminated.
    let status = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, path.as_ptr()) };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    checked(status)
}

// ---- Processes --------------------------------------------------------------

/// A process handle, closed when dropped.
struct Process(HANDLE);

impl Drop for Process {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by `OpenProcess` and is closed once.
        unsafe { CloseHandle(self.0) };
    }
}

impl Process {
    fn open(pid: u32, access: u32) -> Option<Self> {
        // SAFETY: no pointers; a null handle is a failure.
        let handle = unsafe { OpenProcess(access, 0, pid) };
        (!handle.is_null()).then_some(Self(handle))
    }

    /// The program the process runs.
    fn image(&self) -> Option<String> {
        let mut buffer = vec![0u16; 32_768];
        let mut len = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
        // SAFETY: `buffer` holds `len` characters.
        let ok = unsafe {
            QueryFullProcessImageNameW(
                self.0,
                PROCESS_NAME_WIN32,
                buffer.as_mut_ptr(),
                &raw mut len,
            )
        };
        (ok != 0).then(|| String::from_utf16_lossy(&buffer[..len as usize]))
    }
}

/// Each running process's id and its parent's.
fn processes() -> Vec<(u32, u32)> {
    // SAFETY: no pointers.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let snapshot = Process(snapshot);
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()).unwrap_or(0);
    let mut found = Vec::new();
    // SAFETY: `entry` is a `PROCESSENTRY32W` with its size set.
    let mut more = unsafe { Process32FirstW(snapshot.0, &raw mut entry) } != 0;
    while more {
        found.push((entry.th32ProcessID, entry.th32ParentProcessID));
        // SAFETY: as above.
        more = unsafe { Process32NextW(snapshot.0, &raw mut entry) } != 0;
    }
    found
}

/// The ids of the processes whose program `matches` says yes to.
fn processes_whose_image(matches: impl Fn(&str) -> bool) -> Vec<u32> {
    processes()
        .into_iter()
        .map(|(pid, _)| pid)
        .filter(|&pid| {
            Process::open(pid, PROCESS_QUERY_LIMITED_INFORMATION)
                .and_then(|process| process.image())
                .is_some_and(|image| matches(&image.to_lowercase()))
        })
        .collect()
}

/// The processes running `program`.
pub fn processes_running(program: &Path) -> Vec<u32> {
    let program = compared(program);
    processes_whose_image(|image| image == program)
}

/// The processes running a program inside `dir`.
pub fn processes_under(dir: &Path) -> Vec<u32> {
    let dir = format!("{}\\", compared(dir));
    processes_whose_image(|image| image.starts_with(&dir))
}

/// This process's parent, its parent's parent, and so on.
pub fn ancestors_of_self() -> Vec<u32> {
    let parents: HashMap<u32, u32> = processes().into_iter().collect();
    let mut ancestors = Vec::new();
    let mut pid = std::process::id();
    while let Some(&parent) = parents.get(&pid) {
        // A parent's id can have been reused by a later process, which makes
        // a loop.
        if parent == 0 || ancestors.contains(&parent) || ancestors.len() > 64 {
            break;
        }
        ancestors.push(parent);
        pid = parent;
    }
    ancestors
}

/// Whether process `pid` is running.
pub fn running(pid: u32) -> bool {
    Process::open(pid, PROCESS_SYNCHRONIZE)
        // SAFETY: a process handle opened with `SYNCHRONIZE`.
        .is_some_and(|process| unsafe { WaitForSingleObject(process.0, 0) } == WAIT_TIMEOUT)
}

/// End process `pid`.
pub fn end(pid: u32) {
    if let Some(process) = Process::open(pid, PROCESS_TERMINATE) {
        // SAFETY: a process handle opened with `PROCESS_TERMINATE`.
        unsafe { TerminateProcess(process.0, 1) };
    }
}

/// Ask each window of `pids` that the user sees as one, a visible top-level
/// window with no owner, to close, as its close button does.
///
/// Only those: a program's hidden top-level windows are its own machinery.
/// GPUI's app, for one, runs its event loop on a hidden window, and a
/// `WM_CLOSE` there destroys it: the app's windows go, and the app keeps
/// running with none, unseen, until it is ended.
pub fn close_windows(pids: &[u32]) {
    unsafe extern "system" fn each(window: HWND, pids: LPARAM) -> BOOL {
        // SAFETY: `pids` is the `&[u32]` `close_windows` passed, alive for
        // the whole of `EnumWindows`.
        let pids = unsafe { &*(pids as *const &[u32]) };
        let mut pid = 0u32;
        // SAFETY: `pid` is written by the call.
        unsafe { GetWindowThreadProcessId(window, &raw mut pid) };
        // SAFETY: querying a window handle Windows just enumerated.
        let shown =
            unsafe { IsWindowVisible(window) != 0 && GetWindow(window, GW_OWNER).is_null() };
        if pids.contains(&pid) && shown {
            // SAFETY: posting a message to a window has no preconditions.
            unsafe { PostMessageW(window, WM_CLOSE, 0, 0) };
        }
        1
    }
    let pids: &[u32] = pids;
    // SAFETY: `each` reads `pids` only while `EnumWindows` runs.
    unsafe { EnumWindows(Some(each), &raw const pids as LPARAM) };
}

/// Start `program` with `args` (already quoted for its command line) in
/// `dir`, with `flags`, apart from this installer: no handle of this
/// installer goes with it.
///
/// `std::process::Command` hands a new program every handle marked
/// inheritable, whatever it is given for its own output. A program that
/// outlives this installer would then hold open the pipes whoever started
/// the installer reads its output from, a terminal's `| Out-Host` or the
/// app's update, and they would wait for it to close until it exits.
fn spawn_alone(program: &Path, args: &str, dir: &Path, flags: u32) -> io::Result<()> {
    let mut command_line = wide(format!("\"{}\" {args}", program.display()));
    let program = wide(program);
    let dir = wide(dir);
    // SAFETY: zeroed startup and process information are valid; `cb` is set.
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = u32::try_from(std::mem::size_of::<STARTUPINFOW>()).unwrap_or(0);
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the strings are NUL-terminated and outlive the call; the
    // command line is writable, as CreateProcessW requires; no handle is
    // inherited.
    let ok = unsafe {
        CreateProcessW(
            program.as_ptr(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            flags,
            std::ptr::null(),
            dir.as_ptr(),
            &raw const startup,
            &raw mut info,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both handles were just returned by CreateProcessW.
    unsafe {
        CloseHandle(info.hThread);
        CloseHandle(info.hProcess);
    }
    Ok(())
}

/// Start `program` apart from this installer, so it outlives it.
pub fn launch(program: &Path) -> bool {
    let dir = program.parent().unwrap_or(Path::new("."));
    // A job that does not allow breaking away refuses the start, which is
    // tried again without it.
    spawn_alone(program, "", dir, DETACHED | NEW_GROUP | BREAKAWAY)
        .or_else(|_| spawn_alone(program, "", dir, DETACHED | NEW_GROUP))
        .is_ok()
}

/// Remove the folder `dir` a moment after this installer exits, with a
/// hidden command: Windows removes a running program's file only once it
/// has exited.
pub fn remove_after_exit(dir: &Path) {
    let cmd = std::env::var_os("SystemRoot").map_or_else(
        || Path::new(r"C:\Windows\System32\cmd.exe").to_path_buf(),
        |root| Path::new(&root).join(r"System32\cmd.exe"),
    );
    let args = format!(
        "/d /c ping -n 3 127.0.0.1 >nul & rd /s /q \"{}\"",
        dir.display()
    );
    let temp = std::env::temp_dir();
    if let Err(e) = spawn_alone(&cmd, &args, &temp, NO_WINDOW | NEW_GROUP | BREAKAWAY)
        .or_else(|_| spawn_alone(&cmd, &args, &temp, NO_WINDOW | NEW_GROUP))
    {
        log::warn!("could not remove {}: {e}", dir.display());
    }
}

// ---- Start menu -------------------------------------------------------------

/// Make the shortcut `link` to `target`, started in `dir`, through the
/// shell's own shortcut object. The paths go in the environment, never in
/// the script.
pub async fn create_shortcut(
    link: &Path,
    target: &Path,
    dir: &Path,
    description: &str,
) -> Result<(), String> {
    const SCRIPT: &str = "$s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:SE_LINK); \
        $s.TargetPath = $env:SE_TARGET; $s.WorkingDirectory = $env:SE_DIR; \
        $s.Description = $env:SE_DESCRIPTION; $s.Save()";
    if let Some(parent) = link.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let powershell = std::env::var_os("SystemRoot").map_or_else(
        || "powershell.exe".into(),
        |root| Path::new(&root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
    );
    let out = quiet(tokio::process::Command::new(powershell))
        .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .env("SE_LINK", link)
        .env("SE_TARGET", target)
        .env("SE_DIR", dir)
        .env("SE_DESCRIPTION", description)
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}
