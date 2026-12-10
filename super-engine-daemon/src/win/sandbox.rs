// SPDX-License-Identifier: GPL-3.0-only
//! The `AppContainer` a subprocess backend runs in: its profile, the folders
//! it is let into, the pipe it serves, and starting it inside.
//!
//! An `AppContainer` process runs at low integrity with a SID of its own, and
//! Windows lets it open an object only when the object's ACL names that SID
//! (or every app container) as well as the user. Nothing in the user's
//! profile does, so the backend reaches only what the daemon grants it here:
//!
//! - its install folder, read and run, which holds its models too;
//! - its cache folder and its scratch folder, read and write;
//! - the pipe the daemon creates for it.
//!
//! It is given no capabilities, so it has no network, loopback included.
//! Each backend has a container of its own, named after the backend's folder,
//! so one backend's grants are no use to another.

use std::ffi::{OsStr, OsString, c_void};
use std::io;
use std::os::windows::io::AsRawHandle as _;
use std::path::Path;

use windows_sys::Win32::Foundation::{
    ERROR_SUCCESS, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LocalFree,
    SetHandleInformation,
};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, GetSecurityInfo, NO_MULTIPLE_TRUSTEE,
    SE_FILE_OBJECT, SE_WINDOW_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW, SetSecurityInfo,
    TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, FreeSid, GetSecurityDescriptorSacl, LABEL_SECURITY_INFORMATION,
    NO_INHERITANCE, PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_GENERIC_EXECUTE,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
    InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, ResumeThread,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject,
};

use super::job::KillOnCloseJob;
use super::security::SecurityDescriptor;
use super::{Handle, sid_string, wide};

/// `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)`: the profile was made before.
#[expect(
    clippy::cast_possible_wrap,
    reason = "an HRESULT is the bit pattern 0x800700B7"
)]
const PROFILE_EXISTS: i32 = 0x8007_00B7_u32 as i32;

/// The longest name an `AppContainer` profile may have.
const MAX_NAME: usize = 64;

/// The name of the `AppContainer` a backend installed in the folder named
/// `dir_name` runs in: `<slug>.backend.<dir_name>`, with every character an
/// `AppContainer` name may not hold as `-`.
///
/// A name may be 64 characters, of `-`, `_`, `.`, space, letters and digits.
/// One that would be longer keeps its start and ends in a hash of the whole,
/// so two long folder names never share a container.
#[must_use]
pub fn container_name(slug: &str, dir_name: &str) -> String {
    let full: String = format!("{slug}.backend.{dir_name}")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if full.len() <= MAX_NAME {
        return full;
    }
    // FNV-1a: stable across builds and platforms, unlike `DefaultHasher`.
    let hash = full.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    let suffix = format!(".{hash:016x}");
    format!("{}{suffix}", &full[..MAX_NAME - suffix.len()])
}

/// A backend's `AppContainer`: its profile, made if it was not there, and its
/// SID.
pub struct AppContainer {
    name: String,
    sid: PSID,
}

// SAFETY: the SID is read only after it is made, and freed once, on drop.
unsafe impl Send for AppContainer {}
// SAFETY: as above.
unsafe impl Sync for AppContainer {}

impl AppContainer {
    /// The container called `name`, its profile made now if it was not
    /// already. Needs no administrator rights: a profile is the user's own.
    ///
    /// # Errors
    /// When the profile can be neither made nor found.
    pub fn open(name: &str) -> io::Result<Self> {
        let wide_name = wide(name.as_ref());
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: the strings are NUL terminated; no capabilities are passed;
        // `sid` is an out pointer, freed with `FreeSid` on drop.
        let made = unsafe {
            CreateAppContainerProfile(
                wide_name.as_ptr(),
                wide_name.as_ptr(),
                wide_name.as_ptr(),
                std::ptr::null(),
                0,
                &raw mut sid,
            )
        };
        if made == PROFILE_EXISTS {
            // SAFETY: as above.
            let derived = unsafe {
                DeriveAppContainerSidFromAppContainerName(wide_name.as_ptr(), &raw mut sid)
            };
            if derived != 0 {
                return Err(io::Error::from_raw_os_error(derived));
            }
        } else if made != 0 {
            return Err(io::Error::from_raw_os_error(made));
        }
        Ok(Self {
            name: name.to_string(),
            sid,
        })
    }

    /// The container's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The container's SID in string form (`S-1-15-2-…`).
    ///
    /// # Errors
    /// When the SID cannot be converted.
    pub fn sid_string(&self) -> io::Result<String> {
        sid_string(self.sid)
    }

    /// Let the container read and run what is in `dir`, now and later.
    ///
    /// # Errors
    /// When the folder's ACL cannot be read or written.
    pub fn grant_read(&self, dir: &Path) -> io::Result<()> {
        grant(dir, self.sid, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE)
    }

    /// Let the container read, write and delete what is in `dir`, now and
    /// later. The folder is labeled low integrity, the level the container
    /// runs at, so its writes are not refused as writes up.
    ///
    /// # Errors
    /// When the folder's ACL or label cannot be read or written.
    pub fn grant_write(&self, dir: &Path) -> io::Result<()> {
        grant(
            dir,
            self.sid,
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | FILE_GENERIC_WRITE | DELETE,
        )?;
        label_low_integrity(dir)
    }

    /// Let the container use the daemon's window station and desktop, read
    /// only: what `user32.dll` needs to load at all. A process that may not
    /// open them fails as it starts, with `STATUS_DLL_INIT_FAILED`, before
    /// its `main` runs. It still cannot make a window, read another's, or
    /// send one input.
    ///
    /// # Errors
    /// When their ACLs cannot be read or written.
    pub fn grant_desktop(&self) -> io::Result<()> {
        use windows_sys::Win32::System::StationsAndDesktops::{
            DESKTOP_ENUMERATE, DESKTOP_READOBJECTS, GetProcessWindowStation, GetThreadDesktop,
        };
        use windows_sys::Win32::System::Threading::GetCurrentThreadId;
        /// `WINSTA_ENUMDESKTOPS | WINSTA_READATTRIBUTES |
        /// WINSTA_ACCESSGLOBALATOMS`.
        const WINDOW_STATION_READ: u32 = 0x0001 | 0x0002 | 0x0020;

        // SAFETY: plain calls; the handles they return are the process's
        // own and need no closing.
        let (station, desktop) = unsafe {
            (
                GetProcessWindowStation(),
                GetThreadDesktop(GetCurrentThreadId()),
            )
        };
        if station.is_null() || desktop.is_null() {
            return Err(io::Error::last_os_error());
        }
        grant_object(station, self.sid, WINDOW_STATION_READ)?;
        grant_object(desktop, self.sid, DESKTOP_READOBJECTS | DESKTOP_ENUMERATE)
    }

    /// Remove the profile of the container called `name`, when its backend
    /// is uninstalled. Removing one that is not there succeeds.
    ///
    /// # Errors
    /// When the profile is there and cannot be removed.
    pub fn remove(name: &str) -> io::Result<()> {
        let wide_name = wide(name.as_ref());
        // SAFETY: `wide_name` is NUL terminated.
        let removed = unsafe { DeleteAppContainerProfile(wide_name.as_ptr()) };
        if removed != 0 {
            return Err(io::Error::from_raw_os_error(removed));
        }
        Ok(())
    }
}

impl Drop for AppContainer {
    fn drop(&mut self) {
        // SAFETY: the SID came from the profile calls above, and is freed
        // once.
        unsafe { FreeSid(self.sid) };
    }
}

/// Add an entry allowing `sid` the `access` to `dir`, passed down to every
/// file and folder in it, to the folder's ACL.
fn grant(dir: &Path, sid: PSID, access: u32) -> io::Result<()> {
    let name = wide(dir.as_os_str());
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: *mut c_void = std::ptr::null_mut();
    // SAFETY: `name` is NUL terminated; `dacl` points into `descriptor`,
    // freed below.
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut dacl,
            std::ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(win32_error(status));
    }
    let entry = explicit_access(sid, access, SUB_CONTAINERS_AND_OBJECTS_INHERIT);
    let mut merged: *mut ACL = std::ptr::null_mut();
    // SAFETY: one entry; `dacl` is the folder's; `merged` is allocated by the
    // call and freed below.
    let status = unsafe { SetEntriesInAclW(1, &raw const entry, dacl, &raw mut merged) };
    // SAFETY: allocated by the system, and no longer read.
    unsafe { LocalFree(descriptor) };
    if status != ERROR_SUCCESS {
        return Err(win32_error(status));
    }
    // SAFETY: `name` is NUL terminated; `merged` is a valid ACL. Setting the
    // DACL this way passes its inheritable entries down to what `dir` holds.
    let status = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            merged,
            std::ptr::null(),
        )
    };
    // SAFETY: allocated by `SetEntriesInAclW`, and no longer read.
    unsafe { LocalFree(merged.cast()) };
    if status != ERROR_SUCCESS {
        return Err(win32_error(status));
    }
    Ok(())
}

/// Add an entry allowing `sid` the `access` to the window station or desktop
/// `object` to its ACL.
fn grant_object(object: HANDLE, sid: PSID, access: u32) -> io::Result<()> {
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: *mut c_void = std::ptr::null_mut();
    // SAFETY: `object` is live; `dacl` points into `descriptor`, freed below.
    let status = unsafe {
        GetSecurityInfo(
            object,
            SE_WINDOW_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut dacl,
            std::ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(win32_error(status));
    }
    let entry = explicit_access(sid, access, NO_INHERITANCE);
    let mut merged: *mut ACL = std::ptr::null_mut();
    // SAFETY: one entry; `dacl` is the object's; `merged` is allocated by the
    // call and freed below.
    let status = unsafe { SetEntriesInAclW(1, &raw const entry, dacl, &raw mut merged) };
    // SAFETY: allocated by the system, and no longer read.
    unsafe { LocalFree(descriptor) };
    if status != ERROR_SUCCESS {
        return Err(win32_error(status));
    }
    // SAFETY: `object` is live; `merged` is a valid ACL.
    let status = unsafe {
        SetSecurityInfo(
            object,
            SE_WINDOW_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            merged,
            std::ptr::null(),
        )
    };
    // SAFETY: allocated by `SetEntriesInAclW`, and no longer read.
    unsafe { LocalFree(merged.cast()) };
    if status != ERROR_SUCCESS {
        return Err(win32_error(status));
    }
    Ok(())
}

/// An ACL entry granting `sid` the `access`, passed down as `inheritance`
/// says.
fn explicit_access(sid: PSID, access: u32, inheritance: u32) -> EXPLICIT_ACCESS_W {
    EXPLICIT_ACCESS_W {
        grfAccessPermissions: access,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: inheritance,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.cast(),
        },
    }
}

/// Label `dir`, and what it holds, low integrity, so a low-integrity process
/// its ACL lets in may write there.
fn label_low_integrity(dir: &Path) -> io::Result<()> {
    let label = SecurityDescriptor::from_sddl("S:(ML;OICI;NW;;;LW)")?;
    let mut present = 0;
    let mut defaulted = 0;
    let mut sacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: the descriptor is live; the out pointers point into it.
    if unsafe {
        GetSecurityDescriptorSacl(
            label.as_ptr(),
            &raw mut present,
            &raw mut sacl,
            &raw mut defaulted,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let name = wide(dir.as_os_str());
    // SAFETY: `name` is NUL terminated; `sacl` points into `label`, alive
    // until the end of this function.
    let status = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
            sacl,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(win32_error(status));
    }
    Ok(())
}

/// A Win32 error code as an `io::Error`.
fn win32_error(code: u32) -> io::Error {
    #[expect(
        clippy::cast_possible_wrap,
        reason = "a Win32 error code, as io::Error takes it"
    )]
    io::Error::from_raw_os_error(code as i32)
}

/// The first instance of the pipe a backend serves, made by the daemon so
/// that it alone decides who may open it: this user, `SYSTEM`, and the
/// backend's container. Created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a
/// pipe of that name that someone else holds is an error, not a pipe shared
/// with them. The backend is handed this instance and makes the next ones.
pub struct BackendPipe(Handle);

impl BackendPipe {
    /// Create the pipe `name` for `container`.
    ///
    /// # Errors
    /// When the pipe exists already, or cannot be created.
    pub fn create(name: &str, container: &AppContainer) -> io::Result<Self> {
        let security = SecurityDescriptor::current_user_and_container(&container.sid_string()?)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
            lpSecurityDescriptor: security.as_ptr(),
            bInheritHandle: 0,
        };
        let wide_name = wide(name.as_ref());
        // SAFETY: `wide_name` is NUL terminated; `attributes` and the
        // descriptor it points to outlive the call.
        let pipe = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER,
                PIPE_BUFFER,
                0,
                &raw const attributes,
            )
        };
        if pipe == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(Handle(pipe)))
    }
}

impl BackendPipe {
    /// The pipe handle's value, which a handle handed down to a child keeps:
    /// what the backend is told to serve.
    #[must_use]
    pub fn handle_value(&self) -> usize {
        self.0.0 as usize
    }
}

/// The in and out buffer of each pipe instance: tokio's own default.
const PIPE_BUFFER: u32 = 65_536;

/// What [`start`] runs, and how.
pub struct Launch<'a> {
    /// The backend's executable.
    pub program: &'a Path,
    /// Its working folder.
    pub current_dir: &'a Path,
    /// Variables to set on top of the daemon's own.
    pub env: Vec<(OsString, OsString)>,
    /// Where its standard output and error go.
    pub log: &'a std::fs::File,
    /// The pipe it serves, handed down to it. Its handle's value, which
    /// [`BackendPipe::handle_value`] gives, is the same in the backend.
    pub pipe: &'a BackendPipe,
}

/// A process the daemon started in a container and a job.
pub struct ContainedProcess {
    process: Handle,
    pid: u32,
}

impl ContainedProcess {
    /// The process id.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Wait up to `timeout` for the process to exit, and return its exit
    /// code, or `None` when it is still running.
    #[must_use]
    pub fn wait(&self, timeout: std::time::Duration) -> Option<u32> {
        let millis = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
        // SAFETY: the process handle is live.
        if unsafe { WaitForSingleObject(self.process.0, millis) } != 0 {
            return None;
        }
        let mut code = 0u32;
        // SAFETY: the handle is live; `code` is an out pointer.
        (unsafe { GetExitCodeProcess(self.process.0, &raw mut code) } != 0).then_some(code)
    }
}

/// Start `launch.program` in `container`, inside `job`, with nothing but its
/// standard handles and its pipe handed down.
///
/// The process is created suspended and put in the job before it runs a
/// single instruction, so there is no moment in which it could outlive the
/// daemon.
///
/// # Errors
/// When the process cannot be created, put in the job, or started.
pub fn start(
    container: &AppContainer,
    job: &KillOnCloseJob,
    launch: &Launch<'_>,
) -> io::Result<ContainedProcess> {
    let log = launch.log.as_raw_handle();
    let pipe = launch.pipe.0.0;
    // Only these are handed down: the attribute below names them, and
    // inheritance is on for them only while the process is made.
    let handed_down = [log, pipe];
    let inherited = Inherited::new(&handed_down)?;

    let mut capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: container.sid,
        Capabilities: std::ptr::null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    let mut handles = [log, pipe];
    let attributes = AttributeList::new(2)?;
    attributes.set(
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
        (&raw mut capabilities).cast(),
        std::mem::size_of::<SECURITY_CAPABILITIES>(),
    )?;
    attributes.set(
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        handles.as_mut_ptr().cast(),
        std::mem::size_of_val(&handles),
    )?;

    // SAFETY: zeroed is a valid value for this plain-data struct.
    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb = u32::try_from(std::mem::size_of::<STARTUPINFOEXW>()).unwrap_or(0);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    // No standard input: a null handle reads as end of file.
    startup.StartupInfo.hStdInput = std::ptr::null_mut();
    startup.StartupInfo.hStdOutput = log;
    startup.StartupInfo.hStdError = log;
    startup.lpAttributeList = attributes.0.as_ptr().cast_mut().cast();

    let mut env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    env.extend(launch.env.iter().cloned());
    let mut block = environment_block(&env);
    let mut command_line = quoted(launch.program.as_os_str());
    let program = wide(launch.program.as_os_str());
    let current_dir = wide(launch.current_dir.as_os_str());

    // SAFETY: zeroed is a valid value for this plain-data struct.
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: every string is NUL terminated and outlives the call; the
    // startup info and its attribute list are live; `info` is an out pointer.
    let created = unsafe {
        CreateProcessW(
            program.as_ptr(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            CREATE_SUSPENDED
                | CREATE_NO_WINDOW
                | CREATE_UNICODE_ENVIRONMENT
                | EXTENDED_STARTUPINFO_PRESENT,
            block.as_mut_ptr().cast(),
            current_dir.as_ptr(),
            (&raw const startup).cast(),
            &raw mut info,
        )
    };
    let created_error = io::Error::last_os_error();
    drop(inherited);
    if created == 0 {
        return Err(created_error);
    }
    let process = Handle(info.hProcess);
    let thread = Handle(info.hThread);
    let kill = |e: io::Error| {
        // SAFETY: the handle is live; the process never ran.
        unsafe { TerminateProcess(process.0, 1) };
        e
    };
    job.assign_handle(process.0).map_err(kill)?;
    // SAFETY: the thread handle is live.
    if unsafe { ResumeThread(thread.0) } == u32::MAX {
        return Err(kill(io::Error::last_os_error()));
    }
    Ok(ContainedProcess {
        process,
        pid: info.dwProcessId,
    })
}

/// Handles marked inheritable for as long as this lives, and not after.
///
/// The process made while they are is handed only the ones its handle list
/// names. Another process the daemon starts in that moment, through an API
/// that hands down every inheritable handle, could get them too: that moment
/// is kept to the one call.
struct Inherited<'a>(&'a [HANDLE]);

impl<'a> Inherited<'a> {
    fn new(handles: &'a [HANDLE]) -> io::Result<Self> {
        for &handle in handles {
            // SAFETY: the handle is live.
            if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) }
                == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self(handles))
    }
}

impl Drop for Inherited<'_> {
    fn drop(&mut self) {
        for &handle in self.0 {
            // SAFETY: the handle is live.
            unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) };
        }
    }
}

/// A process and thread attribute list, deleted on drop.
struct AttributeList(Vec<u64>);

impl AttributeList {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0usize;
        // SAFETY: a size query with no list, as documented.
        unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), count, 0, &raw mut size) };
        let mut buf = vec![0u64; size.div_ceil(8)];
        // SAFETY: `buf` holds at least `size` bytes, aligned.
        if unsafe {
            InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(), count, 0, &raw mut size)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(buf))
    }

    /// Set `attribute` to the `size` bytes at `value`, which must outlive
    /// the list's use.
    fn set(&self, attribute: u32, value: *mut c_void, size: usize) -> io::Result<()> {
        // SAFETY: the list is initialized; `value` is live for `size` bytes.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.0.as_ptr().cast_mut().cast(),
                0,
                attribute as usize,
                value,
                size,
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        // SAFETY: the list was initialized, and is deleted once.
        unsafe { DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast()) };
    }
}

/// `env` as a Unicode environment block: `NAME=value` strings, each NUL
/// terminated, then one more NUL. A later entry for a name replaces an
/// earlier one; names compare without case, as Windows does.
fn environment_block(env: &[(OsString, OsString)]) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt as _;
    let mut merged: Vec<(OsString, OsString)> = Vec::new();
    for (key, value) in env {
        let upper = key.to_string_lossy().to_uppercase();
        merged.retain(|(k, _)| k.to_string_lossy().to_uppercase() != upper);
        merged.push((key.clone(), value.clone()));
    }
    // Windows wants the block sorted by name.
    merged.sort_by_key(|(k, _)| k.to_string_lossy().to_uppercase());
    let mut block = Vec::new();
    for (key, value) in merged {
        block.extend(key.encode_wide());
        block.push(u16::from(b'='));
        block.extend(value.encode_wide());
        block.push(0);
    }
    block.push(0);
    block
}

/// `program` quoted as the whole of a command line, NUL terminated.
fn quoted(program: &OsStr) -> Vec<u16> {
    let mut line = OsString::from("\"");
    line.push(program);
    line.push("\"");
    wide(&line)
}

#[cfg(test)]
mod tests {
    use super::container_name;

    #[test]
    fn a_container_is_named_after_the_backends_folder() {
        assert_eq!(
            container_name("super-voice", "app.super-voice.whisper"),
            "super-voice.backend.app.super-voice.whisper"
        );
        // A character a container name cannot hold becomes `-`.
        assert_eq!(container_name("x", "a b+c"), "x.backend.a-b-c");
    }

    #[test]
    fn a_long_name_is_cut_and_stays_distinct() {
        let a = container_name("super-voice", &"a".repeat(80));
        let b = container_name("super-voice", &format!("{}b", "a".repeat(79)));
        assert_eq!(a.len(), 64);
        assert_eq!(b.len(), 64);
        assert_ne!(a, b);
    }
}
