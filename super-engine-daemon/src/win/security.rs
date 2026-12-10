// SPDX-License-Identifier: GPL-3.0-only
//! Security descriptors: the one the daemon's pipe is created with, and the
//! owner and ACL of a file the daemon trusts by its location.

use std::ffi::c_void;
use std::io;
use std::path::Path;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, INHERIT_ONLY_ACE,
    OWNER_SECURITY_INFORMATION, PSID,
};

use super::{daemon_user, sid_string, wide};
use crate::auth::consent::FileAce;

/// A self-relative security descriptor, freed on drop.
pub struct SecurityDescriptor(*mut c_void);

// SAFETY: the descriptor is not changed after it is made; the kernel only
// reads it.
unsafe impl Send for SecurityDescriptor {}
// SAFETY: as above.
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    /// Full access for this user and `SYSTEM`, and for nobody else. The ACL
    /// is protected, so nothing is inherited into it.
    ///
    /// # Errors
    /// When this user's SID cannot be read.
    pub fn current_user_only() -> io::Result<Self> {
        let user = daemon_user()?.to_string_sid()?;
        Self::from_sddl(&format!("D:P(A;;GA;;;{user})(A;;GA;;;SY)"))
    }

    /// What [`current_user_only`](Self::current_user_only) allows, and read,
    /// write and new instances of the pipe for the `AppContainer` named by
    /// `container_sid`. The low integrity label lets the container, which
    /// runs at low integrity, write to it; the ACL still names everyone who
    /// may.
    ///
    /// # Errors
    /// When this user's SID cannot be read.
    #[cfg(feature = "subprocess")]
    pub fn current_user_and_container(container_sid: &str) -> io::Result<Self> {
        let user = daemon_user()?.to_string_sid()?;
        Self::from_sddl(&format!(
            "D:P(A;;GA;;;{user})(A;;GA;;;SY)(A;;GRGW;;;{container_sid})S:(ML;;NW;;;LW)"
        ))
    }

    /// The descriptor `sddl` describes.
    ///
    /// # Errors
    /// When `sddl` is not a valid descriptor.
    pub(super) fn from_sddl(sddl: &str) -> io::Result<Self> {
        let sddl = wide(sddl.as_ref());
        let mut descriptor: *mut c_void = std::ptr::null_mut();
        // SAFETY: `sddl` is NUL terminated; `descriptor` is an out pointer,
        // freed on drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    pub(super) fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the system with `LocalAlloc`, and freed once.
        unsafe { LocalFree(self.0) };
    }
}

/// The owner of the file at `path`, and its DACL (`None` for a null DACL,
/// which lets anyone do anything), with every SID in string form.
///
/// # Errors
/// When the file's security cannot be read.
pub fn file_owner_and_dacl(path: &Path) -> io::Result<(String, Option<Vec<FileAce>>)> {
    let name = wide(path.as_os_str());
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: *mut c_void = std::ptr::null_mut();
    // SAFETY: `name` is NUL terminated; the out pointers point into
    // `descriptor`, which is freed below once they are read.
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            std::ptr::null_mut(),
            &raw mut dacl,
            std::ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        #[expect(
            clippy::cast_possible_wrap,
            reason = "a Win32 error code, as io::Error takes it"
        )]
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let read = || -> io::Result<(String, Option<Vec<FileAce>>)> {
        let owner = sid_string(owner)?;
        let aces = if dacl.is_null() {
            None
        } else {
            // SAFETY: `dacl` points into `descriptor`, alive until below.
            Some(unsafe { aces(dacl) }?)
        };
        Ok((owner, aces))
    };
    let result = read();
    // SAFETY: allocated by the system with `LocalAlloc`, and freed once,
    // after every pointer into it was read.
    unsafe { LocalFree(descriptor) };
    result
}

/// The entries of `dacl` that allow or deny access, in order.
///
/// # Safety
/// `dacl` must point to a valid ACL.
unsafe fn aces(dacl: *const ACL) -> io::Result<Vec<FileAce>> {
    // SAFETY: zeroed is a valid value for this plain-data struct.
    let mut size: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `size` is the struct the information class names.
    let ok = unsafe {
        GetAclInformation(
            dacl,
            (&raw mut size).cast(),
            u32::try_from(std::mem::size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(u32::MAX),
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = Vec::new();
    for index in 0..size.AceCount {
        let mut ace: *mut c_void = std::ptr::null_mut();
        // SAFETY: `index` is below the ACL's count; `ace` is an out pointer
        // into the ACL.
        if unsafe { GetAce(dacl, index, &raw mut ace) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: every ACE starts with its header.
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        // An allowed and a denied ACE share a layout: header, mask, SID.
        let allows = match u32::from(header.AceType) {
            ACCESS_ALLOWED_ACE_TYPE => true,
            ACCESS_DENIED_ACE_TYPE => false,
            // Object and callback ACEs do not appear on a plain file; one
            // that did would not be read as granting anything.
            _ => continue,
        };
        // SAFETY: both types have this layout, checked above.
        let entry = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        let sid: PSID = (&raw const entry.SidStart).cast_mut().cast();
        out.push(FileAce {
            allows,
            inherit_only: u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0,
            sid: sid_string(sid)?,
            mask: entry.Mask,
        });
    }
    Ok(out)
}

/// `ACCESS_ALLOWED_ACE_TYPE`, from `winnt.h`.
const ACCESS_ALLOWED_ACE_TYPE: u32 = 0;
/// `ACCESS_DENIED_ACE_TYPE`, from `winnt.h`.
const ACCESS_DENIED_ACE_TYPE: u32 = 1;
