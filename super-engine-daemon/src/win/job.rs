// SPDX-License-Identifier: GPL-3.0-only
//! A job object that ties a backend's life to the daemon's.

use std::io;

use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;

use super::{Handle, open_process};

/// A job that kills every process in it when its last handle closes. The
/// daemon holds the only handle, so however the daemon exits, its backends
/// go with it.
pub struct KillOnCloseJob(Handle);

impl KillOnCloseJob {
    /// Create the job.
    ///
    /// # Errors
    /// When the job cannot be created or configured.
    pub fn new() -> io::Result<Self> {
        // SAFETY: an unnamed job with default security; a null return is the
        // error.
        let job = Handle::new(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) })?;
        // SAFETY: zeroed is a valid value for this plain-data struct.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `info` is the struct the information class names.
        let ok = unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
                    .unwrap_or(u32::MAX),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(job))
    }

    /// Put the process `process` is a handle to in the job. Every process it
    /// starts from then on is in the job too.
    ///
    /// # Errors
    /// When the process cannot be assigned.
    pub(super) fn assign_handle(
        &self,
        process: windows_sys::Win32::Foundation::HANDLE,
    ) -> io::Result<()> {
        // SAFETY: both handles are live.
        if unsafe { AssignProcessToJobObject(self.0.0, process) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Whether process `pid` is in the job.
    ///
    /// # Errors
    /// When the process cannot be opened or asked.
    pub fn contains(&self, pid: u32) -> io::Result<bool> {
        let process = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
        let mut inside = 0;
        // SAFETY: both handles are live; `inside` is an out pointer.
        if unsafe { IsProcessInJob(process.0, self.0.0, &raw mut inside) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(inside != 0)
    }

    /// Kill every process in the job now.
    pub fn terminate(&self) {
        // SAFETY: the job handle is live.
        unsafe { TerminateJobObject(self.0.0, 1) };
    }
}

#[cfg(test)]
mod tests {
    use super::KillOnCloseJob;

    /// A child put in the job is in it, and this process is not, and
    /// terminating the job ends the child.
    #[test]
    fn a_child_in_the_job_is_in_it_and_dies_with_it() {
        use std::os::windows::process::CommandExt as _;
        /// No console window for the child.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let job = KillOnCloseJob::new().unwrap();
        let mut child = std::process::Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        let assigned = {
            use std::os::windows::io::AsRawHandle as _;
            job.assign_handle(child.as_raw_handle())
        };
        let child_inside = job.contains(child.id());
        let self_inside = job.contains(std::process::id());
        job.terminate();
        let status = child.wait();

        assigned.unwrap();
        assert!(child_inside.unwrap());
        assert!(!self_inside.unwrap());
        assert!(!status.unwrap().success(), "the job's end killed the child");
    }
}
