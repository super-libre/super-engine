// SPDX-License-Identifier: GPL-3.0-only
//! The record of which asset variant is installed in a backend directory.
//!
//! `backend.toml` lists every variant a release offers, so it cannot answer
//! "which one is on this machine". The install pipeline knows — it chose one —
//! and writes the answer here so the question survives a restart.
//!
//! This is what lets the offered device list be honest: a CUDA-only backend on
//! an AMD host installs its CPU variant, and a device list derived from this
//! record offers the CPU alone, where one derived from the manifest would
//! offer a GPU that cannot be used.

use serde::{Deserialize, Serialize};
use std::io::{Error, ErrorKind};
use std::path::{Path, PathBuf};
use super_engine_spec::manifest::Accel;
use super_engine_spec::registry::SelectedAsset;

/// Filename inside the backend directory. Sits beside `backend.toml`.
pub const RECORD_FILE: &str = "installed.json";

/// What a subprocess build staged in a folder says about itself: a
/// [`SelectedAsset`], written beside `backend.toml` by the step that builds
/// it. An install from a folder has no selection of its own to record, so it
/// records this one.
pub const BUILD_FILE: &str = "build.json";

/// What the install pipeline recorded about this backend directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    /// The asset variant that was downloaded and unpacked here. For a local
    /// import, what its [`BUILD_FILE`] said; with none, an asset naming no
    /// framework, which every reader takes as it takes no record.
    pub selected: SelectedAsset,
    /// The folder a local import was installed from. `None` for every other
    /// install, and in a record written before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_path: Option<PathBuf>,
}

/// Write the record into a staged backend directory. `local_path` is the
/// folder it was imported from, for a local import.
///
/// Called before the staging directory is swapped into place, so the record
/// lands atomically with the payload it describes and no reader can observe a
/// directory whose record disagrees with its binary.
///
/// # Errors
/// Returns an `io::Error` if the record cannot be serialized or the file
/// cannot be written.
pub fn write(dir: &Path, asset: &SelectedAsset, local_path: Option<&Path>) -> std::io::Result<()> {
    let record = Record {
        selected: asset.clone(),
        local_path: local_path.map(Path::to_path_buf),
    };
    let text = serde_json::to_vec_pretty(&record)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    std::fs::write(dir.join(RECORD_FILE), text)
}

/// Read the record, or `None` when there is none to read.
///
/// `None` is a normal answer, not an error: a backend installed before this
/// record existed has no file, and falls back to the manifest's declared
/// devices. A malformed file reads as absent for the same reason — a corrupt
/// record must not take a working backend out of the catalog.
#[must_use]
pub fn read(dir: &Path) -> Option<Record> {
    let text = std::fs::read_to_string(dir.join(RECORD_FILE)).ok()?;
    serde_json::from_str(&text).ok()
}

/// Read the [`BUILD_FILE`] in `dir`, or `None` when there is none.
///
/// Unlike a record, which the daemon wrote, this file is the backend
/// author's: one that cannot be used is an error they can fix.
///
/// # Errors
/// Returns an `io::Error` if the file is a symlink or cannot be read, does
/// not parse, or its `accel` is empty or names an unknown framework.
pub fn read_build(dir: &Path) -> std::io::Result<Option<SelectedAsset>> {
    let invalid = |message: String| Error::new(ErrorKind::InvalidData, message);
    let path = dir.join(BUILD_FILE);
    let meta = match path.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    // The policy of the copy that follows, said before anything is copied.
    if meta.file_type().is_symlink() {
        return Err(invalid(format!(
            "refusing to import symlink entry: {}",
            path.display()
        )));
    }
    let build: SelectedAsset = serde_json::from_slice(&std::fs::read(&path)?)?;
    if build.accel.is_empty() {
        return Err(invalid(
            "`accel` is empty, so it names no framework the build runs on".into(),
        ));
    }
    if let Some(unknown) = build.accel.iter().find(|a| a.parse::<Accel>().is_err()) {
        return Err(invalid(format!(
            "`accel` names `{unknown}`, which is not one of cpu, cuda, rocm, metal or vulkan"
        )));
    }
    Ok(Some(build))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asset(accel: &[&str]) -> SelectedAsset {
        SelectedAsset {
            target: "x86_64-unknown-linux-gnu".into(),
            accel: accel.iter().map(|a| (*a).to_string()).collect(),
            cuda_major: None,
            cuda_sm: None,
            cudnn: false,
        }
    }

    #[test]
    fn a_record_round_trips_through_the_backend_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(read(dir.path()).is_none(), "an empty dir has no record");
        write(dir.path(), &asset(&["cuda"]), None).expect("writes");
        let record = read(dir.path()).expect("reads back");
        assert_eq!(record.selected.accel, vec!["cuda".to_string()]);
        assert_eq!(record.local_path, None);
    }

    /// The folder is known even when the build in it is not.
    #[test]
    fn a_folder_that_names_no_framework_still_has_a_record() {
        let dir = tempfile::tempdir().expect("tempdir");
        let folder = Path::new("/home/someone/thing");
        write(dir.path(), &SelectedAsset::default(), Some(folder)).expect("writes");
        let record = read(dir.path()).expect("reads back");
        assert!(record.selected.accel.is_empty());
        assert_eq!(record.local_path.as_deref(), Some(folder));
    }

    #[test]
    fn a_malformed_record_reads_as_absent() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(RECORD_FILE), b"not json").expect("writes");
        assert!(
            read(dir.path()).is_none(),
            "a corrupt record must degrade to the manifest fallback, not fail the scan"
        );
    }

    /// A scalar `accel` is what a record written by an older daemon carries,
    /// and what a registry payload may still serve.
    #[test]
    fn a_scalar_accel_in_a_record_reads_as_a_one_element_list() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join(RECORD_FILE),
            br#"{"selected":{"target":"x86_64-unknown-linux-gnu","accel":"cuda"}}"#,
        )
        .expect("writes");
        let record = read(dir.path()).expect("reads back");
        assert_eq!(record.selected.accel, vec!["cuda".to_string()]);
        assert_eq!(record.local_path, None, "a record from before the field");
    }
}
