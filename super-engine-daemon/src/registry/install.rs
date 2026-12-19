// SPDX-License-Identifier: GPL-3.0-only
//! Install pipeline. State machine: Resolving → Downloading → Verifying →
//! Extracting → Installing → Rescanning → Done | Failed.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use futures_util::StreamExt;
use ring::digest::SHA256;
use super_engine_spec::index::{IndexAsset, IndexBackend};
use super_engine_spec::installed_files::InstalledFiles;
use super_engine_spec::manifest::Manifest;
use super_engine_spec::product::Product;
use super_engine_spec::registry::events::{InstallError, InstallFailure, InstallPhase};
use thiserror::Error;
use tokio::fs;

use crate::download_stream::{StreamError, stream_body_to_writer};
use crate::registry::compat::{self, Selection};
use crate::registry::{installed, kept};
use super_engine_spec::verify::{
    MAX_MANIFEST_BYTES, sha256_matches, tar_budget_step, tar_entry_unsafe_reason, unpack_cap,
};

/// Absolute ceiling on a single downloaded asset when its size is not declared
/// in the index. Declared sizes are honored directly (plus a small margin).
const MAX_DOWNLOAD_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Slack allowed over a declared asset size before a download is rejected.
const DOWNLOAD_SIZE_MARGIN: u64 = 1024 * 1024;
/// The name of the shared staging root every install/update stages into
/// before the atomic swap: `<backends_dir>/.staging/<id>-<version>`. It is
/// a direct child of `backends_dir`, exactly like a backend's own install
/// directory, but it is never one itself — a directory scan over
/// `backends_dir` must always skip it explicitly rather than rely on its
/// manifest lookup happening to fail one level too shallow.
const STAGING_DIR_NAME: &str = ".staging";

/// The byte ceiling for a download given the index-declared `expected_size`
/// (0 when unknown).
fn download_cap(expected_size: u64) -> u64 {
    if expected_size == 0 {
        MAX_DOWNLOAD_BYTES
    } else {
        expected_size.saturating_add(DOWNLOAD_SIZE_MARGIN)
    }
}

#[derive(Debug, Error)]
pub enum PipelineError {
    #[error("network error: {0}")]
    Network(#[from] reqwest::Error),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("hash mismatch: expected `{expected}`, got `{actual}`")]
    HashMismatch { expected: String, actual: String },
    #[error("tarball contains unsafe entry: {0}")]
    TarUnsafe(String),
    #[error("download exceeds {limit} bytes")]
    TooLarge { limit: u64 },
}

impl PipelineError {
    #[must_use]
    pub fn as_typed(&self, phase: InstallPhase) -> (InstallPhase, InstallError) {
        match self {
            PipelineError::Network(_) => (phase, InstallError::DownloadFailed),
            PipelineError::HashMismatch { .. } => {
                (InstallPhase::Verifying, InstallError::AssetHashMismatch)
            }
            PipelineError::TarUnsafe(_) => (InstallPhase::Extracting, InstallError::TarballUnsafe),
            PipelineError::TooLarge { .. } => {
                (InstallPhase::Downloading, InstallError::DownloadFailed)
            }
            PipelineError::Io(_) => (phase, InstallError::InstallIoError),
        }
    }
}

pub struct Pipeline<F> {
    pub backends_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub http: reqwest::Client,
    pub on_progress: Arc<F>,
}

/// Run an install. `entry` and `selection` come from the registry client +
/// compat module. Returns the installed version on success.
///
/// # Errors
/// Returns an [`InstallFailure`] on failure, including an `Incompatible`
/// error if `selection` does not match an asset on `entry`.
pub async fn run<Prod: Product, F>(
    p: &Pipeline<F>,
    entry: &IndexBackend<Prod::IndexModel>,
    selection: &Selection,
) -> Result<String, InstallFailure>
where
    F: Fn(InstallPhase, Option<(u64, Option<u64>)>) + Send + Sync,
{
    use InstallPhase as P;

    (p.on_progress)(P::Resolving, None);

    let kind_subdir = match selection {
        Selection::Wasm => false,
        Selection::Subprocess { .. } => true,
        Selection::Incompatible { .. } | Selection::NeedsClientUpdate { .. } => {
            return Err(InstallFailure::new(
                P::Resolving,
                InstallError::Incompatible,
            ));
        }
    };

    // A selection that names no asset of the entry has nothing to install.
    let Some(selected) = compat::to_selected_asset(entry, selection) else {
        return Err(InstallFailure::new(
            P::Resolving,
            InstallError::Incompatible,
        ));
    };
    let pin = entry.manifest.as_ref();
    let dir_name = crate::registry::install_dir_name(entry);

    let staging = p
        .backends_dir
        .join(STAGING_DIR_NAME)
        .join(format!("{dir_name}-{}", entry.version));
    if staging.exists() {
        let _ = fs::remove_dir_all(&staging).await;
    }
    // A build of this release that an install of another framework's build
    // replaced was kept: moving it back is the whole install.
    let kept = match pin {
        Some(pin) => kept::find(&p.backends_dir, dir_name, &pin.sha256, &selected).await,
        None => None,
    };
    let toml_text = match kept.zip(pin) {
        Some((kept, pin)) => {
            log::info!(
                "Installing {} from the build kept at {}; nothing to download",
                entry.source,
                kept.display()
            );
            // From here the build is in staging: an install that fails
            // after this loses the kept copy, and the next one downloads it.
            stage_kept::<Prod>(&kept, &staging, entry, pin).await?
        }
        None => stage_download::<Prod, F>(p, entry, selection, &staging, kind_subdir, pin).await?,
    };

    // Record which variant this is. `backend.toml` lists them all, so without
    // this the daemon cannot tell a CUDA install from a CPU one after the fact.
    installed::write(&staging, &selected, None)
        .map_err(|e| PipelineError::Io(e).as_typed(P::Installing))?;

    (p.on_progress)(P::Installing, None);
    let final_path = p.backends_dir.join(dir_name);
    // Before anything else touches the filesystem outside `staging`: the
    // swap below replaces whatever sits at `final_path`, and `preserve_models`
    // moves model files out of the directory currently serving this `source`.
    // Bailing here leaves both of those untouched.
    ensure_dir_free_for::<Prod>(&final_path, &entry.source)?;
    let inherit_from = previous_dir_for::<Prod>(&p.backends_dir, &entry.source)
        .await
        .unwrap_or_else(|| final_path.clone());
    preserve_models::<Prod>(&staging, &inherit_from)
        .await
        .map_err(|e| PipelineError::Io(e).as_typed(P::Installing))?;
    // The build this replaces is kept when it is another framework's build of
    // the same release, so a switch back downloads nothing.
    let keep_to = kept::keep_destination(
        &p.backends_dir,
        dir_name,
        &final_path,
        toml_text.as_bytes(),
        &selected,
    )
    .await;
    swap_into_place(&staging, &final_path, keep_to.as_deref())
        .await
        .map_err(|e| PipelineError::Io(e).as_typed(P::Installing))?;
    kept::prune(&p.backends_dir, dir_name, toml_text.as_bytes()).await;

    (p.on_progress)(P::Rescanning, None);
    Ok(entry.version.clone())
}

/// Download and verify the build `selection` names, unpack it into
/// `staging`, and write the backend's own manifest beside it, returning the
/// manifest's text.
async fn stage_download<Prod: Product, F>(
    p: &Pipeline<F>,
    entry: &IndexBackend<Prod::IndexModel>,
    selection: &Selection,
    staging: &Path,
    kind_subdir: bool,
    pin: Option<&IndexAsset>,
) -> Result<String, InstallFailure>
where
    F: Fn(InstallPhase, Option<(u64, Option<u64>)>) + Send + Sync,
{
    use InstallPhase as P;

    let partial_name = format!(
        "{}-{}.{}.partial",
        entry.id,
        entry.version,
        if kind_subdir { "tar.gz" } else { "wasm" }
    );
    let partial_path = p.cache_dir.join(&partial_name);
    fs::create_dir_all(&p.cache_dir)
        .await
        .map_err(|e| PipelineError::Io(e).as_typed(P::Downloading))?;

    // Fetch the verified artifact into `partial_path`: a single download for a
    // wasm or single-file subprocess asset, or a per-part download +
    // concatenation for a multi-part subprocess archive.
    download_and_verify(p, entry, selection, &partial_path).await?;

    (p.on_progress)(P::Extracting, None);
    fs::create_dir_all(staging)
        .await
        .map_err(|e| PipelineError::Io(e).as_typed(P::Extracting))?;
    if kind_subdir {
        extract_tarball(&partial_path, staging).map_err(|e| e.as_typed(P::Extracting))?;
    } else {
        let dest = staging.join(&entry.entrypoint);
        fs::copy(&partial_path, &dest)
            .await
            .map_err(|e| PipelineError::Io(e).as_typed(P::Extracting))?;
    }
    let _ = fs::remove_file(&partial_path).await;

    // Install the backend's own manifest — the exact bytes pinned in the index,
    // verified here and written verbatim. Every installable entry carries a
    // pinned manifest asset; an entry without one is not installable. We never
    // trust whatever may have been packed inside the tarball.
    let pin = pin.ok_or_else(|| {
        InstallFailure::because(
            P::Installing,
            InstallError::ManifestInvalid,
            "the registry lists no backend manifest for it",
        )
    })?;
    let toml_text = fetch_verified_manifest::<Prod>(&p.http, entry, pin).await?;
    fs::write(staging.join("backend.toml"), &toml_text)
        .await
        .map_err(|e| PipelineError::Io(e).as_typed(P::Installing))?;
    Ok(toml_text)
}

/// Move the kept build at `kept` into `staging`, returning its manifest's
/// text. [`kept::find`] matched that manifest to the pin already; it is held
/// to the rest of what a downloaded one is held to here.
async fn stage_kept<Prod: Product>(
    kept: &Path,
    staging: &Path,
    entry: &IndexBackend<Prod::IndexModel>,
    pin: &IndexAsset,
) -> Result<String, InstallFailure> {
    use InstallPhase as P;
    let io = |e| PipelineError::Io(e).as_typed(P::Installing);

    if let Some(parent) = staging.parent() {
        fs::create_dir_all(parent).await.map_err(io)?;
    }
    fs::rename(kept, staging).await.map_err(io)?;
    let bytes = fs::read(staging.join("backend.toml")).await.map_err(io)?;
    verify_manifest_bytes::<Prod>(&bytes, &pin.sha256, entry)
}

/// Download the artifact `selection` names into `partial_path` and verify its
/// integrity: a single hashed download for a wasm or single-file subprocess
/// asset, or a per-part download + concatenation for a multi-part archive.
async fn download_and_verify<M, F>(
    p: &Pipeline<F>,
    entry: &IndexBackend<M>,
    selection: &Selection,
    partial_path: &Path,
) -> Result<(), (InstallPhase, InstallError)>
where
    F: Fn(InstallPhase, Option<(u64, Option<u64>)>) + Send + Sync,
{
    use InstallPhase as P;
    (p.on_progress)(P::Downloading, Some((0, None)));
    match selection {
        Selection::Wasm => {
            let a = entry
                .assets
                .wasm
                .as_ref()
                .ok_or((P::Resolving, InstallError::Incompatible))?;
            let actual = stream_download(&p.http, &a.url, a.size, partial_path, &p.on_progress)
                .await
                .map_err(|e| e.as_typed(P::Downloading))?;
            (p.on_progress)(P::Verifying, None);
            verify_asset_sha(&actual, &a.sha256, &entry.source, partial_path).await
        }
        Selection::Subprocess { index } => {
            let a = entry
                .assets
                .subprocess
                .get(*index)
                .ok_or((P::Resolving, InstallError::Incompatible))?;
            if a.parts.is_empty() {
                let url = a
                    .url
                    .as_deref()
                    .ok_or((P::Resolving, InstallError::Incompatible))?;
                let actual = stream_download(
                    &p.http,
                    url,
                    a.size.unwrap_or(0),
                    partial_path,
                    &p.on_progress,
                )
                .await
                .map_err(|e| e.as_typed(P::Downloading))?;
                (p.on_progress)(P::Verifying, None);
                verify_asset_sha(
                    &actual,
                    a.sha256.as_deref().unwrap_or(""),
                    &entry.source,
                    partial_path,
                )
                .await
            } else {
                // Multi-part: download each part, verify its SHA-256, and append
                // it to the partial `.tar.gz` (verification is inline, per part).
                download_verified_parts(&p.http, &a.parts, partial_path, &p.on_progress)
                    .await
                    .map_err(|e| e.as_typed(P::Downloading))?;
                (p.on_progress)(P::Verifying, None);
                Ok(())
            }
        }
        Selection::Incompatible { .. } | Selection::NeedsClientUpdate { .. } => {
            Err((P::Resolving, InstallError::Incompatible))
        }
    }
}

/// Import-from-dir variant: the operator provided `src_dir`, so the
/// download/verify/extract phases don't apply. We still go through the
/// stage-then-rename dance so the install dir flips atomically, and we still
/// emit Resolving/Installing/Rescanning so the UI surface matches the
/// registry path.
///
/// Symlinks inside `src_dir` are rejected (matching the registry tarball
/// path), so an imported dir cannot smuggle in a link whose target's bytes
/// would be copied into the backend-readable install dir.
///
/// # Errors
/// Returns an [`InstallFailure`] on filesystem failure.
///
/// # Panics
/// None.
pub async fn run_local<Prod: Product, F>(
    p: &Pipeline<F>,
    entry: &IndexBackend<Prod::IndexModel>,
    src_dir: &Path,
) -> Result<String, InstallFailure>
where
    F: Fn(InstallPhase, Option<(u64, Option<u64>)>) + Send + Sync,
{
    use InstallPhase as P;

    (p.on_progress)(P::Resolving, None);

    let staging = p.backends_dir.join(STAGING_DIR_NAME).join(format!(
        "{}-{}",
        crate::registry::install_dir_name(entry),
        entry.version
    ));
    if staging.exists() {
        let _ = fs::remove_dir_all(&staging).await;
    }
    fs::create_dir_all(&staging)
        .await
        .map_err(|e| PipelineError::Io(e).as_typed(P::Installing))?;

    let src = src_dir.to_path_buf();
    let dst = staging.clone();
    let kind = entry.kind.clone();
    let entrypoint = entry.entrypoint.clone();
    tokio::task::spawn_blocking(move || {
        copy_staged_backend(&src, &dst, &kind, &entrypoint)?;
        record_local_import(&src, &dst, &kind)
    })
    .await
    .map_err(|e| {
        PipelineError::Io(std::io::Error::other(format!("copy join: {e}"))).as_typed(P::Installing)
    })?
    .map_err(|e| PipelineError::Io(e).as_typed(P::Installing))?;

    (p.on_progress)(P::Installing, None);
    let final_path = p
        .backends_dir
        .join(crate::registry::install_dir_name(entry));
    // Before anything else touches the filesystem outside `staging`: the
    // swap below replaces whatever sits at `final_path`, and `preserve_models`
    // moves model files out of the directory currently serving this `source`.
    // Bailing here leaves both of those untouched.
    ensure_dir_free_for::<Prod>(&final_path, &entry.source)?;
    let inherit_from = previous_dir_for::<Prod>(&p.backends_dir, &entry.source)
        .await
        .unwrap_or_else(|| final_path.clone());
    preserve_models::<Prod>(&staging, &inherit_from)
        .await
        .map_err(|e| PipelineError::Io(e).as_typed(P::Installing))?;
    swap_into_place(&staging, &final_path, None)
        .await
        .map_err(|e| PipelineError::Io(e).as_typed(P::Installing))?;

    (p.on_progress)(P::Rescanning, None);
    Ok(entry.version.clone())
}

/// Copy a locally-staged backend into `dst`, taking only what the install
/// needs.
///
/// A `wasm` install *is* its manifest and its component — the two files [`run`]
/// writes for a registry install of that kind — so an import takes those and
/// ignores whatever sits beside them. That matters because the natural thing to
/// point `local_path` at is a source checkout, where the build tree and the
/// repository history dwarf the component by orders of magnitude and none of it
/// is ever read again.
///
/// A `subprocess` executable is not self-contained in the same way: it may need
/// siblings no manifest field declares — a bundled interpreter, shared
/// libraries — and the registry equivalent is an opaque tarball, so its tree is
/// copied whole. Two things are dropped, being the two that cannot be a runtime
/// dependency: VCS metadata, and any directory tagged as regenerable cache (see
/// [`is_cache_dir`]).
fn copy_staged_backend(
    src: &Path,
    dst: &Path,
    kind: &str,
    entrypoint: &str,
) -> std::io::Result<()> {
    if kind == "subprocess" {
        return copy_dir_recursive(src, dst);
    }
    // Joined onto a destination below, so it may not climb out of it. The
    // manifest parser guards `[[models.files]].destination` this way; the
    // entrypoint reaches the same join and gets the same guard.
    if !super_engine_spec::is_safe_relative_path(entrypoint) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("refusing to import unsafe entrypoint path: {entrypoint}"),
        ));
    }
    std::fs::create_dir_all(dst)?;
    // `installed.json` is optional here: a plain local import never had an
    // asset selection to record, so most source dirs won't carry one. When
    // one is present — e.g. the source dir is itself a copy of a previously
    // installed backend — carry it forward rather than dropping it.
    let record_file = crate::registry::installed::RECORD_FILE;
    for (name, required) in [
        ("backend.toml", true),
        (entrypoint, true),
        (record_file, false),
    ] {
        let from = src.join(name);
        let to = dst.join(name);
        let meta = match from.symlink_metadata() {
            Ok(meta) => meta,
            Err(e) if !required && e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        // Same policy as the tree copy: a link here would pull the target's
        // bytes into the install dir.
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("refusing to import symlink entry: {}", from.display()),
            ));
        }
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(&from, &to)?;
    }
    Ok(())
}

/// Record the local import copied from `src` into `dst`: the folder it came
/// from, and the build in it, when its `build.json` says which one it is.
/// That wins over an `installed.json` the folder carried, left there by an
/// earlier install, whose own folder is never this install's.
///
/// The build is read from the copy, so the record describes what was
/// installed even if the folder changed since it was checked. A `wasm`
/// backend has one build, and its `build.json` is not copied.
fn record_local_import(src: &Path, dst: &Path, kind: &str) -> std::io::Result<()> {
    let build = if kind == "subprocess" {
        installed::read_build(dst)?
    } else {
        None
    };
    let selected = build
        .or_else(|| installed::read(dst).map(|record| record.selected))
        .unwrap_or_default();
    installed::write(dst, &selected, Some(src))
}

/// Marker file of the [Cache Directory Tagging Specification][spec], which
/// Cargo writes into `target/`.
///
/// [spec]: https://bford.info/cachedir/
const CACHEDIR_TAG: &str = "CACHEDIR.TAG";

/// The line a well-formed [`CACHEDIR_TAG`] opens with, byte for byte. The
/// specification puts it at offset zero so a reader can identify the file
/// without parsing it.
const CACHEDIR_TAG_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Whether `dir` is tagged as regenerable cache, and so may be skipped.
///
/// This is what keeps an import from copying a build tree. Pointing
/// `local_path` at a source checkout is the normal way to test a backend, and
/// a Rust checkout's `target/` routinely runs to several gigabytes — for a
/// backend that downloads models into it while being tested, tens. Copying it
/// turns an install that should be a file copy into a minute of disk traffic,
/// and every byte of it is rebuildable output the backend never reads.
///
/// Keyed on the tag rather than on the name `target`, because the tag is the
/// directory declaring itself disposable. A backend that genuinely needs a
/// directory at runtime does not put that marker in it.
fn is_cache_dir(dir: &Path) -> bool {
    use std::io::Read;

    let Ok(mut file) = std::fs::File::open(dir.join(CACHEDIR_TAG)) else {
        return false;
    };
    let mut head = vec![0_u8; CACHEDIR_TAG_SIGNATURE.len()];
    // A short read is a malformed tag, so it fails the comparison rather than
    // matching a prefix of the signature.
    file.read_exact(&mut head).is_ok() && head == CACHEDIR_TAG_SIGNATURE
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        // Repository history is never a runtime dependency, and it is the
        // bulkiest thing a staged checkout carries after the build tree.
        if entry.file_name() == ".git" {
            continue;
        }
        let to = dst.join(entry.file_name());
        // `read_dir`'s file_type does not follow links, so this detects the
        // link itself. Reject it: copying would follow the link and pull the
        // target's bytes (e.g. `creds -> ~/.ssh/id_rsa`) into the install dir.
        // Matches the tarball path's symlink policy.
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("refusing to import symlink entry: {}", from.display()),
            ));
        }
        if ft.is_dir() {
            // The build tree, usually. Logged rather than silent: a user who
            // staged data there needs to know why it did not arrive.
            if is_cache_dir(&from) {
                log::info!("skipping cache directory {}", from.display());
                continue;
            }
            copy_dir_recursive(&from, &to)?;
        } else {
            std::fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

/// Scan the immediate children of `backends_dir` for the one whose manifest
/// declares `source`, skipping `exclude` (when given) and always skipping
/// [`STAGING_DIR_NAME`].
///
/// The `.staging` skip is an explicit rule, not an accident of directory
/// depth: a real staged install's manifest lives one level *deeper*
/// (`.staging/<id>-<version>/backend.toml`), so a naive scan happens to be
/// safe today only because `Manifest::load(backends_dir/.staging)` fails.
/// Callers that only read (like this one) would silently no-op if that
/// stopped being true; [`retire_previous_dir`], which calls `remove_dir_all`
/// on what this returns, would destroy the shared staging root instead. One
/// scan with one skip rule means there is nowhere for the two to drift apart.
///
/// A directory whose manifest will not parse is never a match: without a
/// readable `source` there is no evidence it is the same backend.
async fn find_serving<Prod: Product>(
    backends_dir: &Path,
    source: &str,
    exclude: Option<&Path>,
) -> Option<PathBuf> {
    let mut entries = tokio::fs::read_dir(backends_dir).await.ok()?;
    while let Ok(Some(entry)) = entries.next_entry().await {
        let dir = entry.path();
        if dir.file_name().is_some_and(|n| n == STAGING_DIR_NAME) {
            continue;
        }
        if exclude.is_some_and(|e| dir == e) || !dir.is_dir() {
            continue;
        }
        // A directory whose manifest is not this product's — one a product
        // this one replaced installed — still serves its source until an
        // update replaces it, and is found by it so the update inherits its
        // files and retires it.
        let serves = match Manifest::<Prod>::load(&dir) {
            Ok(m) => m.backend.source == source,
            Err(_) => InstalledFiles::load(&dir).is_some_and(|old| old.source == source),
        };
        if serves {
            return Some(dir);
        }
    }
    None
}

/// The directory currently serving `source`, if any — the one whose model
/// files a migrating install should inherit. Equals `final_path` for an
/// ordinary in-place update, where `final_path` is itself the directory
/// already serving `source`.
async fn previous_dir_for<Prod: Product>(backends_dir: &Path, source: &str) -> Option<PathBuf> {
    find_serving::<Prod>(backends_dir, source, None).await
}

/// Remove the directory that used to serve `source`, when the install just
/// landed somewhere else (a migration).
///
/// Called only after a successful swap, so the backend is already being
/// served from `keep` and removing the predecessor cannot take the last copy.
///
/// Returns the predecessor it found, or `None` when there was nothing to
/// retire. A failed `remove_dir_all` is logged but still reports the
/// predecessor: `keep` is the live directory either way, so a caller
/// repointing at it is right regardless, and the directory left behind is a
/// duplicate that the next refresh reconciles.
pub async fn retire_previous_dir<Prod: Product>(
    backends_dir: &Path,
    source: &str,
    keep: &Path,
) -> Option<PathBuf> {
    let dir = find_serving::<Prod>(backends_dir, source, Some(keep)).await?;
    match tokio::fs::remove_dir_all(&dir).await {
        Ok(()) => log::info!(
            "Retired {} after installing {source} into {}",
            dir.display(),
            keep.display()
        ),
        Err(e) => log::error!(
            "Failed to retire {}: {e}; it will be reconciled on a later refresh",
            dir.display()
        ),
    }
    // Builds kept under the old name are of the release it held, not the one
    // installed now.
    if let Some(name) = dir.file_name().and_then(|n| n.to_str())
        && let Err(e) = kept::remove_all(backends_dir, name).await
    {
        log::warn!("Could not drop the builds kept for {}: {e}", dir.display());
    }
    Some(dir)
}

/// Move model files that survive the replacement from the installed directory
/// into `staging`, returning the bytes moved.
///
/// Runs before the swap so the directory that lands is already complete and
/// the swap stays atomic. Both paths live under the backends directory, so the
/// moves are same-filesystem renames rather than multi-gigabyte copies.
///
/// A missing or unparseable manifest on either side carries nothing: without
/// both file lists there is no way to tell an unchanged file from a changed
/// one, and re-downloading is the safe answer.
///
/// `carry_over::carry` moves files one at a time with no rollback, so an I/O
/// error partway through (e.g. file 3 of 5) aborts this function — and the
/// install, before the swap — with files 1–2 already moved out of
/// `final_path` and into `staging`. The live directory at `final_path` keeps
/// serving but is now missing those files; the next model load re-downloads
/// them via `usable_existing`'s hash check, so nothing wrong is ever served.
///
/// The one gap that safety net does not cover: `run`/`run_local` unconditionally
/// wipe a stale `.staging/<id>-<version>` directory before reusing it, so an
/// ordinary "retry the same version" after a partial failure destroys the
/// very files this function already carried into it — a maintainer sees the
/// update "succeed" having silently re-downloaded weights it should have
/// preserved. This is a known, accepted gap (end state is still correct
/// content), not a bug to fix here.
async fn preserve_models<Prod: Product>(staging: &Path, final_path: &Path) -> std::io::Result<u64> {
    let Ok(new) = Manifest::<Prod>::load(staging) else {
        return Ok(0);
    };
    let keep = match Manifest::<Prod>::load(final_path) {
        Ok(old) => crate::registry::carry_over::survivors(&old, &new),
        // Installed by a product this one replaced: its manifest is not this
        // product's, but its files are still the ones on disk. Only the same
        // backend's are carried over.
        Err(_) => match InstalledFiles::load(final_path) {
            Some(old) if old.source == new.backend.source => {
                crate::registry::carry_over::survivors_from_installed(&old, &new)
            }
            _ => return Ok(0),
        },
    };
    if keep.is_empty() {
        return Ok(0);
    }
    let moved = crate::registry::carry_over::carry(final_path, staging, &keep).await?;
    log::info!(
        "Preserved {} model file(s) ({moved} bytes) across the update of {}",
        keep.len(),
        final_path.display()
    );
    Ok(moved)
}

/// Refuse to install over a directory that already serves a *different*
/// backend.
///
/// [`crate::registry::install_dir_name`] names `final_path` from the entry's
/// `backend_id`, and that value is only ever pinned to the backend it claims
/// to be on one route: the registry pins it to the `id` its `registry.toml`
/// row declares. A custom repository and a locally staged directory publish
/// whatever `[backend].id` their manifest declares, so either can name a
/// directory another backend is already installed in.
/// [`swap_into_place`] renames whatever sits there aside and deletes it, so
/// without this check an install could destroy an unrelated backend and the
/// multi-gigabyte model files under it. `source` is the identity the daemon
/// resolves backends and models by, so it is what identity is judged on here.
///
/// A directory whose manifest does not parse is not a claim of identity and
/// does not block the install: replacing a half-written or corrupt install is
/// the ordinary repair path, and refusing it would leave the user with no way
/// forward.
///
/// # Errors
/// Returns `(Installing, InstallDirConflict)` when `final_path` holds a
/// manifest declaring a different `source`.
fn ensure_dir_free_for<Prod: Product>(
    final_path: &Path,
    source: &str,
) -> Result<(), (InstallPhase, InstallError)> {
    let Ok(occupant) = Manifest::<Prod>::load(final_path) else {
        return Ok(());
    };
    if occupant.backend.source == source {
        return Ok(());
    }
    log::error!(
        "Refusing to install {source} into {}: that directory already serves {}",
        final_path.display(),
        occupant.backend.source
    );
    Err((InstallPhase::Installing, InstallError::InstallDirConflict))
}

/// Move `staging` into `final_path` as atomically as the filesystem allows:
/// move any existing dir aside to a `.old` sidecar, rename staging into place,
/// then delete the sidecar, or move it to `keep_to` when the build it holds is
/// kept ([`kept`]). A crash mid-swap leaves at most a recoverable
/// `<final>.old` rather than a missing backend; a rename failure rolls back.
async fn swap_into_place(
    staging: &Path,
    final_path: &Path,
    keep_to: Option<&Path>,
) -> std::io::Result<()> {
    let mut sidecar_os = final_path.as_os_str().to_owned();
    sidecar_os.push(".old");
    let sidecar = PathBuf::from(sidecar_os);

    let moved_aside = if final_path.exists() {
        let _ = fs::remove_dir_all(&sidecar).await; // clear any stale sidecar
        fs::rename(final_path, &sidecar).await?;
        true
    } else {
        false
    };

    match fs::rename(staging, final_path).await {
        Ok(()) => {
            if moved_aside {
                retire_sidecar(&sidecar, keep_to).await;
            }
            Ok(())
        }
        Err(e) => {
            if moved_aside {
                let _ = fs::rename(&sidecar, final_path).await;
            }
            Err(e)
        }
    }
}

/// Dispose of the directory a swap moved aside: keep it at `keep_to`, or
/// delete it. A build that cannot be kept is deleted; keeping it only saves a
/// download later.
async fn retire_sidecar(sidecar: &Path, keep_to: Option<&Path>) {
    if let Some(keep_to) = keep_to {
        let _ = fs::remove_dir_all(keep_to).await; // an older copy of the same build
        let kept = match keep_to.parent() {
            Some(parent) => fs::create_dir_all(parent).await,
            None => Ok(()),
        };
        match kept.and(fs::rename(sidecar, keep_to).await) {
            Ok(()) => {
                log::info!("Kept the replaced build at {}", keep_to.display());
                return;
            }
            Err(e) => log::warn!(
                "Could not keep the replaced build at {}: {e}",
                keep_to.display()
            ),
        }
    }
    let _ = fs::remove_dir_all(sidecar).await;
}

async fn stream_download<F>(
    http: &reqwest::Client,
    url: &str,
    expected_size: u64,
    dest: &Path,
    on_progress: &Arc<F>,
) -> Result<String, PipelineError>
where
    F: Fn(InstallPhase, Option<(u64, Option<u64>)>) + Send + Sync,
{
    let resp = http
        .get(url)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|e| {
            log::warn!(
                "install: download request failed ({url}){}: {e}",
                if e.is_timeout() { " [timeout]" } else { "" }
            );
            e
        })?;
    let total = resp.content_length();
    let cap = download_cap(expected_size);
    let mut file = tokio::fs::File::create(dest).await?;
    // Bound a server that streams past the index-declared size (or forever when
    // no size was declared) before it fills the disk.
    let mut bytes_done: u64 = 0;
    let result = stream_body_to_writer(
        resp,
        &mut file,
        Some(cap),
        || false,
        |n| {
            bytes_done += n;
            on_progress(InstallPhase::Downloading, Some((bytes_done, total)));
        },
    )
    .await;
    match result {
        Ok((_, sha)) => Ok(sha),
        Err(StreamError::TooLarge { limit }) => {
            let _ = tokio::fs::remove_file(dest).await;
            Err(PipelineError::TooLarge { limit })
        }
        Err(StreamError::Http(e)) => Err(PipelineError::Network(e)),
        Err(StreamError::Io(e)) => Err(PipelineError::Io(e)),
        // `should_cancel` is `|| false` here, so cancellation never occurs.
        Err(StreamError::Cancelled) => unreachable!("install download has no cancellation"),
    }
}

/// Verify a downloaded asset's SHA-256 against the index pin. An empty pin is
/// the custom-repo "unverified source" case (no index pre-computed a hash) —
/// TLS to the origin is then the only integrity guarantee.
async fn verify_asset_sha(
    actual: &str,
    expected: &str,
    source: &str,
    partial: &Path,
) -> Result<(), (InstallPhase, InstallError)> {
    if expected.is_empty() {
        log::warn!(
            "install({source}): no expected sha256; skipping asset verification (actual=`{actual}`)"
        );
        Ok(())
    } else if sha256_matches(actual, expected) {
        Ok(())
    } else {
        let _ = fs::remove_file(partial).await;
        Err((InstallPhase::Verifying, InstallError::AssetHashMismatch))
    }
}

/// Download each part in listed order, verifying its SHA-256, and append it to
/// `dest` — reconstituting the multi-part `.tar.gz` byte-for-byte. A bad part
/// removes the partial file and aborts. Progress spans the whole set.
async fn download_verified_parts<F>(
    http: &reqwest::Client,
    parts: &[IndexAsset],
    dest: &Path,
    on_progress: &Arc<F>,
) -> Result<(), PipelineError>
where
    F: Fn(InstallPhase, Option<(u64, Option<u64>)>) + Send + Sync,
{
    let total_expected: u64 = parts.iter().map(|p| p.size).sum();
    let mut out = tokio::fs::File::create(dest).await?;
    let mut overall: u64 = 0;
    for part in parts {
        let resp = http
            .get(&part.url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| {
                log::warn!(
                    "install: part request failed ({}){}: {e}",
                    part.url,
                    if e.is_timeout() { " [timeout]" } else { "" }
                );
                e
            })?;
        // Each part appends to the same `out`; progress spans the whole set.
        let cap = download_cap(part.size);
        let result = stream_body_to_writer(
            resp,
            &mut out,
            Some(cap),
            || false,
            |n| {
                overall += n;
                on_progress(
                    InstallPhase::Downloading,
                    Some((overall, Some(total_expected))),
                );
            },
        )
        .await;
        let actual = match result {
            Ok((_, actual)) => actual,
            Err(StreamError::TooLarge { limit }) => {
                drop(out);
                let _ = tokio::fs::remove_file(dest).await;
                return Err(PipelineError::TooLarge { limit });
            }
            Err(StreamError::Http(e)) => return Err(PipelineError::Network(e)),
            Err(StreamError::Io(e)) => return Err(PipelineError::Io(e)),
            Err(StreamError::Cancelled) => unreachable!("install download has no cancellation"),
        };
        if !part.sha256.is_empty() && !sha256_matches(&actual, &part.sha256) {
            drop(out);
            let _ = tokio::fs::remove_file(dest).await;
            return Err(PipelineError::HashMismatch {
                expected: part.sha256.clone(),
                actual,
            });
        }
    }
    Ok(())
}

fn extract_tarball(src: &Path, dest_dir: &Path) -> Result<(), PipelineError> {
    // Cap the uncompressed output relative to the (verified) compressed size so
    // a legitimate multi-GB bundle is allowed but a zip-bomb is not.
    let total_cap = unpack_cap(std::fs::metadata(src)?.len());
    // First pass: validate the archive (no unsafe entries) without unpacking.
    {
        let f = std::fs::File::open(src)?;
        let gz = flate2::read::GzDecoder::new(f);
        let mut archive = tar::Archive::new(gz);
        for entry in archive.entries()? {
            let entry = entry?;
            let path = entry.path()?;
            let s = path.to_string_lossy();
            if let Some(reason) =
                tar_entry_unsafe_reason(&s, entry.header().entry_type().is_symlink())
            {
                return Err(PipelineError::TarUnsafe(reason));
            }
        }
    }
    // Second pass: unpack with per-entry and total-output budgets so a small
    // archive cannot decompress into a disk-filling payload.
    let f = std::fs::File::open(src)?;
    let gz = flate2::read::GzDecoder::new(f);
    let mut archive = tar::Archive::new(gz);
    archive.set_preserve_permissions(true);
    archive.set_overwrite(true);
    let mut total: u64 = 0;
    for entry in archive.entries()? {
        let mut entry = entry?;
        total =
            tar_budget_step(entry.size(), total, total_cap).map_err(PipelineError::TarUnsafe)?;
        entry.unpack_in(dest_dir)?;
    }
    Ok(())
}

/// Download, verify, and validate the pinned `backend.toml` manifest asset,
/// returning the verified text to install verbatim.
///
/// The pinned hash already guarantees the bytes match what the indexer
/// validated; the remaining checks are defense in depth and enforce the
/// daemon's own invariants — the manifest must parse, pass runtime validation,
/// and declare a `source` and `entrypoint` consistent with the index entry, so
/// a backend cannot pin a manifest that claims another backend's identity or a
/// path that escapes its install dir.
async fn fetch_verified_manifest<Prod: Product>(
    http: &reqwest::Client,
    entry: &IndexBackend<Prod::IndexModel>,
    pin: &IndexAsset,
) -> Result<String, InstallFailure> {
    let bytes = download_manifest_bytes(http, &pin.url)
        .await
        .map_err(|e| e.as_typed(InstallPhase::Downloading))?;
    verify_manifest_bytes::<Prod>(&bytes, &pin.sha256, entry)
}

/// The pure verify step (no I/O): hash-check the bytes against the pin, then
/// parse, validate, and enforce identity/entrypoint consistency with the index
/// entry. Returns the verified manifest text.
fn verify_manifest_bytes<Prod: Product>(
    bytes: &[u8],
    pin_sha256: &str,
    entry: &IndexBackend<Prod::IndexModel>,
) -> Result<String, InstallFailure> {
    use crate::backends::validate_runtime;
    use InstallPhase as P;

    // An empty pin sha is the Custom-repo "unverified source" case (no index
    // pre-computed a hash): TLS to the origin is the only integrity guarantee,
    // mirroring the binary-asset path. The validation below still runs.
    if pin_sha256.is_empty() {
        log::warn!(
            "install({}): no manifest sha256; skipping hash verification (unverified source)",
            entry.source
        );
    } else {
        let actual = hex::encode(ring::digest::digest(&SHA256, bytes).as_ref());
        if !sha256_matches(&actual, pin_sha256) {
            return Err(InstallFailure::new(
                P::Verifying,
                InstallError::AssetHashMismatch,
            ));
        }
    }

    // The reason goes to the client as well as the log: "missing or invalid"
    // alone leaves the user nothing to act on.
    let reject = |reason: String| {
        log::warn!(
            "install({}): pinned manifest rejected: {reason}",
            entry.source
        );
        InstallFailure::because(P::Installing, InstallError::ManifestInvalid, reason)
    };
    let text = std::str::from_utf8(bytes)
        .map_err(|_| reject("its backend manifest is not valid UTF-8".to_string()))?
        .to_string();
    // `Manifest::parse` (not raw `toml::from_str`) so install-time verification
    // shares the canonical parser's safety guards — entrypoint + per-file
    // `destination` traversal rejection and the `file`-xor-`parts` / empty-`file`
    // normalization — instead of hand-reimplementing only a subset here. A future
    // guard added to `parse` then applies here automatically (audit 2 Tier 2 #11).
    let m = Manifest::<Prod>::parse(&text).map_err(|e| reject(e.to_string()))?;
    validate_runtime(&m).map_err(|e| reject(e.to_string()))?;
    if m.backend.source != entry.source {
        return Err(reject(format!(
            "its backend manifest names the source {}, not {}",
            m.backend.source, entry.source
        )));
    }
    // Index-consistency check only — the entrypoint's path safety is already
    // enforced by `Manifest::parse` above.
    if m.backend.entrypoint != entry.entrypoint {
        return Err(reject(format!(
            "its backend manifest names the entrypoint {}, and the registry {}",
            m.backend.entrypoint, entry.entrypoint
        )));
    }
    Ok(text)
}

/// Stream the manifest asset into memory, capped at [`MAX_MANIFEST_BYTES`].
async fn download_manifest_bytes(
    http: &reqwest::Client,
    url: &str,
) -> Result<Vec<u8>, PipelineError> {
    let resp = http.get(url).send().await?.error_for_status()?;
    let mut stream = resp.bytes_stream();
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if buf.len() as u64 + chunk.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(PipelineError::TooLarge {
                limit: MAX_MANIFEST_BYTES,
            });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::install_dir_name;
    use super_engine_spec::index::{IndexAssets, IndexSubprocessAsset};
    use super_engine_spec::test_product::{self, TestProduct};

    type IndexBackend = super_engine_spec::index::IndexBackend<test_product::IndexModel>;

    const PINNED_MANIFEST: &str = r#"
[backend]
source = "github.com/x/y"
name = "X"
version = "1.0.0"
kind = "subprocess"
entrypoint = "x"
contract = "v1"
description = "Test backend."

[[models]]
name = "m"
primary_language = "en"
supported_languages = ["en"]
supported_devices = ["cpu"]
"#;

    fn sha_hex(bytes: &[u8]) -> String {
        hex::encode(ring::digest::digest(&SHA256, bytes).as_ref())
    }

    #[test]
    fn pinned_manifest_verifies_and_installs_verbatim() {
        let entry = minimal_entry(); // source github.com/x/y, entrypoint "x"
        let bytes = PINNED_MANIFEST.as_bytes();
        let out = verify_manifest_bytes::<TestProduct>(bytes, &sha_hex(bytes), &entry)
            .expect("valid manifest");
        // The exact bytes are installed — no re-encoding.
        assert_eq!(out, PINNED_MANIFEST);
    }

    #[test]
    fn pinned_manifest_hash_mismatch_is_rejected() {
        let entry = minimal_entry();
        let err =
            verify_manifest_bytes::<TestProduct>(PINNED_MANIFEST.as_bytes(), "deadbeef", &entry)
                .unwrap_err();
        assert_eq!(err.error, InstallError::AssetHashMismatch);
    }

    #[test]
    fn pinned_manifest_identity_spoof_is_rejected() {
        let entry = minimal_entry(); // index says source github.com/x/y
        // A correctly-hashed manifest that claims a different identity must not
        // be installed under this entry's id.
        let spoofed = PINNED_MANIFEST.replace("github.com/x/y", "github.com/evil/z");
        let bytes = spoofed.as_bytes();
        let err = verify_manifest_bytes::<TestProduct>(bytes, &sha_hex(bytes), &entry).unwrap_err();
        assert_eq!(err.error, InstallError::ManifestInvalid);
    }

    /// A refused manifest says why, so the client can show more than "missing
    /// or invalid": here, the product rule the manifest broke.
    #[test]
    fn a_refused_manifest_carries_its_reason() {
        let entry = minimal_entry();
        let other = PINNED_MANIFEST.replace(
            "contract = \"v1\"",
            "contract = \"v1\"\nproduct = \"super-other\"",
        );
        assert_ne!(other, PINNED_MANIFEST, "the test named another product");
        let bytes = other.as_bytes();
        let err = verify_manifest_bytes::<TestProduct>(bytes, &sha_hex(bytes), &entry).unwrap_err();
        assert_eq!(err.error, InstallError::ManifestInvalid);
        assert_eq!(
            err.reason.as_deref(),
            Some("this backend is built for super-other, not super-test")
        );
        assert_eq!(
            err.to_string(),
            "this backend is built for super-other, not super-test",
            "the reason is what a client shows"
        );
    }

    #[test]
    fn pinned_manifest_unparseable_is_rejected() {
        let entry = minimal_entry();
        let bytes = b"this is not toml = = =";
        let err = verify_manifest_bytes::<TestProduct>(bytes, &sha_hex(bytes), &entry).unwrap_err();
        assert_eq!(err.error, InstallError::ManifestInvalid);
    }

    fn minimal_entry() -> IndexBackend {
        IndexBackend {
            id: "x".into(),
            backend_id: None,
            source: "github.com/x/y".into(),
            version: "1.0.0".into(),
            tag: "v1.0.0".into(),
            name: "X".into(),
            description: None,
            license: String::new(),
            kind: "subprocess".into(),
            contract: "v1".into(),
            min_client: None,
            entrypoint: "x".into(),
            allowed_hosts: vec![],
            online: false,
            supports_gpu: false,
            supports_cpu: true,
            supports: Vec::new(),
            models: vec![],
            secrets: vec![],
            options: vec![],
            assets: IndexAssets::default(),
            index_stale: None,
            manifest: None,
        }
    }

    fn index_entry(id: &str, backend_id: Option<&str>) -> IndexBackend {
        let mut e = minimal_entry();
        e.id = id.to_string();
        e.backend_id = backend_id.map(str::to_string);
        e
    }

    #[test]
    fn the_install_dir_is_the_backend_id_when_one_is_declared() {
        let e = index_entry("voxtral", Some("app.example.voxtral"));
        assert_eq!(install_dir_name(&e), "app.example.voxtral");
    }

    /// A custom-repository or local-directory install of a `v1` manifest that
    /// declares no id goes under the entry's `id`, which those routes derive
    /// from the backend's `source`.
    #[test]
    fn the_install_dir_falls_back_to_the_entry_id_without_a_backend_id() {
        let e = index_entry("voxtral", None);
        assert_eq!(install_dir_name(&e), "voxtral");
    }

    /// `backend_id` arrives from `index.json` over the network. Even if the
    /// registry-client boundary (`retain_safe_backends`) failed to sanitize
    /// it, `install_dir_name` must never hand back a value that would let the
    /// caller's `backends_dir.join(...)` escape the backends directory.
    #[test]
    fn install_dir_name_falls_back_when_backend_id_is_unsafe() {
        for unsafe_id in [
            "..",
            "../../../../home/jorge/.ssh",
            "/etc/passwd",
            "a/b",
            "",
        ] {
            let e = index_entry("voxtral", Some(unsafe_id));
            assert_eq!(
                install_dir_name(&e),
                "voxtral",
                "unsafe backend_id {unsafe_id:?} must not be used"
            );
        }
    }

    /// `.staging` is a legal path component, so a component-level safety
    /// check waves it through — but it names the shared staging root every
    /// install writes into, and resolving an install directory to it would
    /// point the swap at every in-flight install at once. `backend_id` is
    /// therefore held to the full `[backend].id` format rule, which
    /// `.staging` fails (a leading dot, and one segment).
    #[test]
    fn install_dir_name_rejects_the_shared_staging_root() {
        assert!(
            super_engine_spec::is_safe_component(".staging"),
            "the premise: a component-level check accepts .staging"
        );
        let e = index_entry("voxtral", Some(".staging"));
        assert_eq!(install_dir_name(&e), "voxtral");
    }

    /// More broadly: `index.json` is the only route into an install directory
    /// name that does not pass through `Manifest::parse`, so it must apply the
    /// same `[backend].id` rule rather than a looser one.
    #[test]
    fn install_dir_name_rejects_a_malformed_backend_id() {
        for malformed in [
            ".staging",
            "voxtral",
            "app.voxtral",
            "App.Example.Voxtral",
            "app.example_x.voxtral",
            "app..voxtral",
            "app.example.voxtral-",
        ] {
            let e = index_entry("registry-key", Some(malformed));
            assert_eq!(
                install_dir_name(&e),
                "registry-key",
                "malformed backend_id {malformed:?} must not name a directory"
            );
        }
    }

    /// The same traversal cases, but proving the property that actually
    /// matters: joining the returned name onto the backends dir never
    /// produces a path outside it.
    #[test]
    fn install_dir_name_never_escapes_the_backends_dir_when_joined() {
        let backends_dir = Path::new("/var/lib/example/backends");
        for unsafe_id in ["..", "../../../../home/jorge/.ssh", "/etc/passwd", "a/b"] {
            let e = index_entry("voxtral", Some(unsafe_id));
            let joined = backends_dir.join(install_dir_name(&e));
            assert!(
                joined.starts_with(backends_dir),
                "backend_id {unsafe_id:?} escaped: {}",
                joined.display()
            );
        }
    }

    #[tokio::test]
    async fn run_rejects_unmatched_selection_without_panicking() {
        let entry = minimal_entry();
        let pipeline = Pipeline {
            backends_dir: std::env::temp_dir(),
            cache_dir: std::env::temp_dir(),
            http: reqwest::Client::new(),
            on_progress: Arc::new(|_, _| {}),
        };
        // Subprocess index out of range (empty assets) — must be Incompatible, not a panic.
        let err = run::<TestProduct, _>(&pipeline, &entry, &Selection::Subprocess { index: 0 })
            .await
            .unwrap_err();
        assert!(matches!(err.error, InstallError::Incompatible));
        // Wasm selection but the entry has no wasm asset.
        let err = run::<TestProduct, _>(&pipeline, &entry, &Selection::Wasm)
            .await
            .unwrap_err();
        assert!(matches!(err.error, InstallError::Incompatible));
    }

    #[test]
    fn download_cap_uses_declared_size_or_absolute_max() {
        assert_eq!(download_cap(0), MAX_DOWNLOAD_BYTES);
        assert_eq!(download_cap(1000), 1000 + DOWNLOAD_SIZE_MARGIN);
    }

    #[cfg(unix)]
    #[test]
    fn copy_dir_recursive_rejects_symlinks() {
        let src = tempfile::tempdir().unwrap();
        std::fs::write(src.path().join("real.txt"), b"hi").unwrap();
        std::os::unix::fs::symlink("/etc/hostname", src.path().join("link")).unwrap();
        let dst = tempfile::tempdir().unwrap();
        let err = copy_dir_recursive(src.path(), &dst.path().join("out")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    /// Lay out the shape an operator actually points `local_path` at: a source
    /// checkout, where the component sits beside a build tree and a `.git`.
    fn staged_checkout() -> tempfile::TempDir {
        let src = tempfile::tempdir().unwrap();
        std::fs::write(src.path().join("backend.toml"), b"stub").unwrap();
        std::fs::write(src.path().join("y.wasm"), b"component").unwrap();
        std::fs::write(src.path().join("README.md"), b"docs").unwrap();
        std::fs::create_dir_all(src.path().join("target/wasm32-wasip2/release")).unwrap();
        std::fs::write(
            src.path().join("target/wasm32-wasip2/release/y.wasm"),
            b"build tree",
        )
        .unwrap();
        std::fs::create_dir_all(src.path().join(".git/objects")).unwrap();
        std::fs::write(src.path().join(".git/objects/pack"), b"history").unwrap();
        src
    }

    /// A wasm install is its manifest and its component; an import copies those
    /// and nothing else. The build tree and the history beside them are what
    /// make a naive tree copy orders of magnitude larger than the install.
    #[test]
    fn wasm_import_copies_only_the_manifest_and_the_component() {
        let src = staged_checkout();
        let dst = tempfile::tempdir().unwrap();
        let out = dst.path().join("out");
        copy_staged_backend(src.path(), &out, "wasm", "y.wasm").unwrap();

        assert_eq!(std::fs::read(out.join("y.wasm")).unwrap(), b"component");
        assert!(out.join("backend.toml").is_file());
        let mut copied: Vec<_> = std::fs::read_dir(&out)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        copied.sort();
        assert_eq!(copied, ["backend.toml", "y.wasm"]);
    }

    /// A source dir that is itself a copy of a previously installed backend
    /// carries its `installed.json` forward instead of it being silently
    /// dropped, the one entry in the allowlist that is optional rather than
    /// required.
    #[test]
    fn local_import_carries_forward_an_existing_installed_json() {
        let src = staged_checkout();
        let record = br#"{"selected":{"target":"x86_64-unknown-linux-gnu","accel":["cuda"]}}"#;
        std::fs::write(
            src.path().join(crate::registry::installed::RECORD_FILE),
            record,
        )
        .unwrap();
        let dst = tempfile::tempdir().unwrap();
        let out = dst.path().join("out");
        copy_staged_backend(src.path(), &out, "wasm", "y.wasm").unwrap();

        assert_eq!(
            std::fs::read(out.join(crate::registry::installed::RECORD_FILE)).unwrap(),
            record
        );
    }

    /// `build.json` is what the build says about itself, so it wins over a
    /// record left in the folder by an earlier install. With no `build.json`
    /// that record is carried forward.
    #[test]
    fn subprocess_import_records_what_build_json_says() {
        let src = staged_checkout();
        let dst = tempfile::tempdir().unwrap();
        let out = dst.path().join("out");
        let import = || {
            copy_staged_backend(src.path(), &out, "subprocess", "y.wasm").unwrap();
            record_local_import(src.path(), &out, "subprocess").unwrap();
            installed::read(&out).unwrap().selected
        };
        assert!(import().accel.is_empty(), "nothing says what the build is");

        std::fs::write(
            src.path().join(crate::registry::installed::RECORD_FILE),
            br#"{"selected":{"target":"x86_64-unknown-linux-gnu","accel":"vulkan"}}"#,
        )
        .unwrap();
        assert_eq!(import().accel, ["vulkan"]);

        std::fs::write(
            src.path().join("build.json"),
            br#"{ "target": "x86_64-unknown-linux-gnu", "accel": "cuda", "cuda_major": 13 }"#,
        )
        .unwrap();
        let selected = import();
        assert_eq!(selected.target, "x86_64-unknown-linux-gnu");
        assert_eq!(selected.accel, ["cuda"]);
        assert_eq!(selected.cuda_major, Some(13));
    }

    /// The file can change between the check and the copy, so the copy is held
    /// to the same rules.
    #[test]
    fn subprocess_import_rejects_an_unusable_build_json() {
        let src = staged_checkout();
        std::fs::write(
            src.path().join("build.json"),
            br#"{ "target": "t", "accel": "opencl" }"#,
        )
        .unwrap();
        let dst = tempfile::tempdir().unwrap();
        let out = dst.path().join("out");
        copy_staged_backend(src.path(), &out, "subprocess", "y.wasm").unwrap();
        let err = record_local_import(src.path(), &out, "subprocess").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn wasm_import_ignores_build_json() {
        let src = staged_checkout();
        std::fs::write(
            src.path().join("build.json"),
            br#"{ "target": "t", "accel": "cuda" }"#,
        )
        .unwrap();
        let dst = tempfile::tempdir().unwrap();
        let out = dst.path().join("out");
        copy_staged_backend(src.path(), &out, "wasm", "y.wasm").unwrap();
        record_local_import(src.path(), &out, "wasm").unwrap();

        assert!(!out.join("build.json").exists());
        assert!(installed::read(&out).unwrap().selected.accel.is_empty());
    }

    /// A folder installed over an earlier install leaves nothing of the old
    /// record, and a saved choice the new build cannot run is not used.
    #[tokio::test]
    async fn run_local_replaces_the_record_of_the_build_it_replaces() {
        let root = tempfile::tempdir().unwrap();
        let staged = root.path().join("staged");
        std::fs::create_dir_all(&staged).unwrap();
        std::fs::write(
            staged.join("backend.toml"),
            r#"
[backend]
source = "github.com/x/y"
name = "Y"
version = "1.0.0"
kind = "subprocess"
entrypoint = "y"
contract = "v1"
description = "Test backend."
"#,
        )
        .unwrap();
        let exe = super_engine_spec::manifest::entrypoint_file_name("y", cfg!(windows));
        std::fs::write(staged.join(&*exe), b"#!/bin/sh\n").unwrap();

        let backends_dir = root.path().join("backends");
        let pipeline = Pipeline {
            backends_dir: backends_dir.clone(),
            cache_dir: root.path().join("cache"),
            http: reqwest::Client::new(),
            on_progress: Arc::new(|_, _| {}),
        };
        let offered = ["cuda".to_string(), "vulkan".to_string()];
        // What a model set to "cuda" runs on once the folder is installed.
        let install = async || {
            let entry = crate::registry::local_dir::resolve::<TestProduct>(&staged).unwrap();
            run_local::<TestProduct, _>(&pipeline, &entry, &staged)
                .await
                .unwrap();
            let accel = installed::read(&backends_dir.join("y"))
                .map(|record| record.selected.accel)
                .unwrap_or_default();
            crate::devices::effective_framework(Some("cuda"), &offered, &accel)
        };

        for framework in ["cuda", "vulkan"] {
            std::fs::write(
                staged.join("build.json"),
                format!(r#"{{ "target": "x86_64-unknown-linux-gnu", "accel": "{framework}" }}"#),
            )
            .unwrap();
            assert_eq!(install().await.as_deref(), Some(framework));
        }

        // With no record the backend is taken at its word again.
        std::fs::remove_file(staged.join("build.json")).unwrap();
        assert_eq!(install().await.as_deref(), Some("cuda"));
    }

    /// Every local import records its folder: whatever its kind, whether or not
    /// it says what its build is, and over the folder in a record it carried.
    #[test]
    fn a_local_import_records_the_folder_it_came_from() {
        for kind in ["subprocess", "wasm"] {
            let src = staged_checkout();
            let dst = tempfile::tempdir().unwrap();
            let out = dst.path().join("out");
            let import = || {
                copy_staged_backend(src.path(), &out, kind, "y.wasm").unwrap();
                record_local_import(src.path(), &out, kind).unwrap();
                installed::read(&out).unwrap()
            };
            assert_eq!(import().local_path.as_deref(), Some(src.path()), "{kind}");

            std::fs::write(
                src.path().join(installed::RECORD_FILE),
                br#"{"selected":{"target":"t","accel":"cpu"},"local_path":"/another/folder"}"#,
            )
            .unwrap();
            let record = import();
            assert_eq!(record.local_path.as_deref(), Some(src.path()), "{kind}");
            assert_eq!(record.selected.accel, ["cpu"], "{kind}");
        }
    }

    /// A subprocess executable may need siblings no manifest field declares, so
    /// its tree is taken whole — except the history, which cannot be one.
    ///
    /// The build tree here carries no `CACHEDIR.TAG`, so it is data as far as
    /// this copy can tell and is kept. That is the conservative half of the
    /// rule; the tagged half is below.
    #[test]
    fn subprocess_import_keeps_the_tree_but_drops_vcs_metadata() {
        let src = staged_checkout();
        let dst = tempfile::tempdir().unwrap();
        let out = dst.path().join("out");
        copy_staged_backend(src.path(), &out, "subprocess", "y.wasm").unwrap();

        assert!(out.join("README.md").is_file());
        assert!(out.join("target/wasm32-wasip2/release/y.wasm").is_file());
        assert!(!out.join(".git").exists());
    }

    /// Write the tag Cargo puts in `target/` so the directory is recognizable
    /// as regenerable cache.
    fn tag_as_cache(dir: &Path) {
        std::fs::write(
            dir.join(CACHEDIR_TAG),
            b"Signature: 8a477f597d28d172789f06886806bc55\n\
              # This file is a cache directory tag created by cargo.\n",
        )
        .unwrap();
    }

    /// The build tree is what makes importing a source checkout slow: it is
    /// gigabytes of rebuildable output that the backend never reads. Cargo
    /// tags it, so the import can leave it behind without guessing from the
    /// directory's name.
    #[test]
    fn subprocess_import_drops_a_tagged_build_tree() {
        let src = staged_checkout();
        tag_as_cache(&src.path().join("target"));
        let dst = tempfile::tempdir().unwrap();
        let out = dst.path().join("out");
        copy_staged_backend(src.path(), &out, "subprocess", "y.wasm").unwrap();

        assert!(!out.join("target").exists(), "the build tree was copied");
        // Everything the backend might actually need still arrives.
        assert!(out.join("y.wasm").is_file());
        assert!(out.join("backend.toml").is_file());
        assert!(out.join("README.md").is_file());
    }

    /// Only the real marker counts. A directory that merely has a file by that
    /// name is not making the claim, and dropping it would lose data.
    #[test]
    fn a_directory_is_cache_only_with_a_well_formed_tag() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!is_cache_dir(dir.path()), "no tag at all");

        std::fs::write(dir.path().join(CACHEDIR_TAG), b"not the signature").unwrap();
        assert!(!is_cache_dir(dir.path()), "wrong contents");

        // Shorter than the signature: a truncated tag must not match on a
        // prefix.
        std::fs::write(dir.path().join(CACHEDIR_TAG), b"Signature: 8a47").unwrap();
        assert!(!is_cache_dir(dir.path()), "truncated tag");

        tag_as_cache(dir.path());
        assert!(is_cache_dir(dir.path()), "the tag Cargo writes");
    }

    /// A tagged directory nested below the root is skipped too: a backend that
    /// vendors a sub-crate has one build tree per crate.
    #[test]
    fn a_nested_build_tree_is_dropped_as_well() {
        let src = staged_checkout();
        let nested = src.path().join("vendor/thing/target");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("artifact"), b"rebuildable").unwrap();
        tag_as_cache(&nested);
        std::fs::write(src.path().join("vendor/thing/keep.txt"), b"source").unwrap();

        let dst = tempfile::tempdir().unwrap();
        let out = dst.path().join("out");
        copy_staged_backend(src.path(), &out, "subprocess", "y.wasm").unwrap();

        assert!(out.join("vendor/thing/keep.txt").is_file());
        assert!(!out.join("vendor/thing/target").exists());
    }

    /// A nested entrypoint (`bin/qwen3-asr`) needs its parent created.
    #[test]
    fn wasm_import_creates_the_entrypoints_parent() {
        let src = tempfile::tempdir().unwrap();
        std::fs::write(src.path().join("backend.toml"), b"stub").unwrap();
        std::fs::create_dir(src.path().join("bin")).unwrap();
        std::fs::write(src.path().join("bin/y.wasm"), b"component").unwrap();
        let dst = tempfile::tempdir().unwrap();
        let out = dst.path().join("out");
        copy_staged_backend(src.path(), &out, "wasm", "bin/y.wasm").unwrap();
        assert_eq!(std::fs::read(out.join("bin/y.wasm")).unwrap(), b"component");
    }

    /// The entrypoint is joined onto the destination, so a traversing value
    /// would write outside the staging dir.
    #[test]
    fn wasm_import_rejects_an_escaping_entrypoint() {
        let src = tempfile::tempdir().unwrap();
        std::fs::write(src.path().join("backend.toml"), b"stub").unwrap();
        let dst = tempfile::tempdir().unwrap();
        let err = copy_staged_backend(
            src.path(),
            &dst.path().join("out"),
            "wasm",
            "../escaped.wasm",
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[cfg(unix)]
    #[test]
    fn wasm_import_rejects_a_symlinked_entrypoint() {
        let src = tempfile::tempdir().unwrap();
        std::fs::write(src.path().join("backend.toml"), b"stub").unwrap();
        std::os::unix::fs::symlink("/etc/hostname", src.path().join("y.wasm")).unwrap();
        let dst = tempfile::tempdir().unwrap();
        let err =
            copy_staged_backend(src.path(), &dst.path().join("out"), "wasm", "y.wasm").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    /// Defect 2: replacing a backend directory took its downloaded weights
    /// with it. The staged manifest declares the same file at the same URL, so
    /// the bytes move across instead of re-downloading.
    #[tokio::test]
    async fn preserve_models_moves_unchanged_weights_into_staging() {
        let root = tempfile::tempdir().unwrap();
        let staging = root.path().join(".staging/y-1.0.1");
        let final_path = root.path().join("y");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::create_dir_all(final_path.join("models/m")).unwrap();

        let toml = |version: &str| {
            format!(
                r#"
[backend]
    source     = "github.com/x/y"
    name       = "Y"
    version    = "{version}"
    kind       = "subprocess"
    entrypoint = "y"
    contract   = "v1"
    license    = "Apache-2.0"
    description = "Test backend."

[[assets.subprocess]]
    file   = "y.tar.gz"
    target = "x86_64-unknown-linux-gnu"
    accel  = ["cpu"]

[[models]]
    name                = "m"
    primary_language    = "en"
    supported_languages = ["en"]
    supported_devices   = ["cpu"]
    files = [
        {{ url = "https://h/a.bin", destination = "models/m/a.bin" }},
    ]
"#
            )
        };
        std::fs::write(final_path.join("backend.toml"), toml("1.0.0")).unwrap();
        std::fs::write(staging.join("backend.toml"), toml("1.0.1")).unwrap();
        std::fs::write(final_path.join("models/m/a.bin"), b"weights").unwrap();

        let moved = super::preserve_models::<TestProduct>(&staging, &final_path)
            .await
            .unwrap();
        assert_eq!(moved, 7);
        assert!(staging.join("models/m/a.bin").exists());
    }

    /// A backend a replaced product installed has a manifest this product
    /// refuses. Its update still keeps the weights already on disk, and finds
    /// the directory to inherit from — but only for the same backend.
    #[tokio::test]
    async fn an_update_keeps_the_weights_of_a_backend_a_replaced_product_installed() {
        let root = tempfile::tempdir().unwrap();
        let staging = root.path().join(".staging/y-1.0.1");
        let old_dir = root.path().join("old-y");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::create_dir_all(old_dir.join("models/m")).unwrap();
        // Another product's manifest, in a shape no product today accepts.
        let old = |source: &str| {
            format!(
                r#"
[backend]
    source   = "{source}"
    product  = "super-replaced"
    contract = "v4"

[[models]]
    name     = "m"
    provider = "Legacy"
    files = [
        {{ url = "https://h/a.bin", destination = "models/m/a.bin" }},
    ]
"#
            )
        };
        std::fs::write(
            staging.join("backend.toml"),
            r#"
[backend]
    source     = "github.com/x/y"
    name       = "Y"
    version    = "1.0.1"
    kind       = "subprocess"
    entrypoint = "y"
    contract   = "v1"
    license    = "Apache-2.0"
    description = "Test backend."

[[assets.subprocess]]
    file   = "y.tar.gz"
    target = "x86_64-unknown-linux-gnu"
    accel  = ["cpu"]

[[models]]
    name                = "m"
    primary_language    = "en"
    supported_languages = ["en"]
    supported_devices   = ["cpu"]
    files = [
        { url = "https://h/a.bin", destination = "models/m/a.bin" },
    ]
"#,
        )
        .unwrap();
        std::fs::write(old_dir.join("backend.toml"), old("github.com/x/y")).unwrap();
        std::fs::write(old_dir.join("models/m/a.bin"), b"weights").unwrap();
        assert!(
            Manifest::<TestProduct>::load(&old_dir).is_err(),
            "the old manifest is not this product's"
        );

        assert_eq!(
            super::previous_dir_for::<TestProduct>(root.path(), "github.com/x/y").await,
            Some(old_dir.clone()),
            "the update finds the directory serving its source"
        );
        let moved = super::preserve_models::<TestProduct>(&staging, &old_dir)
            .await
            .unwrap();
        assert_eq!(moved, 7);
        assert!(staging.join("models/m/a.bin").exists());

        // Another backend's files are never taken, whatever their names.
        let staging_b = root.path().join(".staging/z-1.0.1");
        std::fs::create_dir_all(&staging_b).unwrap();
        std::fs::copy(staging.join("backend.toml"), staging_b.join("backend.toml")).unwrap();
        std::fs::write(old_dir.join("backend.toml"), old("github.com/x/other")).unwrap();
        std::fs::create_dir_all(old_dir.join("models/m")).unwrap();
        std::fs::write(old_dir.join("models/m/a.bin"), b"weights").unwrap();
        let moved = super::preserve_models::<TestProduct>(&staging_b, &old_dir)
            .await
            .unwrap();
        assert_eq!(moved, 0);
    }

    #[tokio::test]
    async fn preserve_models_is_a_no_op_without_an_installed_manifest() {
        let root = tempfile::tempdir().unwrap();
        let staging = root.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let moved = super::preserve_models::<TestProduct>(&staging, &root.path().join("absent"))
            .await
            .unwrap();
        assert_eq!(moved, 0);
    }

    /// The other half of the predicate's contract at this integration layer:
    /// a file whose `url` changed between the two manifests must be left
    /// behind under the installed dir, not carried into staging, so the next
    /// model load re-downloads the new bytes instead of serving stale ones.
    #[tokio::test]
    async fn preserve_models_leaves_a_changed_url_behind() {
        let root = tempfile::tempdir().unwrap();
        let staging = root.path().join(".staging/y-1.0.1");
        let final_path = root.path().join("y");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::create_dir_all(final_path.join("models/m")).unwrap();

        let toml = |version: &str, url: &str| {
            format!(
                r#"
[backend]
    source     = "github.com/x/y"
    name       = "Y"
    version    = "{version}"
    kind       = "subprocess"
    entrypoint = "y"
    contract   = "v1"
    license    = "Apache-2.0"
    description = "Test backend."

[[assets.subprocess]]
    file   = "y.tar.gz"
    target = "x86_64-unknown-linux-gnu"
    accel  = ["cpu"]

[[models]]
    name                = "m"
    primary_language    = "en"
    supported_languages = ["en"]
    supported_devices   = ["cpu"]
    files = [
        {{ url = "{url}", destination = "models/m/a.bin" }},
    ]
"#
            )
        };
        std::fs::write(
            final_path.join("backend.toml"),
            toml("1.0.0", "https://h/a.bin"),
        )
        .unwrap();
        std::fs::write(
            staging.join("backend.toml"),
            toml("1.0.1", "https://h/a-v2.bin"),
        )
        .unwrap();
        std::fs::write(final_path.join("models/m/a.bin"), b"weights").unwrap();

        let moved = super::preserve_models::<TestProduct>(&staging, &final_path)
            .await
            .unwrap();
        assert_eq!(moved, 0);
        assert!(
            final_path.join("models/m/a.bin").exists(),
            "the old file must stay put so the daemon re-downloads the new URL"
        );
        assert!(!staging.join("models/m/a.bin").exists());
    }

    /// A backend directory holding `source`, with one downloaded weight file
    /// under it — the thing an unguarded swap would delete.
    fn occupied_backend_dir(dir: &Path, source: &str) {
        std::fs::create_dir_all(dir.join("models/m")).unwrap();
        std::fs::write(
            dir.join("backend.toml"),
            format!(
                r#"
[backend]
source = "{source}"
name = "Occupant"
version = "1.0.0"
kind = "subprocess"
entrypoint = "occupant"
contract = "v1"
description = "Test backend."
"#
            ),
        )
        .unwrap();
        std::fs::write(dir.join("models/m/a.bin"), b"expensive weights").unwrap();
    }

    #[test]
    fn ensure_dir_free_for_allows_an_update_of_the_same_backend() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("app.example.voxtral");
        occupied_backend_dir(&dir, "github.com/x/voxtral");
        ensure_dir_free_for::<TestProduct>(&dir, "github.com/x/voxtral")
            .expect("same source is an update");
    }

    /// Replacing a half-written or corrupt install is the ordinary repair
    /// path: a directory whose manifest does not parse makes no claim of
    /// identity, so it must not block an install.
    #[test]
    fn ensure_dir_free_for_allows_an_unreadable_directory() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("app.example.voxtral");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("backend.toml"), b"this is not toml = = =").unwrap();
        ensure_dir_free_for::<TestProduct>(&dir, "github.com/x/voxtral")
            .expect("a corrupt install is replaceable");

        let empty = root.path().join("brand-new");
        ensure_dir_free_for::<TestProduct>(&empty, "github.com/x/voxtral")
            .expect("a fresh install has no dir");
    }

    #[test]
    fn ensure_dir_free_for_refuses_a_directory_serving_another_backend() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("app.example.voxtral");
        occupied_backend_dir(&dir, "github.com/x/voxtral");
        let err = ensure_dir_free_for::<TestProduct>(&dir, "github.com/someone/thing").unwrap_err();
        assert_eq!(err.1, InstallError::InstallDirConflict);
    }

    /// The whole reason the guard exists. `install_dir_name` reads
    /// `backend_id`, which nothing pins to the backend that declares it on
    /// the local-dir route — an operator-staged `backend.toml` can name any
    /// `[backend].id` it likes. Landing on another backend's directory must
    /// fail the install outright, because `swap_into_place` would otherwise
    /// rename that directory aside and delete it, weights and all.
    #[tokio::test]
    async fn run_local_refuses_to_install_over_a_different_backend() {
        let root = tempfile::tempdir().unwrap();
        let backends_dir = root.path().join("backends");
        let victim = backends_dir.join("app.example.voxtral");
        occupied_backend_dir(&victim, "github.com/x/voxtral");
        let victim_manifest = std::fs::read(victim.join("backend.toml")).unwrap();

        // The staged import: a different backend, but claiming Voxtral's
        // install directory via `backend_id`.
        let staged = root.path().join("staged");
        std::fs::create_dir_all(&staged).unwrap();
        std::fs::write(
            staged.join("backend.toml"),
            r#"
[backend]
source = "github.com/someone/thing"
id = "app.example.voxtral"
name = "Thing"
version = "9.9.9"
kind = "subprocess"
entrypoint = "thing"
contract = "v1"
description = "Test backend."
"#,
        )
        .unwrap();
        std::fs::write(staged.join("thing"), b"#!/bin/sh\n").unwrap();

        let mut entry = minimal_entry();
        entry.id = "thing".into();
        entry.backend_id = Some("app.example.voxtral".into());
        entry.source = "github.com/someone/thing".into();
        entry.entrypoint = "thing".into();

        let pipeline = Pipeline {
            backends_dir: backends_dir.clone(),
            cache_dir: root.path().join("cache"),
            http: reqwest::Client::new(),
            on_progress: Arc::new(|_, _| {}),
        };
        let err = run_local::<TestProduct, _>(&pipeline, &entry, &staged)
            .await
            .expect_err("installing over another backend must be refused");

        assert_eq!(err.error, InstallError::InstallDirConflict);
        assert_eq!(err.phase, InstallPhase::Installing);
        assert!(
            victim.join("models/m/a.bin").exists(),
            "the occupant's downloaded weights must survive untouched"
        );
        assert_eq!(
            std::fs::read(victim.join("backend.toml")).unwrap(),
            victim_manifest,
            "the occupant's manifest must be exactly as it was"
        );
        let mut sidecar = victim.as_os_str().to_owned();
        sidecar.push(".old");
        assert!(
            !Path::new(&sidecar).exists(),
            "the swap must not have started"
        );
    }

    /// The same guard on the registry/custom-repo route, which reaches the
    /// swap through [`run`] rather than [`run_local`]. Everything up to the
    /// install directory is real: the asset and the pinned manifest are
    /// downloaded and verified before the conflict is detected.
    #[tokio::test]
    async fn run_refuses_to_install_over_a_different_backend() {
        super_engine_forge::install_crypto_provider();
        let root = tempfile::tempdir().unwrap();
        let backends_dir = root.path().join("backends");
        let victim = backends_dir.join("app.example.voxtral");
        occupied_backend_dir(&victim, "github.com/x/voxtral");

        let component = b"\0asm-not-really".to_vec();
        let manifest = r#"
[backend]
source = "github.com/someone/thing"
id = "app.example.voxtral"
name = "Thing"
version = "9.9.9"
kind = "wasm"
entrypoint = "thing.wasm"
contract = "v1"
description = "Test backend."

[[models]]
name = "m"
primary_language = "en"
supported_languages = ["en"]
supported_devices = ["cpu"]
"#;
        let mut server = mockito::Server::new_async().await;
        let asset_mock = server
            .mock("GET", "/thing.wasm")
            .with_status(200)
            .with_body(component.as_slice())
            .create_async()
            .await;
        let manifest_mock = server
            .mock("GET", "/backend.toml")
            .with_status(200)
            .with_body(manifest)
            .create_async()
            .await;

        let mut entry = minimal_entry();
        entry.id = "thing".into();
        // The poisoned value: a legitimate `source`, but an `id` naming a
        // directory that belongs to someone else.
        entry.backend_id = Some("app.example.voxtral".into());
        entry.source = "github.com/someone/thing".into();
        entry.kind = "wasm".into();
        entry.entrypoint = "thing.wasm".into();
        entry.version = "9.9.9".into();
        entry.assets.wasm = Some(IndexAsset {
            url: format!("{}/thing.wasm", server.url()),
            size: component.len() as u64,
            sha256: sha_hex(&component),
        });
        entry.manifest = Some(IndexAsset {
            url: format!("{}/backend.toml", server.url()),
            size: manifest.len() as u64,
            sha256: sha_hex(manifest.as_bytes()),
        });

        let pipeline = Pipeline {
            backends_dir: backends_dir.clone(),
            cache_dir: root.path().join("cache"),
            http: reqwest::Client::new(),
            on_progress: Arc::new(|_, _| {}),
        };
        let err = run::<TestProduct, _>(&pipeline, &entry, &Selection::Wasm)
            .await
            .expect_err("installing over another backend must be refused");

        asset_mock.assert_async().await;
        manifest_mock.assert_async().await;
        assert_eq!(err.error, InstallError::InstallDirConflict);
        assert!(
            victim.join("models/m/a.bin").exists(),
            "the occupant's downloaded weights must survive untouched"
        );
        assert!(
            !victim.join("thing.wasm").exists(),
            "nothing from the refused install may reach the occupant's directory"
        );
    }

    /// A release tarball holding one file, `y`, whose contents say which
    /// build it is.
    fn build_tarball(contents: &[u8]) -> Vec<u8> {
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut tar = tar::Builder::new(gz);
        let mut header = tar::Header::new_gnu();
        header.set_size(contents.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        tar.append_data(&mut header, "y", contents).unwrap();
        tar.into_inner().unwrap().finish().unwrap()
    }

    /// The manifest of the release [`two_builds`] is.
    const TWO_BUILDS: &str = r#"
[backend]
source = "github.com/x/y"
id = "app.example.y"
name = "Y"
version = "1.0.0"
kind = "subprocess"
entrypoint = "y"
contract = "v1"
description = "Test backend."

[[models]]
name = "m"
primary_language = "en"
supported_languages = ["en"]
supported_devices = ["cpu", "gpu"]
files = [
    { url = "https://h/a.bin", destination = "models/m/a.bin" },
]
"#;

    /// A release with a CUDA and a Vulkan build, served under `url` as
    /// `/cuda.tar.gz`, `/vulkan.tar.gz` and `/backend.toml`.
    fn two_builds(url: &str, cuda: &[u8], vulkan: &[u8]) -> IndexBackend {
        let asset = |accel: &str, cuda_major: Option<u32>, bytes: &[u8]| IndexSubprocessAsset {
            target: "x86_64-unknown-linux-gnu".into(),
            accel: vec![accel.into()],
            cuda_major,
            cuda_sm: None,
            cudnn: false,
            gfx: vec![],
            vulkan_api: None,
            url: Some(format!("{url}/{accel}.tar.gz")),
            size: Some(bytes.len() as u64),
            sha256: Some(sha_hex(bytes)),
            parts: vec![],
        };
        let mut entry = minimal_entry();
        entry.id = "y".into();
        entry.backend_id = Some("app.example.y".into());
        entry.entrypoint = "y".into();
        entry.assets.subprocess =
            vec![asset("cuda", Some(13), cuda), asset("vulkan", None, vulkan)];
        entry.manifest = Some(IndexAsset {
            url: format!("{url}/backend.toml"),
            size: TWO_BUILDS.len() as u64,
            sha256: sha_hex(TWO_BUILDS.as_bytes()),
        });
        entry
    }

    /// Moving to another framework's build and back: the first build is kept
    /// when the second replaces it, and installing it again moves it back
    /// rather than downloading it. The models follow whichever build is in.
    #[tokio::test]
    async fn a_build_replaced_by_another_frameworks_is_kept_and_installed_again_from_disk() {
        super_engine_forge::install_crypto_provider();
        let root = tempfile::tempdir().unwrap();
        let backends_dir = root.path().join("backends");
        let (cuda, vulkan) = (build_tarball(b"cuda build"), build_tarball(b"vulkan build"));
        let mut server = mockito::Server::new_async().await;
        // Each build is downloaded once, and the manifest once per download.
        let cuda_mock = server
            .mock("GET", "/cuda.tar.gz")
            .with_body(cuda.as_slice())
            .expect(1)
            .create_async()
            .await;
        let vulkan_mock = server
            .mock("GET", "/vulkan.tar.gz")
            .with_body(vulkan.as_slice())
            .expect(1)
            .create_async()
            .await;
        let manifest_mock = server
            .mock("GET", "/backend.toml")
            .with_body(TWO_BUILDS)
            .expect(2)
            .create_async()
            .await;

        let entry = two_builds(&server.url(), &cuda, &vulkan);
        let pipeline = Pipeline {
            backends_dir: backends_dir.clone(),
            cache_dir: root.path().join("cache"),
            http: reqwest::Client::new(),
            on_progress: Arc::new(|_, _| {}),
        };
        let install = |index| {
            let (pipeline, entry) = (&pipeline, &entry);
            async move {
                run::<TestProduct, _>(pipeline, entry, &Selection::Subprocess { index })
                    .await
                    .expect("installs")
            }
        };
        let installed = backends_dir.join("app.example.y");
        let kept = backends_dir.join(".builds/app.example.y");

        install(0).await;
        std::fs::create_dir_all(installed.join("models/m")).unwrap();
        std::fs::write(installed.join("models/m/a.bin"), b"weights").unwrap();

        install(1).await;
        assert_eq!(std::fs::read(installed.join("y")).unwrap(), b"vulkan build");
        assert_eq!(
            std::fs::read(kept.join("cuda-cuda13/y")).unwrap(),
            b"cuda build",
            "the CUDA build is kept"
        );
        assert!(installed.join("models/m/a.bin").exists());
        assert!(!kept.join("cuda-cuda13/models/m/a.bin").exists());

        install(0).await;
        assert_eq!(std::fs::read(installed.join("y")).unwrap(), b"cuda build");
        assert!(!kept.join("cuda-cuda13").exists(), "moved back, not copied");
        assert_eq!(
            std::fs::read(kept.join("vulkan/y")).unwrap(),
            b"vulkan build",
            "the Vulkan build is kept in turn"
        );
        assert!(installed.join("models/m/a.bin").exists());

        cuda_mock.assert_async().await;
        vulkan_mock.assert_async().await;
        manifest_mock.assert_async().await;
    }

    /// A folder holding the release's own manifest and a Vulkan build of the
    /// user's own looks like the release's Vulkan build. Neither stands in for
    /// the other, whichever is installed over which.
    #[tokio::test]
    async fn a_folder_build_and_a_release_build_never_stand_in_for_each_other() {
        super_engine_forge::install_crypto_provider();
        let root = tempfile::tempdir().unwrap();
        let backends_dir = root.path().join("backends");
        let (cuda, vulkan) = (build_tarball(b"cuda build"), build_tarball(b"vulkan build"));
        let mut server = mockito::Server::new_async().await;
        for (path, body) in [
            ("/cuda.tar.gz", cuda.as_slice()),
            ("/vulkan.tar.gz", vulkan.as_slice()),
            ("/backend.toml", TWO_BUILDS.as_bytes()),
        ] {
            server
                .mock("GET", path)
                .with_body(body)
                .create_async()
                .await;
        }
        let entry = two_builds(&server.url(), &cuda, &vulkan);

        let folder = root.path().join("folder");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("backend.toml"), TWO_BUILDS).unwrap();
        std::fs::write(folder.join("y"), b"folder build").unwrap();
        std::fs::write(
            folder.join("build.json"),
            r#"{ "target": "x86_64-unknown-linux-gnu", "accel": "vulkan" }"#,
        )
        .unwrap();

        let pipeline = Pipeline {
            backends_dir: backends_dir.clone(),
            cache_dir: root.path().join("cache"),
            http: reqwest::Client::new(),
            on_progress: Arc::new(|_, _| {}),
        };
        let release = async |index| {
            run::<TestProduct, _>(&pipeline, &entry, &Selection::Subprocess { index })
                .await
                .expect("installs");
        };
        let from_folder = async || {
            run_local::<TestProduct, _>(&pipeline, &entry, &folder)
                .await
                .expect("installs");
        };
        let dir = backends_dir.join("app.example.y");
        let kept = backends_dir.join(".builds/app.example.y");
        let build = || std::fs::read(dir.join("y")).unwrap();
        let recorded = || installed::read(&dir).unwrap().local_path;

        from_folder().await;
        assert_eq!(recorded(), Some(folder.clone()));

        // A release build over the folder's.
        release(0).await;
        assert_eq!(build(), b"cuda build");
        assert_eq!(recorded(), None, "no longer the folder's");
        assert!(!kept.exists(), "the folder's build is not kept");

        // The same framework's build over the folder's.
        from_folder().await;
        release(1).await;
        assert_eq!(build(), b"vulkan build");
        assert!(!kept.exists());

        // The folder's build over a release's, with another one kept.
        release(0).await;
        from_folder().await;
        assert_eq!(build(), b"folder build");
        assert_eq!(recorded(), Some(folder.clone()));
        assert_eq!(
            std::fs::read(kept.join("vulkan/y")).unwrap(),
            b"vulkan build"
        );
        release(1).await;
        assert_eq!(build(), b"vulkan build", "the one kept, not the folder's");
        assert_eq!(recorded(), None);
        assert!(!kept.exists());
    }

    #[tokio::test]
    async fn retire_previous_dir_removes_the_superseded_directory() {
        let root = tempfile::tempdir().unwrap();
        let old = root.path().join("example-voxtral");
        let new = root.path().join("app.example.voxtral");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::create_dir_all(&new).unwrap();
        std::fs::write(
            old.join("backend.toml"),
            r#"
[backend]
source = "github.com/x/example-voxtral"
name = "Voxtral"
version = "1.0.0"
kind = "subprocess"
entrypoint = "voxtral"
contract = "v1"
description = "Test backend."
"#,
        )
        .unwrap();

        let removed = super::retire_previous_dir::<TestProduct>(
            root.path(),
            "github.com/x/example-voxtral",
            &new,
        )
        .await;

        assert_eq!(removed.as_deref(), Some(old.as_path()));
        assert!(!old.exists(), "the superseded directory is gone");
        assert!(new.exists(), "the new directory survives");
    }

    #[tokio::test]
    async fn retire_previous_dir_never_removes_the_directory_it_was_told_to_keep() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("app.example.voxtral");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("backend.toml"),
            r#"
[backend]
source = "github.com/x/example-voxtral"
name = "Voxtral"
version = "1.0.0"
kind = "subprocess"
entrypoint = "voxtral"
contract = "v1"
description = "Test backend."
"#,
        )
        .unwrap();

        let removed = super::retire_previous_dir::<TestProduct>(
            root.path(),
            "github.com/x/example-voxtral",
            &dir,
        )
        .await;

        assert!(removed.is_none());
        assert!(dir.exists());
    }

    /// A directory whose manifest fails to parse carries no evidence it is the
    /// same backend, so it must never be treated as a retirement candidate —
    /// even if it happens to sit alongside `keep` and nothing else claims the
    /// source.
    #[tokio::test]
    async fn retire_previous_dir_skips_a_directory_whose_manifest_does_not_parse() {
        let root = tempfile::tempdir().unwrap();
        let unparseable = root.path().join("mystery-dir");
        let keep = root.path().join("app.example.voxtral");
        std::fs::create_dir_all(&unparseable).unwrap();
        std::fs::create_dir_all(&keep).unwrap();
        std::fs::write(unparseable.join("backend.toml"), "this is not toml = = =").unwrap();

        let removed = super::retire_previous_dir::<TestProduct>(
            root.path(),
            "github.com/x/example-voxtral",
            &keep,
        )
        .await;

        assert!(removed.is_none());
        assert!(
            unparseable.exists(),
            "a directory with an unparseable manifest must never be retired"
        );
    }

    #[tokio::test]
    async fn previous_dir_for_finds_the_directory_serving_a_source() {
        let root = tempfile::tempdir().unwrap();
        let old = root.path().join("example-voxtral");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(
            old.join("backend.toml"),
            r#"
[backend]
source = "github.com/x/example-voxtral"
name = "Voxtral"
version = "1.0.0"
kind = "subprocess"
entrypoint = "voxtral"
contract = "v1"
description = "Test backend."
"#,
        )
        .unwrap();

        let found =
            super::previous_dir_for::<TestProduct>(root.path(), "github.com/x/example-voxtral")
                .await;

        assert_eq!(found.as_deref(), Some(old.as_path()));
    }

    #[tokio::test]
    async fn previous_dir_for_is_none_when_no_directory_serves_the_source() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("something-else")).unwrap();

        let found =
            super::previous_dir_for::<TestProduct>(root.path(), "github.com/x/example-voxtral")
                .await;

        assert!(found.is_none());
    }

    /// `.staging` (the shared root every install/update stages into) sits one
    /// level inside `backends_dir`, exactly where a real backend directory
    /// would. Both scans are safe today only because a real staged install's
    /// manifest lives one level *deeper* (`.staging/<id>-<version>/backend.toml`),
    /// so a plain `Manifest::load(backends_dir/.staging)` fails. Nothing
    /// enforces that shape, so this proves `.staging` is skipped by an
    /// explicit rule rather than by accident — a manifest ever placed one
    /// level shallower (a bug, a manual recovery) must never turn into
    /// `retire_previous_dir` calling `remove_dir_all` on the shared staging
    /// root out from under every in-flight install.
    #[tokio::test]
    async fn the_staging_root_is_never_matched_as_a_backend_directory() {
        let root = tempfile::tempdir().unwrap();
        let staging_root = root.path().join(super::STAGING_DIR_NAME);
        std::fs::create_dir_all(&staging_root).unwrap();
        std::fs::write(
            staging_root.join("backend.toml"),
            r#"
[backend]
source = "github.com/x/example-voxtral"
name = "Voxtral"
version = "1.0.0"
kind = "subprocess"
entrypoint = "voxtral"
contract = "v1"
description = "Test backend."
"#,
        )
        .unwrap();
        let keep = root.path().join("app.example.voxtral");
        std::fs::create_dir_all(&keep).unwrap();

        let found =
            super::previous_dir_for::<TestProduct>(root.path(), "github.com/x/example-voxtral")
                .await;
        assert!(
            found.is_none(),
            ".staging must never be matched as a backend directory"
        );

        let removed = super::retire_previous_dir::<TestProduct>(
            root.path(),
            "github.com/x/example-voxtral",
            &keep,
        )
        .await;
        assert!(removed.is_none());
        assert!(
            staging_root.exists(),
            "the shared staging root must never be removed"
        );
    }

    /// The 8.8 GB case: a migration where `final_path` does not exist yet must
    /// still carry the old directory's unchanged model files into staging, by
    /// resolving the inherit-from directory through `previous_dir_for` rather
    /// than comparing straight against `final_path`.
    #[tokio::test]
    async fn a_migration_preserves_model_files_via_previous_dir_for() {
        let root = tempfile::tempdir().unwrap();
        let old_dir = root.path().join("example-voxtral");
        let staging = root.path().join(".staging/app.example.voxtral-1.0.1");
        let final_path = root.path().join("app.example.voxtral");
        std::fs::create_dir_all(old_dir.join("models/m")).unwrap();
        std::fs::create_dir_all(&staging).unwrap();
        assert!(!final_path.exists(), "final_path must not exist yet");

        let toml = |version: &str| {
            format!(
                r#"
[backend]
    source     = "github.com/x/voxtral"
    name       = "Voxtral"
    version    = "{version}"
    kind       = "subprocess"
    entrypoint = "voxtral"
    contract   = "v1"
    license    = "Apache-2.0"
    description = "Test backend."

[[assets.subprocess]]
    file   = "voxtral.tar.gz"
    target = "x86_64-unknown-linux-gnu"
    accel  = ["cpu"]

[[models]]
    name                = "m"
    primary_language    = "en"
    supported_languages = ["en"]
    supported_devices   = ["cpu"]
    files = [
        {{ url = "https://h/a.bin", destination = "models/m/a.bin" }},
    ]
"#
            )
        };
        std::fs::write(old_dir.join("backend.toml"), toml("1.0.0")).unwrap();
        std::fs::write(staging.join("backend.toml"), toml("1.0.1")).unwrap();
        std::fs::write(old_dir.join("models/m/a.bin"), b"weights").unwrap();

        let inherit_from =
            super::previous_dir_for::<TestProduct>(root.path(), "github.com/x/voxtral")
                .await
                .unwrap_or_else(|| final_path.clone());
        assert_eq!(inherit_from, old_dir, "must inherit from the old directory");

        let moved = super::preserve_models::<TestProduct>(&staging, &inherit_from)
            .await
            .unwrap();

        assert_eq!(moved, 7);
        assert!(
            staging.join("models/m/a.bin").exists(),
            "the model file must survive the migration"
        );
        assert_eq!(
            std::fs::read(staging.join("models/m/a.bin")).unwrap(),
            b"weights",
            "the carried file's bytes, not just its existence, must survive"
        );
    }

    #[tokio::test]
    async fn swap_into_place_replaces_existing_and_clears_sidecar() {
        let root = tempfile::tempdir().unwrap();
        let staging = root.path().join("staging");
        let final_path = root.path().join("backend");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(staging.join("new.txt"), b"new").unwrap();
        std::fs::create_dir_all(&final_path).unwrap();
        std::fs::write(final_path.join("old.txt"), b"old").unwrap();

        swap_into_place(&staging, &final_path, None).await.unwrap();

        assert!(final_path.join("new.txt").exists());
        assert!(!final_path.join("old.txt").exists());
        let mut sidecar = final_path.as_os_str().to_owned();
        sidecar.push(".old");
        assert!(!Path::new(&sidecar).exists(), "sidecar must be cleaned up");
    }

    /// The multi-part path downloads each part in order, verifies its SHA-256,
    /// and concatenates them byte-for-byte. Proves the multipart logic itself is
    /// sound, so a real-world failure points elsewhere (network/timeout).
    #[tokio::test]
    async fn multipart_download_concatenates_and_verifies_parts() {
        super_engine_forge::install_crypto_provider();
        let mut server = mockito::Server::new_async().await;
        let p0 = vec![0xABu8; 4096];
        let p1 = vec![0xCDu8; 2048];
        let m0 = server
            .mock("GET", "/p0")
            .with_status(200)
            .with_body(p0.as_slice())
            .create_async()
            .await;
        let m1 = server
            .mock("GET", "/p1")
            .with_status(200)
            .with_body(p1.as_slice())
            .create_async()
            .await;
        let parts = vec![
            IndexAsset {
                url: format!("{}/p0", server.url()),
                size: p0.len() as u64,
                sha256: sha_hex(&p0),
            },
            IndexAsset {
                url: format!("{}/p1", server.url()),
                size: p1.len() as u64,
                sha256: sha_hex(&p1),
            },
        ];
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out.tar.gz");
        let http = reqwest::Client::new();
        download_verified_parts(&http, &parts, &dest, &Arc::new(|_, _| {}))
            .await
            .expect("multipart download must succeed");
        m0.assert_async().await;
        m1.assert_async().await;
        let got = std::fs::read(&dest).unwrap();
        let mut want = p0.clone();
        want.extend_from_slice(&p1);
        assert_eq!(got, want, "reassembled bytes must be part0 || part1");
    }

    /// A download that can't finish within the client's request timeout surfaces
    /// as `PipelineError::Network`, which the install handler flattens to the
    /// user-visible `DownloadFailed`. This is the exact failure a multi-GB CUDA
    /// bundle hits when the client timeout is shorter than the transfer takes.
    #[tokio::test]
    async fn download_exceeding_client_timeout_is_a_download_failure() {
        super_engine_forge::install_crypto_provider();
        // A server that accepts the connection but never replies.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _hang = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                drop(stream);
            }
        });
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(300))
            .build()
            .unwrap();
        let parts = vec![IndexAsset {
            url: format!("http://{addr}/p0"),
            size: 1024,
            sha256: String::new(),
        }];
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out.tar.gz");
        let err = download_verified_parts(&http, &parts, &dest, &Arc::new(|_, _| {}))
            .await
            .expect_err("a download that can't finish in time must fail");
        assert!(
            matches!(err, PipelineError::Network(_)),
            "a timeout must surface as a network error, got {err:?}"
        );
        assert_eq!(
            err.as_typed(InstallPhase::Downloading).1,
            InstallError::DownloadFailed,
            "network errors are the user-visible DownloadFailed"
        );
    }
}
