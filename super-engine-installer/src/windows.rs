// SPDX-License-Identifier: GPL-3.0-only
//! Installing a product's release on Windows, for the signed-in user alone,
//! with no admin rights: the release's programs go to
//! `%LOCALAPPDATA%\Programs\<slug>`, which goes on the user's `Path`; the app
//! gets a Start menu shortcut; the product's CLI registers what starts its
//! daemon at sign-in (`<cli> service register`); and Apps & features lists
//! the product, with this installer, copied beside the rest, as its
//! uninstaller (`--uninstall`).
//!
//! Windows does not let a running program's file be overwritten or removed,
//! but it does let it be renamed. An update renames each file it replaces
//! aside (`<name>.old`) and puts the new one in its place; the next install
//! removes what is left aside.
//!
//! The steps that call Windows are compiled on Windows only. What they decide
//! from is here as plain functions, tested on every platform.

// Only Windows' install calls these; elsewhere their tests do.
#![cfg_attr(not(windows), allow(dead_code))]

use std::path::{Path, PathBuf};

/// What a product's Windows release is, for the installer to put it in
/// place.
#[derive(Debug, Clone, Copy)]
pub struct WindowsApp {
    /// The app the Start menu shortcut opens, by binary name without `.exe`,
    /// e.g. `super-voice-app`. The shortcut is named after the product.
    pub app: &'static str,
    /// The product's CLI in the release, by binary name without `.exe`. Its
    /// `service register` registers what starts the daemon at sign-in, and
    /// starts it; its `service unregister` stops the daemon and removes it.
    pub cli: &'static str,
    /// Who publishes the product, as Apps & features shows it.
    pub publisher: &'static str,
}

/// Where the product is installed: `<local_app_data>\Programs\<slug>`, the
/// folder Windows keeps for programs installed for one user.
#[must_use]
pub fn install_dir(local_app_data: &Path, slug: &str) -> PathBuf {
    local_app_data.join("Programs").join(slug)
}

/// The registry key, under `HKEY_CURRENT_USER`, that lists the product in
/// Apps & features.
#[must_use]
pub fn uninstall_key(slug: &str) -> String {
    format!(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{slug}")
}

/// `name` with Windows' `.exe`.
#[must_use]
pub fn exe(name: &str) -> String {
    format!("{name}.exe")
}

/// Whether two entries of a `Path` name the same folder: Windows compares
/// paths without case, and a trailing `\` changes nothing.
fn same_folder(a: &str, b: &str) -> bool {
    let trim = |s: &str| s.trim().trim_end_matches(['\\', '/']).to_lowercase();
    trim(a) == trim(b)
}

/// The user's `Path` with `dir` added at its end, or `None` when it has it
/// already.
#[must_use]
pub fn path_with(path: &str, dir: &str) -> Option<String> {
    if path.split(';').any(|entry| same_folder(entry, dir)) {
        return None;
    }
    let path = path.trim_end_matches(';');
    Some(if path.is_empty() {
        dir.to_string()
    } else {
        format!("{path};{dir}")
    })
}

/// The user's `Path` with each entry naming `dir` taken out, or `None` when
/// it has none.
#[must_use]
pub fn path_without(path: &str, dir: &str) -> Option<String> {
    let kept: Vec<&str> = path
        .split(';')
        .filter(|entry| !same_folder(entry, dir))
        .collect();
    let removed = kept.len() != path.split(';').count();
    removed.then(|| kept.join(";"))
}

/// Whether `name` is a file an earlier update set aside: `<name>.old`, or
/// `<name>.old-<suffix>` when that was taken.
#[must_use]
pub fn is_set_aside(name: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("old"))
        || name
            .rsplit_once(".old-")
            .is_some_and(|(_, suffix)| !suffix.contains('.'))
}

/// The version Apps & features shows for `tag`: `v0.4.0` is `0.4.0`.
#[must_use]
pub fn display_version(tag: &str) -> &str {
    tag.strip_prefix('v').unwrap_or(tag)
}

/// A value of the product's Apps & features entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryValue {
    Text(String),
    Number(u32),
}

/// The product's Apps & features entry: its name, version and publisher,
/// its icon and folder, and how to remove it, which is `installer` with
/// `--uninstall`.
#[must_use]
pub fn uninstall_entry(
    display_name: &str,
    tag: &str,
    win: &WindowsApp,
    dir: &Path,
    installer: &Path,
    size_kib: u32,
) -> Vec<(&'static str, EntryValue)> {
    let text = |s: String| EntryValue::Text(s);
    let uninstall = format!("\"{}\" --uninstall", installer.display());
    vec![
        ("DisplayName", text(display_name.to_string())),
        ("DisplayVersion", text(display_version(tag).to_string())),
        ("Publisher", text(win.publisher.to_string())),
        (
            "DisplayIcon",
            text(dir.join(exe(win.app)).display().to_string()),
        ),
        ("InstallLocation", text(dir.display().to_string())),
        ("UninstallString", text(uninstall.clone())),
        (
            "QuietUninstallString",
            text(format!("{uninstall} --non-interactive")),
        ),
        ("NoModify", EntryValue::Number(1)),
        ("NoRepair", EntryValue::Number(1)),
        ("EstimatedSize", EntryValue::Number(size_kib)),
    ]
}

/// The files under `dir`, as paths relative to it, folders left out.
///
/// # Errors
/// When a folder cannot be read.
pub fn files_under(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut folders = vec![PathBuf::new()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(dir.join(&folder))? {
            let entry = entry?;
            let relative = folder.join(entry.file_name());
            if entry.file_type()?.is_dir() {
                folders.push(relative);
            } else {
                files.push(relative);
            }
        }
    }
    files.sort();
    Ok(files)
}

#[cfg(windows)]
mod sys;

#[cfg(windows)]
pub(crate) use run::{run, uninstall};

#[cfg(windows)]
mod run {
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use super::sys;
    use super::{
        WindowsApp, exe, files_under, install_dir, is_set_aside, path_with, path_without,
        uninstall_entry, uninstall_key,
    };
    use crate::errors::InstallError;
    use crate::progress::{Event, Phase, Reporter};
    use crate::{Installer, StagingGuard, cli, download_verified, stage};

    /// How long an app window gets to close before its process is ended.
    const APP_QUIT_TIMEOUT: Duration = Duration::from_secs(5);

    fn failed(what: &str, e: impl std::fmt::Display) -> InstallError {
        InstallError::InstallFailed(format!("{what}: {e}"))
    }

    /// The folder the product goes in.
    fn dir(installer: &Installer) -> Result<PathBuf, InstallError> {
        let local = dirs::data_local_dir().ok_or_else(|| {
            InstallError::InstallFailed("the local application data folder is unknown".into())
        })?;
        Ok(install_dir(&local, installer.product.slug))
    }

    /// The Start menu shortcut to the app.
    fn shortcut(installer: &Installer) -> Option<PathBuf> {
        Some(
            dirs::data_dir()?
                .join(r"Microsoft\Windows\Start Menu\Programs")
                .join(format!("{}.lnk", installer.product.display_name)),
        )
    }

    /// Run `program` with `args`, with no console window, and fail with what
    /// it printed unless it exited successfully.
    async fn must(program: &Path, args: &[&str]) -> Result<(), InstallError> {
        let out = sys::quiet(tokio::process::Command::new(program))
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .await
            .map_err(|e| failed(&format!("run {}", program.display()), e))?;
        if out.status.success() {
            return Ok(());
        }
        let said = [out.stderr, out.stdout]
            .iter()
            .map(|bytes| String::from_utf8_lossy(bytes).trim().to_string())
            .find(|text| !text.is_empty())
            .unwrap_or_default();
        Err(InstallError::PostInstallFailed(format!(
            "{} {}: {said}",
            program.display(),
            args.join(" ")
        )))
    }

    /// Remove what earlier updates set aside in `dir`, where nothing runs it
    /// any more.
    fn remove_set_aside(dir: &Path) {
        let Ok(files) = files_under(dir) else {
            return;
        };
        for file in files {
            let name = file.file_name().map(|n| n.to_string_lossy().into_owned());
            if name.as_deref().is_some_and(is_set_aside) {
                let _ = std::fs::remove_file(dir.join(file));
            }
        }
    }

    /// Put `source` at `dest`. A file already there is removed, or, when a
    /// running program holds it, renamed aside.
    fn place(source: &Path, dest: &Path) -> Result<(), InstallError> {
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| failed(&format!("create {}", parent.display()), e))?;
        }
        if dest.exists() && std::fs::remove_file(dest).is_err() {
            let mut aside = dest.as_os_str().to_owned();
            aside.push(".old");
            let mut aside = PathBuf::from(aside);
            if aside.exists() && std::fs::remove_file(&aside).is_err() {
                let mut fresh = dest.as_os_str().to_owned();
                fresh.push(format!(".old-{}", crate::random_suffix()));
                aside = fresh.into();
            }
            std::fs::rename(dest, &aside).map_err(|e| {
                failed(
                    &format!("set {} aside as {}", dest.display(), aside.display()),
                    e,
                )
            })?;
        }
        std::fs::copy(source, dest).map(drop).map_err(|e| {
            failed(
                &format!("copy {} to {}", source.display(), dest.display()),
                e,
            )
        })
    }

    /// The total size of the files under `dir`, in KiB, as Apps & features
    /// shows it.
    fn size_kib(dir: &Path) -> u32 {
        let bytes: u64 = files_under(dir)
            .unwrap_or_default()
            .iter()
            .filter_map(|file| std::fs::metadata(dir.join(file)).ok())
            .map(|meta| meta.len())
            .sum();
        u32::try_from(bytes / 1024).unwrap_or(u32::MAX)
    }

    /// Wait up to [`APP_QUIT_TIMEOUT`] for each of `pids` to exit.
    async fn wait_for_exit(pids: &[u32]) {
        let deadline = Instant::now() + APP_QUIT_TIMEOUT;
        while pids.iter().any(|&pid| sys::running(pid)) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Ask each of `pids`' windows to close, then end whichever process is
    /// still running after [`APP_QUIT_TIMEOUT`]. Left alone, an app keeps
    /// running the file set aside, and the daemon refuses its session: its
    /// executable is no longer the one the session was approved for.
    async fn close(pids: &[u32]) {
        if pids.is_empty() {
            return;
        }
        sys::close_windows(pids);
        wait_for_exit(pids).await;
        for &pid in pids {
            if sys::running(pid) {
                log::warn!("process {pid} did not close; ending it");
                sys::end(pid);
            }
        }
    }

    /// Install the product's Windows release: the whole of a run on Windows.
    pub(crate) async fn run(
        installer: &Installer,
        win: &WindowsApp,
        cli: &cli::Cli,
        reporter: Reporter,
        triple: &str,
    ) -> Result<(), InstallError> {
        let product = installer.product;
        let target = crate::resolve_release(installer, cli, triple).await?;
        let staging = StagingGuard::new(product)?;
        let tarball = download_verified(installer, &target, staging.path(), reporter).await?;

        reporter.emit(&Event::Phase {
            phase: Phase::Stage,
            message: "staging files",
        });
        let extracted = staging.path().join("extracted");
        stage::extract_tarball(&tarball, &extracted)?;
        let files = files_under(&extracted)
            .map_err(|e| failed(&format!("read {}", extracted.display()), e))?;
        for program in [exe(win.app), exe(win.cli), exe(&product.daemon_binary())] {
            if !files.iter().any(|file| file == Path::new(&program)) {
                return Err(InstallError::InstallFailed(format!(
                    "{} holds no {program}",
                    target.tarball_name
                )));
            }
        }
        // Signing is not decided yet. When the release's programs are signed,
        // their signatures are checked here, as the Mac's app's is, before
        // anything is installed: the checksum only says the download is the
        // file the release lists.

        let components = ["daemon".to_string(), "app".to_string()];
        if cli.dry_run {
            reporter.emit(&Event::Complete {
                installed_version: &target.release.tag,
                components: &components,
            });
            return Ok(());
        }

        reporter.emit(&Event::Phase {
            phase: Phase::Install,
            message: "installing files",
        });
        let dir = dir(installer)?;
        std::fs::create_dir_all(&dir)
            .map_err(|e| failed(&format!("create {}", dir.display()), e))?;
        remove_set_aside(&dir);
        // Captured before the files move: the app's windows running the
        // release this replaces, but not one that started this installer,
        // which restarts itself when the user asks.
        let app = dir.join(exe(win.app));
        let ancestors = sys::ancestors_of_self();
        let app_pids: Vec<u32> = sys::processes_running(&app)
            .into_iter()
            .filter(|pid| !ancestors.contains(pid))
            .collect();
        let daemon_pids = sys::processes_running(&dir.join(exe(&product.daemon_binary())));
        for file in &files {
            place(&extracted.join(file), &dir.join(file))?;
        }
        let self_exe = std::env::current_exe().map_err(|e| failed("find this installer", e))?;
        let own_copy = dir.join(exe(&product.installer_binary()));
        if !sys::same_file(&self_exe, &own_copy) {
            place(&self_exe, &own_copy)?;
        }

        reporter.emit(&Event::Phase {
            phase: Phase::PostInstall,
            message: "finishing installation",
        });
        let dir_text = dir.display().to_string();
        let user_path = sys::user_path().map_err(|e| failed("read the user's Path", e))?;
        if let Some(added) = path_with(&user_path.value, &dir_text) {
            sys::set_user_path(&added, user_path.expand)
                .map_err(|e| failed("add the product to the user's Path", e))?;
            reporter.emit(&Event::Phase {
                phase: Phase::PostInstall,
                message: &format!("added {dir_text} to your Path; open a new terminal to use it"),
            });
        }
        if let Some(link) = shortcut(installer)
            && let Err(e) = sys::create_shortcut(&link, &app, &dir, product.display_name).await
        {
            log::warn!(
                "could not add the Start menu shortcut {}: {e}",
                link.display()
            );
        }
        // Ends the daemon the task started, if it runs, and starts the new
        // one.
        must(&dir.join(exe(win.cli)), &["service", "register"]).await?;
        wait_for_exit(&daemon_pids).await;
        close(&app_pids).await;
        if !app_pids.is_empty() && !sys::launch(&app) {
            log::warn!("failed to start the updated app {}", app.display());
        }
        // What the update set aside ran the daemon and the app it just
        // replaced, which have exited.
        remove_set_aside(&dir);
        let entry = uninstall_entry(
            product.display_name,
            &target.release.tag,
            win,
            &dir,
            &own_copy,
            size_kib(&dir),
        );
        sys::write_key(&uninstall_key(product.slug), &entry)
            .map_err(|e| failed("list the product in Apps & features", e))?;

        reporter.emit(&Event::Complete {
            installed_version: &target.release.tag,
            components: &components,
        });
        Ok(())
    }

    /// Remove the product: stop its daemon and remove what starts it, close
    /// its app, and remove its files, shortcut, `Path` entry and Apps &
    /// features entry. What the product keeps in the user's folders, its
    /// settings, models and logs, stays, as on Linux and macOS.
    pub(crate) async fn uninstall(
        installer: &Installer,
        win: &WindowsApp,
        reporter: Reporter,
    ) -> Result<(), InstallError> {
        let product = installer.product;
        let dir = dir(installer)?;
        reporter.emit(&Event::Phase {
            phase: Phase::Install,
            message: &format!("removing {}", product.display_name),
        });
        let cli = dir.join(exe(win.cli));
        if cli.is_file()
            && let Err(e) = must(&cli, &["service", "unregister"]).await
        {
            log::warn!("{e}");
        }
        // Whatever else runs from the folder: the app, and a daemon nothing
        // registered.
        let ancestors = sys::ancestors_of_self();
        let pids: Vec<u32> = sys::processes_under(&dir)
            .into_iter()
            .filter(|pid| *pid != std::process::id() && !ancestors.contains(pid))
            .collect();
        close(&pids).await;

        if let Some(link) = shortcut(installer) {
            let _ = std::fs::remove_file(link);
        }
        let dir_text = dir.display().to_string();
        if let Ok(path) = sys::user_path()
            && let Some(kept) = path_without(&path.value, &dir_text)
        {
            sys::set_user_path(&kept, path.expand)
                .map_err(|e| failed("remove the product from the user's Path", e))?;
        }
        sys::delete_key(&uninstall_key(product.slug))
            .map_err(|e| failed("remove the product from Apps & features", e))?;

        let self_exe = std::env::current_exe().map_err(|e| failed("find this installer", e))?;
        let inside = sys::is_inside(&self_exe, &dir);
        for file in files_under(&dir).unwrap_or_default() {
            let file = dir.join(file);
            if !(inside && sys::same_file(&file, &self_exe)) {
                let _ = std::fs::remove_file(&file);
            }
        }
        if inside {
            // This installer is the one file left. Windows removes a running
            // program's file only once it has exited: a hidden command
            // removes the folder a moment after.
            sys::remove_after_exit(&dir);
        } else {
            let _ = std::fs::remove_dir_all(&dir);
        }

        let kept = [
            super_engine_protocol::paths::config_dir(product),
            super_engine_protocol::paths::data_dir(product),
            super_engine_protocol::paths::cache_dir(product),
            super_engine_protocol::paths::state_dir(product),
        ];
        let mut kept: Vec<String> = kept
            .iter()
            .filter(|folder| folder.exists())
            .map(|folder| folder.display().to_string())
            .collect();
        kept.dedup();
        if !kept.is_empty() {
            reporter.emit(&Event::Phase {
                phase: Phase::PostInstall,
                message: &format!(
                    "kept your settings, models and logs in {}",
                    kept.join(" and ")
                ),
            });
        }
        reporter.emit(&Event::Phase {
            phase: Phase::PostInstall,
            message: &format!("removed {}", product.display_name),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_product_goes_in_the_users_programs_folder() {
        assert_eq!(
            install_dir(Path::new(r"C:\Users\ana\AppData\Local"), "super-test"),
            Path::new(r"C:\Users\ana\AppData\Local")
                .join("Programs")
                .join("super-test")
        );
        assert_eq!(
            uninstall_key("super-test"),
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\super-test"
        );
    }

    #[test]
    fn the_folder_is_added_to_the_path_once() {
        let dir = r"C:\Users\ana\AppData\Local\Programs\super-test";
        assert_eq!(
            path_with(r"C:\bin;%USERPROFILE%\tools", dir).unwrap(),
            format!(r"C:\bin;%USERPROFILE%\tools;{dir}")
        );
        assert_eq!(path_with("", dir).unwrap(), dir);
        assert_eq!(
            path_with(r"C:\bin;", dir).unwrap(),
            format!(r"C:\bin;{dir}")
        );
        assert_eq!(
            path_with(
                r"C:\bin;c:\users\ana\appdata\local\programs\super-test\",
                dir
            ),
            None
        );
    }

    #[test]
    fn the_folder_is_taken_out_of_the_path_and_nothing_else() {
        let dir = r"C:\Users\ana\AppData\Local\Programs\super-test";
        assert_eq!(
            path_without(&format!(r"C:\bin;{dir};%USERPROFILE%\tools"), dir).unwrap(),
            r"C:\bin;%USERPROFILE%\tools"
        );
        assert_eq!(path_without(&format!("{dir}\\"), dir).unwrap(), "");
        assert_eq!(path_without(r"C:\bin", dir), None);
    }

    #[test]
    fn files_set_aside_are_known_by_their_suffix() {
        assert!(is_set_aside("super-test-daemon.exe.old"));
        assert!(is_set_aside("super-test-daemon.exe.old-1a2b3c4d"));
        assert!(!is_set_aside("super-test-daemon.exe"));
        assert!(!is_set_aside("notes.old-style.txt"));
    }

    #[test]
    fn apps_and_features_runs_the_installer_to_remove_it() {
        let win = WindowsApp {
            app: "super-test-app",
            cli: "test",
            publisher: "Example",
        };
        let dir = Path::new(r"C:\P\super-test");
        let entry = uninstall_entry(
            "Super Test",
            "v0.4.0-beta.1",
            &win,
            dir,
            &dir.join("super-test-install.exe"),
            2048,
        );
        let value = |name: &str| {
            entry
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        let text = |s: String| EntryValue::Text(s);
        assert_eq!(value("DisplayName"), text("Super Test".into()));
        assert_eq!(value("DisplayVersion"), text("0.4.0-beta.1".into()));
        assert_eq!(value("Publisher"), text("Example".into()));
        let installer = dir.join("super-test-install.exe").display().to_string();
        assert_eq!(
            value("UninstallString"),
            text(format!("\"{installer}\" --uninstall"))
        );
        assert_eq!(
            value("QuietUninstallString"),
            text(format!("\"{installer}\" --uninstall --non-interactive"))
        );
        assert_eq!(value("EstimatedSize"), EntryValue::Number(2048));
        assert_eq!(value("NoModify"), EntryValue::Number(1));
    }

    #[test]
    fn files_under_lists_every_file_by_its_relative_path() {
        let dir = crate::test_dir::TestDir::new("files-under-");
        std::fs::create_dir_all(dir.join("lib")).unwrap();
        std::fs::write(dir.join("a.exe"), b"a").unwrap();
        std::fs::write(dir.join("lib").join("b.dll"), b"b").unwrap();
        assert_eq!(
            files_under(&dir).unwrap(),
            [PathBuf::from("a.exe"), Path::new("lib").join("b.dll")]
        );
    }
}
