// SPDX-License-Identifier: GPL-3.0-only
//! Installing a product's release on a Mac. The release is a disk image
//! holding the app, signed with the product's Developer ID: the app goes to
//! `/Applications` whole, its launch agents are registered again from it,
//! and the `<short_name>` command runs the CLI inside it.
//!
//! The steps that run macOS's own tools (`hdiutil`, `codesign`, `ditto`,
//! `launchctl`, `lsregister`) are compiled on a Mac only. What they decide
//! from is here as plain functions, tested on every platform.

// Only the Mac's install calls these; elsewhere their tests do.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::path::{Path, PathBuf};

use crate::Installer;
use crate::stage::{Manifest, ManifestEntry};

/// What a product's Mac app is, for the installer to put it in place.
#[derive(Debug, Clone, Copy)]
pub struct MacApp {
    /// The app's name in `/Applications`, e.g. `Super Voice.app`.
    pub bundle: &'static str,
    /// The Apple team whose Developer ID signs the release's app. An app in
    /// the disk image signed by anyone else is not installed, whatever its
    /// checksum.
    pub team_id: &'static str,
    /// The product's CLI in the app's `Contents/MacOS`. Its `service
    /// unregister` removes the app's launch agents, `service register`
    /// loads the ones in [`Self::agents`], and `service register <name>` one
    /// of [`Self::optional_agents`].
    pub cli: &'static str,
    /// The launchd labels of the agents `service register` loads. The
    /// install fails unless launchd has each one loaded after it.
    pub agents: &'static [&'static str],
    /// Agents the user may have on or off, as their launchd label and the
    /// name `service register` takes for it. Each is registered again only
    /// when the install found it loaded: an update neither shows nor hides
    /// what the user chose.
    pub optional_agents: &'static [(&'static str, &'static str)],
    /// Labels of agents that earlier installs, or products this one
    /// replaces, left: booted out, and their plists in
    /// `~/Library/LaunchAgents` removed, so none runs beside the new ones.
    pub retired_labels: &'static [&'static str],
    /// Apps of products this one replaces, as their name in `/Applications`
    /// and their CLI in `Contents/MacOS`: unregistered with that CLI's
    /// `service unregister`, then removed.
    pub retired_apps: &'static [(&'static str, &'static str)],
    /// Files in `/usr/local/bin` that earlier installs, or products this one
    /// replaces, left. Removed with the root phase, when any is there.
    pub retired_binaries: &'static [&'static str],
}

/// Where the app is installed.
#[must_use]
pub fn app_path(mac: &MacApp) -> PathBuf {
    Path::new("/Applications").join(mac.bundle)
}

/// The product's CLI inside the app at `app`.
#[must_use]
pub fn cli_path(app: &Path, cli: &str) -> PathBuf {
    app.join("Contents/MacOS").join(cli)
}

/// The Apple team that signed a bundle, from what `codesign --display
/// --verbose=2` prints for it: its `TeamIdentifier=` line. `None` for an ad
/// hoc signature, which has no team (`TeamIdentifier=not set`).
#[must_use]
pub fn team_of(details: &str) -> Option<&str> {
    details
        .lines()
        .find_map(|line| line.trim().strip_prefix("TeamIdentifier="))
        .filter(|team| !team.is_empty() && *team != "not set")
}

/// The `<short_name>` command: a script that runs the CLI inside the app.
/// Its second comment line is [`Installer::wrapper_usage`].
#[must_use]
pub fn wrapper_script(installer: &Installer, cli: &Path) -> String {
    format!(
        "#!/bin/bash\n\
         # {display}: runs the CLI inside the app.\n\
         # {usage}\n\
         exec \"{cli}\" \"$@\"\n",
        display = installer.product.display_name,
        usage = installer.wrapper_usage,
        cli = cli.display(),
    )
}

/// What the root phase has to do, if anything: write the `<short_name>`
/// command at `wrapper` from `staged_wrapper` unless `current_wrapper`, what
/// is there now, already says the same as `wanted`; and remove each of
/// `retired` that is there. `None` when neither is needed, as on any update
/// after the first install: then no password is asked for.
#[must_use]
pub fn root_work(
    wrapper: &Path,
    staged_wrapper: &Path,
    current_wrapper: Option<&str>,
    wanted: &str,
    retired: Vec<PathBuf>,
) -> Option<Manifest> {
    let entries = if current_wrapper == Some(wanted) {
        Vec::new()
    } else {
        vec![ManifestEntry {
            source: staged_wrapper.to_path_buf(),
            dest: wrapper.to_path_buf(),
            mode: 0o755,
        }]
    };
    if entries.is_empty() && retired.is_empty() {
        return None;
    }
    Some(Manifest {
        entries,
        removals: retired,
    })
}

/// The optional agents to register again after the install: those of
/// `optional` the install found loaded, as `loaded` says of each label.
#[must_use]
pub fn optional_to_register<'a>(
    optional: &'a [(&'static str, &'static str)],
    loaded: impl Fn(&str) -> bool,
) -> Vec<&'a str> {
    optional
        .iter()
        .filter(|(label, _)| loaded(label))
        .map(|(_, name)| *name)
        .collect()
}

#[cfg(target_os = "macos")]
pub(crate) use run::run;

#[cfg(target_os = "macos")]
mod run {
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use super::{
        MacApp, app_path, cli_path, optional_to_register, root_work, team_of, wrapper_script,
    };
    use crate::errors::InstallError;
    use crate::progress::{Event, Phase, Reporter};
    use crate::{Installer, StagingGuard, cli, download_verified, escalate};

    const LSREGISTER: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";

    fn failed(what: &str, e: impl std::fmt::Display) -> InstallError {
        InstallError::InstallFailed(format!("{what}: {e}"))
    }

    /// Run `program` with `args`, and whether it exited successfully.
    async fn ok(program: &str, args: &[&str]) -> bool {
        tokio::process::Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await
            .is_ok_and(|status| status.success())
    }

    /// Run `program` with `args`, and fail with what it printed unless it
    /// exited successfully.
    async fn must(program: &str, args: &[&str]) -> Result<std::process::Output, InstallError> {
        let out = tokio::process::Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .await
            .map_err(|e| failed(&format!("run {program}"), e))?;
        if out.status.success() {
            Ok(out)
        } else {
            Err(InstallError::InstallFailed(format!(
                "{program} {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            )))
        }
    }

    /// The `gui/<uid>` launchd domain, where the user's agents run.
    fn domain() -> String {
        // SAFETY: getuid has no preconditions and cannot fail.
        format!("gui/{}", unsafe { getuid() })
    }

    unsafe extern "C" {
        fn getuid() -> u32;
    }

    async fn loaded(label: &str) -> bool {
        ok(
            "/bin/launchctl",
            &["print", &format!("{}/{label}", domain())],
        )
        .await
    }

    /// Wait up to five seconds for launchd to let go of each of `labels`: it
    /// won't load a label it is still tearing down.
    async fn wait_unloaded(labels: &[&str]) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let mut any = false;
            for label in labels {
                any |= loaded(label).await;
            }
            if !any {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// A disk image mounted at a directory, detached when dropped.
    struct Mounted(PathBuf);

    impl Drop for Mounted {
        fn drop(&mut self) {
            let _ = std::process::Command::new("/usr/bin/hdiutil")
                .args(["detach", "-quiet", "-force"])
                .arg(&self.0)
                .status();
        }
    }

    async fn mount(image: &Path, at: &Path) -> Result<Mounted, InstallError> {
        std::fs::create_dir_all(at).map_err(|e| failed(&format!("create {}", at.display()), e))?;
        let (image, at_str) = (image.to_string_lossy(), at.to_string_lossy());
        must(
            "/usr/bin/hdiutil",
            &[
                "attach",
                "-nobrowse",
                "-readonly",
                "-quiet",
                "-mountpoint",
                &at_str,
                &image,
            ],
        )
        .await?;
        Ok(Mounted(at.to_path_buf()))
    }

    /// Check that `app` is sealed and signed by `team`: a checksum only
    /// says the download is the file the release lists.
    async fn check_signature(app: &Path, team: &str) -> Result<(), InstallError> {
        let shown = app.to_string_lossy();
        must(
            "/usr/bin/codesign",
            &["--verify", "--deep", "--strict", &shown],
        )
        .await
        .map_err(|e| {
            InstallError::ChecksumMismatch(format!("{} is not sealed: {e}", app.display()))
        })?;
        let out = must("/usr/bin/codesign", &["--display", "--verbose=2", &shown]).await?;
        // codesign prints the details on stderr.
        let details = String::from_utf8_lossy(&out.stderr);
        match team_of(&details) {
            Some(signer) if signer == team => Ok(()),
            signer => Err(InstallError::ChecksumMismatch(format!(
                "{} is signed by team {}, not {team}",
                app.display(),
                signer.unwrap_or("none")
            ))),
        }
    }

    /// Stop and remove what earlier installs and replaced products left:
    /// loose plists under the app's own labels from before it was a bundle,
    /// the replaced apps and their agents.
    async fn retire(mac: &MacApp) {
        let agents_dir = dirs::home_dir().map(|home| home.join("Library/LaunchAgents"));
        for (bundle, cli) in mac.retired_apps {
            let app = Path::new("/Applications").join(bundle);
            let cli = cli_path(&app, cli);
            if cli.exists() {
                let _ = ok(&cli.to_string_lossy(), &["service", "unregister"]).await;
            }
        }
        let labels: Vec<&str> = mac
            .retired_labels
            .iter()
            .chain(mac.agents)
            .copied()
            .collect();
        for label in &labels {
            let plist = agents_dir
                .as_ref()
                .map(|dir| dir.join(format!("{label}.plist")));
            let loose = plist.as_ref().is_some_and(|plist| plist.exists());
            // The app's own labels are the app's to unregister, unless a
            // loose plist from before the bundle holds them.
            if !loose && mac.agents.contains(label) {
                continue;
            }
            let _ = ok(
                "/bin/launchctl",
                &["bootout", &format!("{}/{label}", domain())],
            )
            .await;
            if let Some(plist) = plist.filter(|plist| plist.exists()) {
                let _ = std::fs::remove_file(plist);
            }
        }
        wait_unloaded(mac.retired_labels).await;
        for (bundle, _) in mac.retired_apps {
            let app = Path::new("/Applications").join(bundle);
            if app.exists() {
                log::info!("removing {}, which this replaces", app.display());
                let _ = std::fs::remove_dir_all(&app);
            }
        }
    }

    /// Write the `<short_name>` command, and remove retired binaries, with
    /// the root phase: only when there is something to do, and only where a
    /// password can be asked for. The app's update has a terminal nowhere,
    /// and its command already exists.
    async fn place_command(
        installer: &Installer,
        app: &Path,
        mac: &MacApp,
        staging: &Path,
    ) -> Result<(), InstallError> {
        let bin = Path::new("/usr/local/bin");
        let wrapper = bin.join(installer.product.short_name);
        let wanted = wrapper_script(installer, &cli_path(app, mac.cli));
        let staged = staging.join(installer.product.short_name);
        let retired: Vec<PathBuf> = mac
            .retired_binaries
            .iter()
            .map(|name| bin.join(name))
            .filter(|path| path.exists())
            .collect();
        let current = std::fs::read_to_string(&wrapper).ok();
        let Some(manifest) = root_work(&wrapper, &staged, current.as_deref(), &wanted, retired)
        else {
            return Ok(());
        };
        let path_env = std::env::var("PATH").unwrap_or_default();
        let tty = std::io::IsTerminal::is_terminal(&std::io::stderr());
        let has_sudo = escalate::which("sudo", &path_env).is_some();
        let Ok(method) = escalate::pick_method(tty, has_sudo, false) else {
            log::warn!(
                "{} needs a password to write; run the installer from a terminal to add it",
                wrapper.display()
            );
            return Ok(());
        };
        std::fs::write(&staged, wanted)
            .map_err(|e| failed(&format!("write {}", staged.display()), e))?;
        let manifest_path = staging.join("manifest.json");
        let json = serde_json::to_string(&manifest).map_err(|e| failed("serialize manifest", e))?;
        std::fs::write(&manifest_path, json)
            .map_err(|e| failed(&format!("write {}", manifest_path.display()), e))?;
        escalate::run_root_phase(method, &manifest_path).await
    }

    /// Install the product's Mac release: the whole of a run on a Mac.
    pub(crate) async fn run(
        installer: &Installer,
        mac: &MacApp,
        cli: &cli::Cli,
        reporter: Reporter,
        triple: &str,
    ) -> Result<(), InstallError> {
        let target = crate::resolve_release(installer, cli, triple).await?;
        let staging = StagingGuard::new(installer.product)?;
        let image = download_verified(installer, &target, staging.path(), reporter).await?;

        reporter.emit(&Event::Phase {
            phase: Phase::Stage,
            message: "opening the disk image",
        });
        let mounted = mount(&image, &staging.path().join("mount")).await?;
        let source = mounted.0.join(mac.bundle);
        if !source.is_dir() {
            return Err(InstallError::InstallFailed(format!(
                "{} holds no {}",
                target.tarball_name, mac.bundle
            )));
        }
        check_signature(&source, mac.team_id).await?;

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
            message: "installing the app",
        });
        retire(mac).await;
        let mut optional_loaded = Vec::new();
        for (label, _) in mac.optional_agents {
            if loaded(label).await {
                optional_loaded.push(*label);
            }
        }
        let app = app_path(mac);
        let installed_cli = cli_path(&app, mac.cli);
        // launchd keeps the jobs it loaded from the old app: unregister them
        // with the old app's own CLI before it goes.
        if installed_cli.exists() {
            let _ = ok(&installed_cli.to_string_lossy(), &["service", "unregister"]).await;
            let labels: Vec<&str> = mac
                .agents
                .iter()
                .copied()
                .chain(mac.optional_agents.iter().map(|(label, _)| *label))
                .collect();
            wait_unloaded(&labels).await;
        }
        // Replaced whole: a file a newer build dropped must not linger inside
        // a signed app, where it breaks the seal.
        if app.exists() {
            std::fs::remove_dir_all(&app)
                .map_err(|e| failed(&format!("remove {}", app.display()), e))?;
        }
        must(
            "/usr/bin/ditto",
            &[&source.to_string_lossy(), &app.to_string_lossy()],
        )
        .await?;
        drop(mounted);
        // launchd finds the agents' programs in whichever copy of the app
        // LaunchServices has on record: record this one.
        let _ = ok(LSREGISTER, &["-f", &app.to_string_lossy()]).await;
        place_command(installer, &app, mac, staging.path()).await?;

        reporter.emit(&Event::Phase {
            phase: Phase::PostInstall,
            message: "starting the agents",
        });
        let cli_shown = installed_cli.to_string_lossy();
        must(&cli_shown, &["service", "register"])
            .await
            .map_err(|e| InstallError::PostInstallFailed(e.to_string()))?;
        for name in optional_to_register(mac.optional_agents, |label| {
            optional_loaded.contains(&label)
        }) {
            if !ok(&cli_shown, &["service", "register", name]).await {
                log::warn!("could not register the {name} agent again");
            }
        }
        // What macOS records about an agent has been seen to say "enabled"
        // with nothing loaded: ask launchd itself.
        for label in mac.agents {
            if !loaded(label).await {
                return Err(InstallError::PostInstallFailed(format!(
                    "launchd has not loaded {label}; `{cli_shown} service status` says what macOS recorded"
                )));
            }
        }

        reporter.emit(&Event::Complete {
            installed_version: &target.release.tag,
            components: &components,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::INSTALLER;

    const APP: MacApp = MacApp {
        bundle: "Super Test.app",
        team_id: "ABCDE12345",
        cli: "super-test-cli",
        agents: &["org.example.super-test", "org.example.super-test.hotkey"],
        optional_agents: &[("org.example.super-test.menu-bar", "menu-bar")],
        retired_labels: &["org.example.old"],
        retired_apps: &[("Old Test.app", "old-cli")],
        retired_binaries: &["old-daemon"],
    };

    #[test]
    fn the_app_goes_to_applications_and_its_cli_is_inside_it() {
        let app = app_path(&APP);
        assert_eq!(app, Path::new("/Applications/Super Test.app"));
        assert_eq!(
            cli_path(&app, APP.cli),
            Path::new("/Applications/Super Test.app/Contents/MacOS/super-test-cli")
        );
    }

    /// What `codesign --display --verbose=2` prints, in part.
    #[test]
    fn the_team_is_read_from_codesign() {
        let signed = "Executable=/Applications/Super Test.app/Contents/MacOS/super-test-app\n\
                      Identifier=org.example.super-test-app\n\
                      Authority=Developer ID Application: Example (ABCDE12345)\n\
                      TeamIdentifier=ABCDE12345\n";
        assert_eq!(team_of(signed), Some("ABCDE12345"));
        assert_eq!(team_of("Signature=adhoc\nTeamIdentifier=not set\n"), None);
        assert_eq!(team_of("Identifier=x\n"), None);
    }

    #[test]
    fn the_command_runs_the_cli_inside_the_app() {
        let script = wrapper_script(
            &INSTALLER,
            Path::new("/Applications/Super Test.app/Contents/MacOS/super-test-cli"),
        );
        assert!(script.starts_with("#!/bin/bash\n"));
        assert!(script.contains("# Used by the tests.\n"));
        assert!(script.ends_with(
            "exec \"/Applications/Super Test.app/Contents/MacOS/super-test-cli\" \"$@\"\n"
        ));
    }

    /// An update finds the command in place and nothing retired: no password.
    #[test]
    fn an_update_needs_no_root_phase() {
        let wanted = "#!/bin/bash\nexec x\n";
        assert!(
            root_work(
                Path::new("/usr/local/bin/t"),
                Path::new("/tmp/s/t"),
                Some(wanted),
                wanted,
                Vec::new(),
            )
            .is_none()
        );
    }

    /// A first install, or one over a command from before the app, writes it.
    #[test]
    fn a_missing_or_different_command_is_written() {
        for current in [None, Some("#!/bin/bash\nexec /usr/local/bin/old-cli\n")] {
            let manifest = root_work(
                Path::new("/usr/local/bin/t"),
                Path::new("/tmp/s/t"),
                current,
                "#!/bin/bash\nexec x\n",
                Vec::new(),
            )
            .unwrap();
            assert_eq!(manifest.entries.len(), 1);
            assert_eq!(manifest.entries[0].dest, Path::new("/usr/local/bin/t"));
            assert_eq!(manifest.entries[0].source, Path::new("/tmp/s/t"));
            assert_eq!(manifest.entries[0].mode, 0o755);
            assert!(manifest.removals.is_empty());
        }
    }

    #[test]
    fn retired_binaries_alone_still_need_the_root_phase() {
        let wanted = "#!/bin/bash\nexec x\n";
        let manifest = root_work(
            Path::new("/usr/local/bin/t"),
            Path::new("/tmp/s/t"),
            Some(wanted),
            wanted,
            vec![PathBuf::from("/usr/local/bin/old-daemon")],
        )
        .unwrap();
        assert!(manifest.entries.is_empty());
        assert_eq!(
            manifest.removals,
            [PathBuf::from("/usr/local/bin/old-daemon")]
        );
    }

    /// An update neither shows the menu bar item nor hides it.
    #[test]
    fn an_optional_agent_comes_back_only_when_it_was_loaded() {
        assert_eq!(
            optional_to_register(APP.optional_agents, |label| label
                == "org.example.super-test.menu-bar"),
            ["menu-bar"]
        );
        assert!(optional_to_register(APP.optional_agents, |_| false).is_empty());
    }
}
