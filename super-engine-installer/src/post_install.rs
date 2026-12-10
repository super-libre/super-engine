// SPDX-License-Identifier: GPL-3.0-only
//! Post-install steps run back in the unprivileged user process after the
//! root phase has placed files: systemd service (re)start, app restart,
//! applet panel restart, turning on a new GNOME Shell extension,
//! launcher-cache nudge and legacy `~/.local` cleanup, then any
//! steps of the product's own ([`Installer::after_install`]). Every step is
//! best-effort (`log::warn!` on failure) except the daemon restart, the one
//! failure the app must hear about. The systemd unit is named after the
//! product's slug.
//!
//! `run`'s WHAT-to-do is a pure decision, separated from the HOW: [`plan`]
//! takes the coarse facts already known (or cheap to check) before any file
//! I/O or process spawn and returns an ordered [`Step`] list with no I/O of
//! its own; `run` computes those inputs, calls `plan`, and executes the
//! result through a thin per-step match. That seam is the whole decision
//! tree's test coverage — see `plan`'s unit tests below — without ever
//! needing a command-runner trait or a mocked OS.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super_engine_protocol::ProductSpec;

use crate::errors::InstallError;
use crate::stage::Components;
use crate::{AfterInstall, GnomeExtension, Installer, Retired};

/// Run `bin` with `args`, discarding output, returning whether it exited 0.
/// A spawn failure (binary missing, etc.) also counts as "not ok".
///
/// The output goes nowhere: left to the terminal, `pgrep` printed the PIDs
/// it found and `systemctl` said each retired unit "does not exist", in the
/// middle of the installer's own lines. Each caller logs its own warning
/// when a step it cares about fails.
async fn cmd_ok(bin: &str, args: &[&str]) -> bool {
    tokio::process::Command::new(bin)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success())
}

/// Whether `bin` resolves on the current `$PATH`.
fn on_path(bin: &str) -> bool {
    let path_env = std::env::var("PATH").unwrap_or_default();
    crate::escalate::which(bin, &path_env).is_some()
}

/// One post-install action, in the order [`plan`] returns them. Each variant
/// is a single, independent shell-out or filesystem tweak — see `run`'s
/// executor `match` for what each one actually does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// `systemctl --user daemon-reload`.
    DaemonReload,
    /// Remove a legacy `~/.config/systemd/user/<slug>.service` unit that
    /// would otherwise shadow the packaged one and keep launching the (now
    /// deleted) legacy `~/.local/bin` binary.
    RemoveLegacyUnit,
    /// `systemctl --user enable <slug>`.
    Enable,
    /// `systemctl --user restart|start <slug>` (verb picked at execution
    /// time, via `is-active`) — the one step whose failure is a hard error.
    RestartOrStart,
    /// Restart the app windows left running the binary the root phase just
    /// replaced, so they run the new release.
    RestartApp,
    /// Restart `cosmic-panel` so it picks up the just-updated applet binary.
    RestartPanel,
    /// Turn on the GNOME Shell extension this run installed where there was
    /// none: add it to `org.gnome.shell`'s `enabled-extensions`, and take it
    /// off `disabled-extensions`. One that was already there keeps what its
    /// user chose.
    EnableExtension,
    /// Nudge COSMIC's launcher caches (app grid + search backend) to rescan
    /// desktop entries.
    NudgeLaunchers,
    /// Remove pre-`/usr/local` per-user leftovers (bins/desktop files/icons).
    CleanupLegacy,
    // A product's own steps come after these, from
    // `Installer::after_install`.
}

/// What this run did to the product's GNOME Shell extension, when it
/// installed a release of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtensionChange {
    /// Installed where there was none.
    Installed,
    /// A newer release replaced the one there.
    Updated,
}

/// Decide which [`Step`]s to run, and in what order, from facts already known
/// before any post-install I/O: `components` (what was just installed or
/// updated), `applet_changes` (captured *before* the root phase ran: whether
/// an applet binary the panel may be running is replaced or removed),
/// `extension_change` (also captured before: whether the extension's release
/// went where there was none, or over an older one), and three
/// environment probes the caller
/// (`run`) is expected to have already made: `systemctl_available` (a `$PATH`
/// lookup), `panel_running` (a `pgrep` check) and `app_running` (whether an
/// app window other than the one running this installer is on the installed
/// binary). `panel_running` only matters
/// when `components.applet && applet_changes` — a caller may cheaply
/// pass `true` unconditionally for any other combination and it's simply
/// ignored. `app_running` likewise only matters when `components.app`.
///
/// Order: systemd install/enable/restart, then the app restart (after the
/// daemon's, so the new app meets the new daemon), then the applet's panel
/// restart, then turning on a new extension, then the launcher-cache nudge,
/// then legacy cleanup. Every file is already
/// placed by the time this runs — that all happens earlier, in the root phase
/// — so [`Step::CleanupLegacy`] is a single unconditional sweep rather than
/// one pass per component; removing files that were never there is a no-op, so
/// the sweep is idempotent whatever the selection.
#[must_use]
#[allow(clippy::fn_params_excessive_bools)] // interface fixed by the design doc: the booleans are the planner's whole point
pub fn plan(
    components: Components,
    applet_changes: bool,
    systemctl_available: bool,
    panel_running: bool,
    app_running: bool,
    extension_change: Option<ExtensionChange>,
) -> Vec<Step> {
    let mut steps = Vec::new();

    if components.daemon && systemctl_available {
        steps.push(Step::DaemonReload);
        steps.push(Step::RemoveLegacyUnit);
        steps.push(Step::Enable);
        steps.push(Step::RestartOrStart);
    }

    if components.app && app_running {
        steps.push(Step::RestartApp);
    }

    if components.applet && applet_changes && panel_running {
        steps.push(Step::RestartPanel);
    }

    if components.extension && extension_change == Some(ExtensionChange::Installed) {
        steps.push(Step::EnableExtension);
    }

    // The launcher nudge is skipped for an install of the daemon without
    // the app or the applet (the extension adds no launcher entry): an app
    // or applet install both add launcher-visible entries that benefit from
    // the rescan.
    let daemon_only = components.daemon && !components.app && !components.applet;
    if !daemon_only {
        steps.push(Step::NudgeLaunchers);
    }

    steps.push(Step::CleanupLegacy);

    steps
}

async fn step_daemon_reload() {
    if !cmd_ok("systemctl", &["--user", "daemon-reload"]).await {
        log::warn!("systemctl --user daemon-reload failed");
    }
}

/// A unit left in `~/.config/systemd/user` by an older install takes
/// precedence over the packaged one — remove it or systemd keeps launching
/// the (now deleted) legacy `~/.local/bin` binary.
fn step_remove_legacy_unit(unit: &str) {
    if let Some(home) = dirs::home_dir() {
        let legacy_unit = home.join(format!(".config/systemd/user/{unit}.service"));
        if legacy_unit.exists() {
            let _ = std::fs::remove_file(&legacy_unit);
        }
    }
}

async fn step_enable(unit: &str) {
    if !cmd_ok("systemctl", &["--user", "enable", unit]).await {
        log::warn!("systemctl --user enable {unit} failed");
    }
}

/// # Errors
/// [`InstallError::PostInstallFailed`] when the final `restart`/`start`
/// exits nonzero — the only step in the whole post-install sequence whose
/// failure is a hard error.
async fn step_restart_or_start(unit: &str) -> Result<(), InstallError> {
    let is_active = cmd_ok("systemctl", &["--user", "is-active", "--quiet", unit]).await;
    let verb = if is_active { "restart" } else { "start" };
    if cmd_ok("systemctl", &["--user", verb, unit]).await {
        Ok(())
    } else {
        Err(InstallError::PostInstallFailed(format!(
            "daemon {verb} failed: run `systemctl --user {verb} {unit}` manually"
        )))
    }
}

/// How long an app window gets to quit before the installer gives up on
/// restarting it.
const APP_QUIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Quit the app windows running the replaced binary, then start the new one.
/// Left alone, a window keeps running the previous release, and the daemon
/// refuses its session: its executable no longer matches the one the session
/// was approved for, so the user is asked to approve the app all over again.
/// When a window does not quit in time, no second one is started beside it.
async fn step_restart_app(app: &Path, pids: &[u32]) {
    for pid in pids {
        let _ = cmd_ok("kill", &["-TERM", &pid.to_string()]).await;
    }
    let deadline = Instant::now() + APP_QUIT_TIMEOUT;
    while pids
        .iter()
        .any(|pid| Path::new(&format!("/proc/{pid}")).exists())
    {
        if Instant::now() >= deadline {
            log::warn!("the app did not quit; not starting the updated one beside it");
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !launch_app(app).await {
        log::warn!("failed to start the updated app {}", app.display());
    }
}

/// Start `app` apart from this installer, so it outlives it: as a transient
/// systemd user unit where there is one, as the desktop starts apps, or else
/// in a session of its own.
async fn launch_app(app: &Path) -> bool {
    let app = app.to_string_lossy();
    if on_path("systemd-run") {
        cmd_ok("systemd-run", &["--user", "--collect", "--quiet", &app]).await
    } else {
        tokio::process::Command::new("setsid")
            .args(["-f", &app])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await
            .is_ok_and(|s| s.success())
    }
}

/// The user's processes running the installed app at `app`, or the copy the
/// root phase just replaced there, leaving out any that launched this
/// installer: an in-app update restarts its own app when the user asks.
fn running_app_pids(app: &Path) -> Vec<u32> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let launchers = ancestors_of_self();
    entries
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| !launchers.contains(pid))
        .filter(|pid| {
            std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|exe| runs_app(&exe, app))
        })
        .collect()
}

/// Whether `exe`, a process's `/proc/<pid>/exe`, is `app`, or the copy of it
/// replaced on disk, which `/proc` reports as `<app> (deleted)`.
fn runs_app(exe: &Path, app: &Path) -> bool {
    let exe = exe.as_os_str().as_encoded_bytes();
    let app = app.as_os_str().as_encoded_bytes();
    exe == app || exe.strip_suffix(b" (deleted)") == Some(app)
}

/// The pids of this process's parent, its parent's parent, and so on, short
/// of init.
fn ancestors_of_self() -> Vec<u32> {
    let mut ancestors = Vec::new();
    let mut pid = std::process::id();
    while let Some(parent) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .as_deref()
        .and_then(parent_pid)
        .filter(|&parent| parent > 1)
    {
        ancestors.push(parent);
        pid = parent;
    }
    ancestors
}

/// The parent pid in a `/proc/<pid>/stat` line: the second field after the
/// command name, which is in parentheses and may itself hold spaces or `)`.
fn parent_pid(stat: &str) -> Option<u32> {
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// `pgrep`/`pkill` arguments that match the COSMIC panel itself: the process
/// named `cosmic-panel`. `-f cosmic-panel` matched any process whose command
/// line merely contains it, as each `cosmic-panel-button` does, and as a
/// terminal running `journalctl | grep cosmic-panel` would, so restarting the
/// panel killed those as well.
const PANEL_PROCESS: [&str; 2] = ["-x", "cosmic-panel"];

async fn step_restart_panel() {
    if !cmd_ok("pkill", &PANEL_PROCESS).await {
        log::warn!("failed to restart cosmic-panel to load the updated applet");
    }
}

/// The `org.gnome.shell` keys that list extensions by UUID.
const ENABLED_EXTENSIONS: &str = "enabled-extensions";
const DISABLED_EXTENSIONS: &str = "disabled-extensions";

/// `gsettings get org.gnome.shell <key>`'s output, when it succeeds.
async fn shell_setting(key: &str) -> Option<String> {
    let output = tokio::process::Command::new("gsettings")
        .args(["get", "org.gnome.shell", key])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .await
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Turn on the extension `extension` names for the user running the
/// installer. GNOME Shell reads `enabled-extensions` as it changes, but finds
/// an extension's files only at login, so the extension loads at the next
/// one.
async fn step_enable_extension(extension: &GnomeExtension) {
    let uuid = extension.uuid;
    let Some(enabled) = shell_setting(ENABLED_EXTENSIONS).await else {
        log::warn!(
            "could not read GNOME Shell's enabled extensions; turn it on with: gnome-extensions enable {uuid}"
        );
        return;
    };
    if let Some(value) = crate::extension::enabled_with(&enabled, uuid)
        && !cmd_ok(
            "gsettings",
            &["set", "org.gnome.shell", ENABLED_EXTENSIONS, &value],
        )
        .await
    {
        log::warn!(
            "could not turn on the GNOME Shell extension; turn it on with: gnome-extensions enable {uuid}"
        );
        return;
    }
    if let Some(disabled) = shell_setting(DISABLED_EXTENSIONS).await
        && let Some(value) = crate::extension::disabled_without(&disabled, uuid)
        && !cmd_ok(
            "gsettings",
            &["set", "org.gnome.shell", DISABLED_EXTENSIONS, &value],
        )
        .await
    {
        log::warn!("could not take the GNOME Shell extension off the disabled list");
    }
}

/// Nudge COSMIC's launcher caches (app grid + search backend): both scan
/// desktop entries at session start and miss entries added to a directory
/// they weren't watching. They respawn on demand and rescan.
async fn step_nudge_launchers() {
    let _ = tokio::process::Command::new("pkill")
        .args(["-f", "^cosmic-app-library$"])
        .status()
        .await;
    let _ = tokio::process::Command::new("pkill")
        .args(["-f", "^cosmic-launcher$"])
        .status()
        .await;
    let _ = tokio::process::Command::new("pkill")
        .args(["-f", "^pop-launcher( |$)"])
        .status()
        .await;
}

/// Stop and disable the user units of the products this one replaces, so
/// their daemon is down before this one starts and does not come back at the
/// next login. Runs before the root phase, while the unit files are still
/// there to disable. Best-effort: a unit that was never installed fails to
/// disable, and that is the common case.
pub async fn stop_retired_units(retired: &Retired) {
    if retired.units.is_empty() || !on_path("systemctl") {
        return;
    }
    for unit in retired.units {
        if cmd_ok("systemctl", &["--user", "disable", "--now", unit]).await {
            log::info!("Stopped and disabled {unit}, which this install replaces");
        }
    }
}

/// Bins, desktop files, and icons the pre-`/usr/local` per-user install left
/// behind — cleared so they don't shadow (or duplicate in launchers) the
/// fresh install.
fn cleanup_legacy(product: &ProductSpec) {
    let Some(home) = dirs::home_dir() else {
        return;
    };
    for path in legacy_paths(product) {
        let _ = std::fs::remove_file(home.join(path));
    }
}

/// What [`cleanup_legacy`] removes, relative to `$HOME`.
fn legacy_paths(product: &ProductSpec) -> Vec<String> {
    let slug = product.slug;
    let mut paths: Vec<String> = [
        slug.to_string(),
        product.daemon_binary(),
        format!("{slug}-cli"),
        product.consent_helper(),
        product.short_name.to_string(),
        format!("{slug}-app"),
        format!("{slug}-cosmic-applet"),
        format!("{slug}-applet-full"),
        format!("{slug}-applet-left"),
        format!("{slug}-applet-right"),
    ]
    .into_iter()
    .map(|name| format!(".local/bin/{name}"))
    .collect();
    for name in [
        "app",
        "cosmic-applet-full",
        "cosmic-applet-left",
        "cosmic-applet-right",
    ] {
        paths.push(format!(".local/share/applications/{slug}-{name}.desktop"));
    }
    paths.push(format!(".local/share/icons/{slug}-app.svg"));
    for name in ["app", "cosmic-applet"] {
        paths.push(format!(
            ".local/share/icons/hicolor/scalable/apps/{slug}-{name}.svg"
        ));
    }
    paths.push(format!(".local/share/metainfo/{slug}-app.metainfo.xml"));
    paths
}

/// Everything that happens back in the user process after the root phase has
/// placed files. Computes the environment probes [`plan`] needs, gets back
/// an ordered [`Step`] list, and executes it through a thin per-step
/// `match` — that seam is what makes the whole decision tree ([`plan`]'s
/// unit tests) testable without ever touching the filesystem or a real
/// shell-out.
///
/// `applet_changes` must be captured *before* the root phase ran — it decides
/// whether the panel needs restarting to pick up a *changed* applet binary:
/// the applet replaced by a newer release, or the one the product once
/// bundled removed in its favor. An applet installed fresh, or kept because
/// it is already current, needs no restart. `extension_change` is captured
/// before it too: see [`ExtensionChange`].
///
/// The product's own steps ([`Installer::after_install`]) run last, and only
/// once the shared ones have succeeded.
///
/// # Errors
/// [`InstallError::PostInstallFailed`] only when the daemon restart/start
/// itself fails ([`Step::RestartOrStart`]) — every other step is best-effort
/// and only logs a warning.
pub async fn run(
    installer: &Installer,
    components: &Components,
    applet_changes: bool,
    extension_change: Option<ExtensionChange>,
    interactive: bool,
    prefix: &Path,
) -> Result<(), InstallError> {
    let product = installer.product;
    let unit = product.slug;
    let systemctl_available = on_path("systemctl");
    if components.daemon && !systemctl_available {
        log::warn!("systemctl not found on PATH; skipping daemon service setup");
    }
    // Only worth the `pgrep` shell-out when it could actually matter —
    // `plan` re-checks the same `components.applet && applet_changes`
    // guard itself, so passing `false` when it doesn't apply is equivalent.
    let panel_running =
        components.applet && applet_changes && cmd_ok("pgrep", &PANEL_PROCESS).await;
    // Each app with the windows still running the binary the root phase
    // replaced.
    let running_apps: Vec<(PathBuf, Vec<u32>)> = if components.app {
        installer
            .apps
            .iter()
            .map(|app| prefix.join("bin").join(app))
            .map(|app| {
                let pids = running_app_pids(&app);
                (app, pids)
            })
            .filter(|(_, pids)| !pids.is_empty())
            .collect()
    } else {
        Vec::new()
    };

    for step in plan(
        *components,
        applet_changes,
        systemctl_available,
        panel_running,
        !running_apps.is_empty(),
        extension_change,
    ) {
        match step {
            Step::DaemonReload => step_daemon_reload().await,
            Step::RemoveLegacyUnit => step_remove_legacy_unit(unit),
            Step::Enable => step_enable(unit).await,
            // C8 INVARIANT: this is the ONLY `?` in this match. Every other
            // step function returns `()`, not `Result` — best-effort by
            // construction, not merely by convention here — so adding a `?`
            // to another arm first requires changing that step's own
            // function signature. If you're doing that deliberately,
            // update `only_restart_or_start_step_is_a_hard_error` below (it
            // pins this match having exactly one `?`, on this arm) and this
            // module's doc comment, which documents `RestartOrStart` as the
            // sole hard error.
            Step::RestartOrStart => step_restart_or_start(unit).await?,
            Step::RestartApp => {
                for (app, pids) in &running_apps {
                    step_restart_app(app, pids).await;
                }
            }
            Step::RestartPanel => step_restart_panel().await,
            Step::EnableExtension => {
                if let Some(extension) = &installer.gnome_extension {
                    step_enable_extension(extension).await;
                }
            }
            Step::NudgeLaunchers => step_nudge_launchers().await,
            Step::CleanupLegacy => cleanup_legacy(product),
        }
    }

    // GNOME Shell finds an extension's files only at login, and can't be
    // restarted under Wayland without ending the session.
    if components.extension && extension_change.is_some() {
        log::info!("log out and back in to load the GNOME Shell extension");
    }

    if let Some(after_install) = installer.after_install {
        after_install(&AfterInstall {
            components: *components,
            interactive,
            cosmic_available: on_path("cosmic-panel"),
            gnome_available: on_path("gnome-shell"),
            prefix,
        });
    }

    Ok(())
}

// Unix only: these lay out, and run, the Linux and macOS install this
// installer writes: `/usr/local` paths, modes and shell commands.
#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// The PIDs `pgrep` lists for `args`.
    fn pgrep(args: &[&str]) -> Vec<u32> {
        let out = std::process::Command::new("pgrep")
            .args(args)
            .output()
            .expect("pgrep runs");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .collect()
    }

    #[tokio::test]
    async fn a_command_is_ok_only_when_it_exits_zero() {
        assert!(cmd_ok("sh", &["-c", "echo out; echo err >&2"]).await);
        assert!(!cmd_ok("sh", &["-c", "echo err >&2; exit 1"]).await);
        assert!(!cmd_ok("super-engine-no-such-command", &[]).await);
    }

    #[test]
    fn the_panel_match_skips_processes_that_only_mention_it() {
        // A shell whose command line names the panel without being it, as a
        // `cosmic-panel-button` or a `grep cosmic-panel` does. The trailing
        // `:` keeps the shell from exec'ing `sleep` in its place, which
        // would drop the name from the command line.
        let mut child = std::process::Command::new("sh")
            .args(["-c", "sleep 30; :", "cosmic-panel-button"])
            .spawn()
            .expect("sh spawns");
        let pid = child.id();
        let mentioned = pgrep(&["-f", "cosmic-panel-button"]).contains(&pid);
        let matched = pgrep(&PANEL_PROCESS).contains(&pid);
        let _ = child.kill();
        let _ = child.wait();
        assert!(mentioned, "the old -f pattern matched it");
        assert!(!matched, "the panel match must not");
    }

    fn all_three() -> Components {
        Components {
            daemon: true,
            app: true,
            applet: true,
            extension: false,
        }
    }

    fn daemon_only() -> Components {
        Components {
            daemon: true,
            app: false,
            applet: false,
            extension: false,
        }
    }

    /// C8: pins that `Step::RestartOrStart` is the ONLY hard-error arm in
    /// `run`'s per-step executor match. `run` itself can't be driven
    /// directly without shelling out to real systemd/COSMIC commands — and
    /// several steps (`cleanup_legacy`, ...) touch the
    /// real `$HOME`, so calling them for real from a test would risk
    /// mutating the test-runner's actual machine, not a real seam to test
    /// through. Absent an executable seam, this pins the invariant
    /// structurally instead: it re-reads this file's own source and counts
    /// `?` inside the per-step match, so a future edit that adds a second
    /// `?` arm (silently promoting a best-effort step to a hard error)
    /// fails this test rather than passing unnoticed. Also scans for
    /// `return Err` — the other obvious spelling of a hard error, one a
    /// future arm could use without ever touching the `?` count above.
    #[test]
    fn only_restart_or_start_step_is_a_hard_error() {
        let src = include_str!("post_install.rs");
        let match_start = src
            .find("match step {")
            .expect("run's per-step executor match must exist");
        let match_end = src[match_start..]
            .find("\n    }\n")
            .expect("the per-step match must close");
        let match_block = &src[match_start..match_start + match_end];
        // Strip `//`-comment lines before counting: this very match block
        // carries a doc comment that itself mentions the character being
        // counted, which would otherwise inflate the count.
        let code_only: String = match_block
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");

        assert_eq!(
            code_only.matches('?').count(),
            1,
            "expected exactly one `?` in run's executor match (Step::RestartOrStart); \
             found a different count — every other step must stay best-effort:\n{code_only}"
        );
        assert!(
            code_only.contains("Step::RestartOrStart => step_restart_or_start(unit).await?"),
            "the one `?` must be on the RestartOrStart arm specifically:\n{code_only}"
        );
        // `?` isn't the only way an arm could turn hard-error: an arm could
        // instead be a block that does `return Err(..)` directly, which
        // wouldn't move the `?` count above and would slip past the assert
        // just made. Catch that spelling too.
        assert_eq!(
            code_only.matches("return Err").count(),
            0,
            "found a `return Err` in run's executor match outside the `?` \
             this test already pins — every other step must stay best-effort:\n{code_only}"
        );
    }

    #[test]
    fn plan_daemon_only_skips_launcher_nudge_and_applet_restart() {
        // Even with every environment probe favorable (systemctl+cosmic
        // available, applet "already installed", panel and app "running") —
        // none of that matters when the applet and app aren't part of THIS
        // run's components.
        let steps = plan(daemon_only(), true, true, true, true, None);
        assert!(!steps.contains(&Step::NudgeLaunchers));
        assert!(!steps.contains(&Step::RestartPanel));
        assert!(!steps.contains(&Step::RestartApp));
    }

    /// An app window is restarted only when this run replaced the app and a
    /// window is on it.
    #[test]
    fn plan_app_restart_requires_the_app_selected_and_running() {
        let app_only = Components {
            daemon: false,
            app: true,
            applet: false,
            extension: false,
        };
        assert!(plan(app_only, false, true, false, true, None).contains(&Step::RestartApp));
        assert!(!plan(app_only, false, true, false, false, None).contains(&Step::RestartApp));
        assert!(!plan(daemon_only(), false, true, false, true, None).contains(&Step::RestartApp));
    }

    #[test]
    fn plan_applet_restart_requires_selected_changed_and_running_all_three() {
        let applet_only = Components {
            daemon: false,
            app: false,
            applet: true,
            extension: false,
        };
        assert!(plan(applet_only, true, false, true, false, None).contains(&Step::RestartPanel));
        // No running applet's binary changes (a fresh install, or an applet
        // already current): no restart even if the panel is running.
        assert!(!plan(applet_only, false, false, true, false, None).contains(&Step::RestartPanel));
        // An applet's binary changes, but the panel isn't currently running:
        // nothing to restart.
        assert!(!plan(applet_only, true, false, false, false, None).contains(&Step::RestartPanel));
        // Applet not selected THIS run (e.g. a daemon-only update), even
        // though it was installed before and the panel is running.
        assert!(!plan(daemon_only(), true, false, true, false, None).contains(&Step::RestartPanel));
    }

    #[test]
    fn plan_no_systemctl_means_no_systemd_steps() {
        let steps = plan(all_three(), true, false, true, false, None);
        assert!(!steps.contains(&Step::DaemonReload));
        assert!(!steps.contains(&Step::RemoveLegacyUnit));
        assert!(!steps.contains(&Step::Enable));
        assert!(!steps.contains(&Step::RestartOrStart));
    }

    #[test]
    fn plan_no_daemon_component_means_no_systemd_steps_even_if_available() {
        let app_only = Components {
            daemon: false,
            app: true,
            applet: false,
            extension: false,
        };
        let steps = plan(app_only, false, true, false, false, None);
        assert!(!steps.iter().any(|s| matches!(
            s,
            Step::DaemonReload | Step::RemoveLegacyUnit | Step::Enable | Step::RestartOrStart
        )));
    }

    #[test]
    fn plan_cleanup_legacy_always_runs_regardless_of_every_other_gate() {
        assert!(
            plan(Components::default(), false, false, false, false, None)
                .contains(&Step::CleanupLegacy)
        );
        assert!(plan(all_three(), true, true, true, true, None).contains(&Step::CleanupLegacy));
    }

    #[test]
    fn plan_app_only_nudges_launchers_with_no_systemd_or_shortcut_steps() {
        let app_only = Components {
            daemon: false,
            app: true,
            applet: false,
            extension: false,
        };
        let steps = plan(app_only, false, true, false, false, None);
        assert!(steps.contains(&Step::NudgeLaunchers));
        assert!(
            !steps
                .iter()
                .any(|s| matches!(s, Step::DaemonReload | Step::RestartOrStart))
        );
    }

    #[test]
    fn plan_full_update_interactive_uses_the_documented_step_order() {
        // Everything on: daemon+app+applet all selected (an "all" update),
        // the applet was already installed and its panel is currently
        // running, an app window is open, systemctl and cosmic-panel both
        // available, interactive session. The documented order for the
        // "all" case: systemd install/enable/(re)start, app restart, applet
        // panel restart, launcher nudge, legacy cleanup.
        let steps = plan(all_three(), true, true, true, true, None);
        assert_eq!(
            steps,
            vec![
                Step::DaemonReload,
                Step::RemoveLegacyUnit,
                Step::Enable,
                Step::RestartOrStart,
                Step::RestartApp,
                Step::RestartPanel,
                Step::NudgeLaunchers,
                Step::CleanupLegacy,
            ]
        );
    }

    /// A window counts as running the installed app on the installed path, or
    /// on the copy the root phase replaced there, and on nothing else: not a
    /// development build of the same name, nor a path that merely starts
    /// with it.
    #[test]
    fn a_window_runs_the_app_on_its_path_or_the_replaced_copy() {
        let app = Path::new("/usr/local/bin/super-test-app");
        assert!(runs_app(Path::new("/usr/local/bin/super-test-app"), app));
        assert!(runs_app(
            Path::new("/usr/local/bin/super-test-app (deleted)"),
            app
        ));
        assert!(!runs_app(
            Path::new("/home/u/super-test/target/debug/super-test-app"),
            app
        ));
        assert!(!runs_app(
            Path::new("/usr/local/bin/super-test-app-old"),
            app
        ));
    }

    /// The parent pid comes after the command name, which can hold spaces
    /// and parentheses of its own.
    #[test]
    fn parent_pid_reads_past_the_command_name() {
        assert_eq!(parent_pid("123 (super-test-app) S 45 123 123 0"), Some(45));
        assert_eq!(parent_pid("123 (a b) c) S 7 123 123 0"), Some(7));
        assert_eq!(parent_pid("garbage"), None);
    }

    /// This process's own ancestry is readable, and never includes itself.
    #[cfg(target_os = "linux")]
    #[test]
    fn ancestors_of_self_names_the_parent_first() {
        let ancestors = ancestors_of_self();
        assert_eq!(
            ancestors.first().copied(),
            Some(std::os::unix::process::parent_id()).filter(|&p| p > 1)
        );
        assert!(!ancestors.contains(&std::process::id()));
    }

    /// The per-user leftovers are the product's own: its binaries, launcher
    /// entries, icons and metainfo under `~/.local`, and nothing of another
    /// product's.
    #[test]
    fn legacy_paths_are_the_products_own() {
        use super_engine_protocol::test_product::TEST;
        let paths = legacy_paths(&TEST);
        for expected in [
            ".local/bin/super-test-daemon",
            ".local/bin/test",
            ".local/bin/super-test-applet-left",
            ".local/share/applications/super-test-cosmic-applet-full.desktop",
            ".local/share/icons/super-test-app.svg",
            ".local/share/icons/hicolor/scalable/apps/super-test-cosmic-applet.svg",
            ".local/share/metainfo/super-test-app.metainfo.xml",
        ] {
            assert!(paths.iter().any(|p| p == expected), "missing {expected}");
        }
        assert!(
            paths
                .iter()
                .all(|p| p.contains("super-test") || p == ".local/bin/test"),
            "{paths:?}"
        );
    }

    #[test]
    fn plan_turns_on_only_an_extension_installed_where_there_was_none() {
        let extension_only = Components {
            extension: true,
            ..Components::default()
        };
        let installed = Some(ExtensionChange::Installed);
        assert!(
            plan(extension_only, false, false, false, false, installed)
                .contains(&Step::EnableExtension)
        );
        // An update keeps what its user chose, on or off, and so does one
        // kept because it is already current.
        let updated = Some(ExtensionChange::Updated);
        assert!(
            !plan(extension_only, false, false, false, false, updated)
                .contains(&Step::EnableExtension)
        );
        assert!(
            !plan(extension_only, false, false, false, false, None)
                .contains(&Step::EnableExtension)
        );
        assert!(
            !plan(daemon_only(), false, true, false, false, installed)
                .contains(&Step::EnableExtension)
        );
    }
}
