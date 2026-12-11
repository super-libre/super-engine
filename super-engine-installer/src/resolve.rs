// SPDX-License-Identifier: GPL-3.0-only
//! Release resolution: pick the release to install (pin, stable, or beta) and
//! locate its tarball + `SHA256SUMS` assets for this host's target triple.

use super_engine_forge::{ForgeClient, Release, ReleaseKind, RepoRef};
use super_engine_spec::version::{parse_version, update_available};

use crate::errors::InstallError;

/// Map `std::env::consts::OS` and `ARCH`-shaped strings to a Rust target
/// triple. Only the platforms the products ship prebuilt releases for are
/// supported: Linux on x86-64 and ARM, Macs with Apple silicon, and Windows
/// on x86-64. Pure —
/// split out from [`target_triple`] so the whole mapping, unsupported
/// branches included, is testable without depending on the host actually
/// running the test.
///
/// # Errors
/// [`InstallError::UnsupportedArch`] on anything else (e.g. `mips`, or an
/// Intel Mac), naming the OS too when it isn't Linux.
fn target_triple_for(os: &str, arch: &str) -> Result<&'static str, InstallError> {
    match (os, arch) {
        ("linux", "x86_64") => Ok("x86_64-unknown-linux-gnu"),
        ("linux", "aarch64") => Ok("aarch64-unknown-linux-gnu"),
        ("linux", other) => Err(InstallError::UnsupportedArch(other.to_string())),
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        ("windows", "x86_64") => Ok("x86_64-pc-windows-msvc"),
        (os, arch) => Err(InstallError::UnsupportedArch(format!("{os} {arch}"))),
    }
}

/// Map the running host's OS and CPU architecture to a Rust target triple.
///
/// # Errors
/// [`InstallError::UnsupportedArch`] on a platform with no prebuilt release.
pub fn target_triple() -> Result<&'static str, InstallError> {
    target_triple_for(std::env::consts::OS, std::env::consts::ARCH)
}

/// Whether `triple` is a Mac's, whose release is a disk image holding the
/// app rather than a tarball of files.
#[must_use]
pub fn is_mac(triple: &str) -> bool {
    triple.ends_with("-apple-darwin")
}

/// Whether `triple` is Windows', whose release is installed for the user
/// alone, with no admin rights.
#[must_use]
pub fn is_windows(triple: &str) -> bool {
    triple.ends_with("-pc-windows-msvc")
}

/// The release's asset name for product `slug` and `triple` at `tag`,
/// `<slug>-<triple>[-beta].tar.gz`, or `.dmg` for a Mac ([`is_mac`]): the
/// `-beta` suffix is present exactly when `tag` parses as semver with a
/// non-empty prerelease component (e.g. `v0.2.3-beta.1`).
#[must_use]
pub fn tarball_name(slug: &str, triple: &str, tag: &str) -> String {
    let is_beta = parse_version(tag).is_some_and(|v| !v.pre.is_empty());
    let channel = if is_beta { "-beta" } else { "" };
    let extension = if is_mac(triple) { "dmg" } else { "tar.gz" };
    format!("{slug}-{triple}{channel}.{extension}")
}

/// A release resolved to a concrete, installable tarball + checksums asset
/// pair for the running host.
#[derive(Debug)]
pub struct ResolvedTarget {
    pub release: Release,
    pub tarball_url: String,
    pub tarball_name: String,
    pub sums_url: String,
}

/// Select a release from `releases` (newest-first, as forges return them):
/// `pin`, if given, must match a tag exactly; otherwise the highest-versioned
/// release of the requested channel wins (`beta` allows [`ReleaseKind::Prerelease`]
/// in addition to [`ReleaseKind::Published`]; [`ReleaseKind::Draft`] is never
/// selectable).
fn pick_release<'a>(
    releases: &'a [Release],
    pin: Option<&str>,
    beta: bool,
) -> Result<&'a Release, InstallError> {
    if let Some(tag) = pin {
        return releases.iter().find(|r| r.tag == tag).ok_or_else(|| {
            InstallError::NoReleaseFound(format!("tag {tag} not in the latest 100 releases"))
        });
    }
    releases
        .iter()
        .filter(|r| match r.kind {
            ReleaseKind::Published => true,
            ReleaseKind::Prerelease => beta,
            ReleaseKind::Draft => false,
        })
        .filter_map(|r| parse_version(&r.tag).map(|v| (v, r)))
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, r)| r)
        .ok_or_else(|| {
            InstallError::NoReleaseFound(format!(
                "no {} release found",
                if beta { "beta" } else { "stable" }
            ))
        })
}

/// Find `name` among `release`'s assets and return its download URL.
///
/// # Errors
/// [`InstallError::DownloadFailed`] naming the missing asset when `release`
/// does not carry one called `name`.
fn required_asset<'a>(release: &'a Release, name: &str) -> Result<&'a str, InstallError> {
    release
        .assets
        .iter()
        .find(|a| a.name == name)
        .map(|a| a.download_url.as_str())
        .ok_or_else(|| {
            InstallError::DownloadFailed(format!("release {} is missing asset {name}", release.tag))
        })
}

/// Resolve the release + this host's tarball/checksums assets to install.
///
/// Fetches up to one page (100) of releases from `client` — a single call
/// covers both the pinned and the unpinned/latest cases; a pin older than the
/// first 100 releases is out of scope and reported as [`InstallError::NoReleaseFound`].
///
/// # Errors
/// [`InstallError::NoReleaseFound`] when the release list was fetched but no
/// release matches `pin`/`beta`; [`InstallError::DownloadFailed`] when
/// fetching the release list itself fails, or when the selected release is
/// missing the tarball or `SHA256SUMS` asset for `triple`.
pub async fn resolve_target(
    client: &dyn ForgeClient,
    repo: &RepoRef,
    slug: &str,
    pin: Option<&str>,
    beta: bool,
    triple: &str,
) -> Result<ResolvedTarget, InstallError> {
    // A transport/API failure to even fetch the release list is a download
    // problem, not "nothing matched" — `NoReleaseFound` is reserved for the
    // list coming back and no release satisfying `pin`/`beta`.
    let releases = client
        .list_releases(repo)
        .await
        .map_err(|e| InstallError::DownloadFailed(e.to_string()))?;
    let release = pick_release(&releases, pin, beta)?;
    let name = tarball_name(slug, triple, &release.tag);
    let tarball_url = required_asset(release, &name)?.to_string();
    let sums_url = required_asset(release, "SHA256SUMS")?.to_string();
    Ok(ResolvedTarget {
        release: release.clone(),
        tarball_url,
        tarball_name: name,
        sums_url,
    })
}

/// Whether to install the release tagged `candidate` over an add-on whose
/// `installed` version was read from what is there: when none is installed,
/// or its version can't be read, or the release is newer. An equal version
/// is left alone, which also spares a restart. Products may share an
/// add-on, so a newer one than the release is never replaced: a stable
/// install after a beta one would otherwise take the beta's back.
#[must_use]
pub fn should_install(installed: Option<&str>, candidate: &str) -> bool {
    match installed {
        Some(have) if parse_version(have).is_some() => update_available(have, candidate),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super_engine_forge::{Release, ReleaseKind};
    use super_engine_protocol::test_product::TEST;

    fn rel(tag: &str, kind: ReleaseKind) -> Release {
        Release {
            tag: tag.to_string(),
            kind,
            assets: Vec::new(),
        }
    }

    #[test]
    fn pin_finds_exact_tag_or_errors() {
        let rels = vec![
            rel("v0.2.2", ReleaseKind::Published),
            rel("v0.2.1", ReleaseKind::Published),
        ];
        assert_eq!(
            pick_release(&rels, Some("v0.2.1"), false).unwrap().tag,
            "v0.2.1"
        );
        assert!(matches!(
            pick_release(&rels, Some("v9.9.9"), false),
            Err(crate::errors::InstallError::NoReleaseFound(_))
        ));
    }

    #[test]
    fn unpinned_takes_highest_of_channel() {
        let rels = vec![
            rel("v0.2.3-beta.1", ReleaseKind::Prerelease),
            rel("v0.2.2", ReleaseKind::Published),
            rel("v9.9.9", ReleaseKind::Draft),
        ];
        assert_eq!(pick_release(&rels, None, false).unwrap().tag, "v0.2.2");
        assert_eq!(
            pick_release(&rels, None, true).unwrap().tag,
            "v0.2.3-beta.1"
        );
    }

    /// On the beta channel a stable release outranks its own betas, and a
    /// beta of the next version outranks the stable. A product's install.sh
    /// picks the same way for `--beta`.
    #[test]
    fn unpinned_beta_takes_a_stable_over_its_own_betas() {
        let rels = vec![
            rel("v0.3.0", ReleaseKind::Published),
            rel("v0.3.0-beta.10", ReleaseKind::Prerelease),
            rel("v0.3.0-beta.9", ReleaseKind::Prerelease),
        ];
        assert_eq!(pick_release(&rels, None, true).unwrap().tag, "v0.3.0");
        let rels = vec![
            rel("v0.3.1-beta.1", ReleaseKind::Prerelease),
            rel("v0.3.0", ReleaseKind::Published),
        ];
        assert_eq!(
            pick_release(&rels, None, true).unwrap().tag,
            "v0.3.1-beta.1"
        );
    }

    #[test]
    fn tarball_name_follows_channel_of_the_tag() {
        assert_eq!(
            tarball_name(TEST.slug, "x86_64-unknown-linux-gnu", "v0.2.3-beta.1"),
            "super-test-x86_64-unknown-linux-gnu-beta.tar.gz"
        );
        assert_eq!(
            tarball_name(TEST.slug, "x86_64-unknown-linux-gnu", "v0.2.2"),
            "super-test-x86_64-unknown-linux-gnu.tar.gz"
        );
    }

    #[test]
    fn resolve_requires_tarball_and_sums_assets() {
        // pick_release result must carry both the tarball for this triple and
        // SHA256SUMS; missing either is an error naming the missing asset.
        // Exercise via the small helper `required_asset(&release, name)`.
        let r = rel("v0.2.2", ReleaseKind::Published); // no assets
        assert!(matches!(
            required_asset(&r, "SHA256SUMS"),
            Err(crate::errors::InstallError::DownloadFailed(_))
        ));
    }

    fn rel_with_assets(tag: &str, kind: ReleaseKind, assets: &[&str]) -> Release {
        Release {
            tag: tag.to_string(),
            kind,
            assets: assets
                .iter()
                .map(|name| super_engine_forge::ReleaseAsset {
                    name: (*name).to_string(),
                    download_url: format!("https://example.invalid/{name}"),
                    size: 0,
                })
                .collect(),
        }
    }

    #[test]
    fn pin_absent_errors_no_release_found() {
        let rels = vec![rel("v0.2.2", ReleaseKind::Published)];
        assert!(matches!(
            pick_release(&rels, Some("v9.9.9"), false),
            Err(crate::errors::InstallError::NoReleaseFound(_))
        ));
    }

    #[test]
    fn unpinned_stable_never_selects_a_prerelease_or_draft() {
        let rels = vec![
            rel("v9.9.9-beta.1", ReleaseKind::Prerelease),
            rel("v9.9.8", ReleaseKind::Draft), // higher than any published tag
            rel("v0.2.2", ReleaseKind::Published),
            rel("v0.2.1", ReleaseKind::Published),
        ];
        // Highest PUBLISHED release wins — not the higher-versioned
        // prerelease or draft.
        assert_eq!(pick_release(&rels, None, false).unwrap().tag, "v0.2.2");
    }

    #[test]
    fn unpinned_beta_includes_prereleases_but_never_drafts() {
        let rels = vec![
            rel("v9.9.9", ReleaseKind::Draft), // must never win, even in beta mode
            rel("v0.2.3-beta.2", ReleaseKind::Prerelease),
            rel("v0.2.2", ReleaseKind::Published),
        ];
        assert_eq!(
            pick_release(&rels, None, true).unwrap().tag,
            "v0.2.3-beta.2"
        );
    }

    #[test]
    fn unparsable_tags_are_ignored() {
        let rels = vec![
            rel("not-a-version", ReleaseKind::Published),
            rel("v0.2.2", ReleaseKind::Published),
        ];
        assert_eq!(pick_release(&rels, None, false).unwrap().tag, "v0.2.2");
        // All-unparsable list: no release satisfies the channel filter.
        let all_bad = vec![rel("garbage", ReleaseKind::Published)];
        assert!(matches!(
            pick_release(&all_bad, None, false),
            Err(crate::errors::InstallError::NoReleaseFound(_))
        ));
    }

    #[test]
    fn empty_release_list_errors() {
        let rels: Vec<Release> = Vec::new();
        assert!(matches!(
            pick_release(&rels, None, false),
            Err(crate::errors::InstallError::NoReleaseFound(_))
        ));
        assert!(matches!(
            pick_release(&rels, Some("v1.0.0"), false),
            Err(crate::errors::InstallError::NoReleaseFound(_))
        ));
    }

    #[test]
    fn beta_only_list_with_beta_false_errors() {
        let rels = vec![rel("v0.2.3-beta.1", ReleaseKind::Prerelease)];
        assert!(matches!(
            pick_release(&rels, None, false),
            Err(crate::errors::InstallError::NoReleaseFound(_))
        ));
        // The same list, with beta requested, does resolve.
        assert_eq!(
            pick_release(&rels, None, true).unwrap().tag,
            "v0.2.3-beta.1"
        );
    }

    #[tokio::test]
    async fn resolve_target_happy_path_returns_both_urls() {
        super_engine_forge::install_crypto_provider();
        let mut s = mockito::Server::new_async().await;
        let base = s.url();
        let releases_json = serde_json::json!([{
            "tag_name": "v0.2.3-beta.1",
            "draft": false,
            "prerelease": true,
            "assets": [
                {
                    "name": "super-test-x86_64-unknown-linux-gnu-beta.tar.gz",
                    "browser_download_url": format!("{base}/tarball"),
                    "size": 10,
                },
                {
                    "name": "SHA256SUMS",
                    "browser_download_url": format!("{base}/sums"),
                    "size": 10,
                },
            ],
        }])
        .to_string();
        let _m = s
            .mock("GET", "/repos/example/super-test/releases?per_page=100")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(&releases_json)
            .create_async()
            .await;

        let repo = super_engine_forge::RepoRef::parse(TEST.repo).unwrap();
        let client =
            super_engine_forge::Github::new(base.clone(), None, "super-engine-installer-tests");
        let target = resolve_target(
            &client,
            &repo,
            TEST.slug,
            None,
            true,
            "x86_64-unknown-linux-gnu",
        )
        .await
        .unwrap();
        assert_eq!(target.release.tag, "v0.2.3-beta.1");
        assert_eq!(target.tarball_url, format!("{base}/tarball"));
        assert_eq!(target.sums_url, format!("{base}/sums"));
        assert_eq!(
            target.tarball_name,
            "super-test-x86_64-unknown-linux-gnu-beta.tar.gz"
        );
    }

    #[tokio::test]
    async fn resolve_target_errors_when_release_is_missing_sha256sums() {
        super_engine_forge::install_crypto_provider();
        let mut s = mockito::Server::new_async().await;
        let base = s.url();
        let releases_json = serde_json::json!([{
            "tag_name": "v0.2.2",
            "draft": false,
            "prerelease": false,
            "assets": [
                {
                    "name": "super-test-x86_64-unknown-linux-gnu.tar.gz",
                    "browser_download_url": format!("{base}/tarball"),
                    "size": 10,
                },
            ],
        }])
        .to_string();
        let _m = s
            .mock("GET", "/repos/example/super-test/releases?per_page=100")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(&releases_json)
            .create_async()
            .await;

        let repo = super_engine_forge::RepoRef::parse(TEST.repo).unwrap();
        let client =
            super_engine_forge::Github::new(base.clone(), None, "super-engine-installer-tests");
        let err = resolve_target(
            &client,
            &repo,
            TEST.slug,
            None,
            false,
            "x86_64-unknown-linux-gnu",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            crate::errors::InstallError::DownloadFailed(_)
        ));
    }

    #[tokio::test]
    async fn resolve_target_errors_when_release_is_missing_the_arch_tarball() {
        super_engine_forge::install_crypto_provider();
        let mut s = mockito::Server::new_async().await;
        let base = s.url();
        let releases_json = serde_json::json!([{
            "tag_name": "v0.2.2",
            "draft": false,
            "prerelease": false,
            "assets": [
                {
                    "name": "SHA256SUMS",
                    "browser_download_url": format!("{base}/sums"),
                    "size": 10,
                },
            ],
        }])
        .to_string();
        let _m = s
            .mock("GET", "/repos/example/super-test/releases?per_page=100")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(&releases_json)
            .create_async()
            .await;

        let repo = super_engine_forge::RepoRef::parse(TEST.repo).unwrap();
        let client =
            super_engine_forge::Github::new(base.clone(), None, "super-engine-installer-tests");
        let err = resolve_target(
            &client,
            &repo,
            TEST.slug,
            None,
            false,
            "x86_64-unknown-linux-gnu",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            crate::errors::InstallError::DownloadFailed(_)
        ));
    }

    #[test]
    fn required_asset_missing_names_the_asset() {
        let r = rel_with_assets("v0.2.2", ReleaseKind::Published, &["SHA256SUMS"]);
        let err = required_asset(&r, "super-test-x86_64-unknown-linux-gnu.tar.gz").unwrap_err();
        match err {
            crate::errors::InstallError::DownloadFailed(msg) => {
                assert!(
                    msg.contains("super-test-x86_64-unknown-linux-gnu.tar.gz"),
                    "{msg}"
                );
            }
            other => panic!("expected DownloadFailed, got {other:?}"),
        }
    }

    #[test]
    fn target_triple_for_maps_every_supported_arch_and_rejects_the_rest() {
        // C11: exercised against the pure `target_triple_for` helper, not
        // `target_triple()` itself (which is pinned to whatever arch this
        // test binary happens to be compiled for) — so every branch,
        // including the unsupported one, is actually reachable in one test.
        assert_eq!(
            target_triple_for("linux", "x86_64").unwrap(),
            "x86_64-unknown-linux-gnu"
        );
        assert_eq!(
            target_triple_for("linux", "aarch64").unwrap(),
            "aarch64-unknown-linux-gnu"
        );
        // "arm64" is uname's/Apple's spelling, not Rust's — worth pinning
        // that this mapping does NOT alias it to aarch64 the way
        // `install.sh`'s shell-side `detect_triple` deliberately does.
        assert!(matches!(
            target_triple_for("linux", "arm64"),
            Err(crate::errors::InstallError::UnsupportedArch(a)) if a == "arm64"
        ));
        assert!(matches!(
            target_triple_for("linux", "mips"),
            Err(crate::errors::InstallError::UnsupportedArch(a)) if a == "mips"
        ));
    }

    /// The Mac release is for Apple silicon only.
    #[test]
    fn a_mac_installs_the_apple_silicon_release_only() {
        assert_eq!(
            target_triple_for("macos", "aarch64").unwrap(),
            "aarch64-apple-darwin"
        );
        assert!(matches!(
            target_triple_for("macos", "x86_64"),
            Err(crate::errors::InstallError::UnsupportedArch(a)) if a == "macos x86_64"
        ));
        assert!(matches!(
            target_triple_for("windows", "aarch64"),
            Err(crate::errors::InstallError::UnsupportedArch(a)) if a == "windows aarch64"
        ));
        assert!(matches!(
            target_triple_for("freebsd", "x86_64"),
            Err(crate::errors::InstallError::UnsupportedArch(a)) if a == "freebsd x86_64"
        ));
    }

    /// Windows on x86-64 installs a tarball, as Linux does.
    #[test]
    fn windows_installs_the_x86_64_tarball() {
        let triple = target_triple_for("windows", "x86_64").unwrap();
        assert_eq!(triple, "x86_64-pc-windows-msvc");
        assert!(is_windows(triple) && !is_mac(triple));
        assert_eq!(
            tarball_name(TEST.slug, triple, "v0.4.0"),
            "super-test-x86_64-pc-windows-msvc.tar.gz"
        );
    }

    /// A Mac release is a disk image, not a tarball.
    #[test]
    fn a_mac_release_is_a_disk_image() {
        assert_eq!(
            tarball_name(TEST.slug, "aarch64-apple-darwin", "v0.3.0-beta.9"),
            "super-test-aarch64-apple-darwin-beta.dmg"
        );
        assert_eq!(
            tarball_name(TEST.slug, "aarch64-apple-darwin", "v0.3.0"),
            "super-test-aarch64-apple-darwin.dmg"
        );
    }

    #[test]
    fn an_add_on_that_is_missing_or_unreadable_is_installed() {
        assert!(should_install(None, "v0.1.0"));
        assert!(should_install(Some("garbage"), "v0.1.0"));
    }

    #[test]
    fn a_newer_release_replaces_the_installed_add_on() {
        assert!(should_install(Some("0.1.0"), "v0.1.1"));
        assert!(should_install(Some("0.2.0-beta.1"), "v0.2.0"));
    }

    #[test]
    fn an_add_on_as_new_as_the_release_is_left_alone() {
        assert!(!should_install(Some("0.1.0"), "v0.1.0"));
    }

    /// A stable install after a beta one keeps the beta's newer add-on.
    #[test]
    fn a_newer_installed_add_on_is_never_replaced_by_an_older_release() {
        assert!(!should_install(Some("0.2.0-beta.1"), "v0.1.0"));
        assert!(!should_install(Some("0.3.0"), "v0.2.0"));
    }
}
