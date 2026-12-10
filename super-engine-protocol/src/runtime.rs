// SPDX-License-Identifier: GPL-3.0-only
//! Secure path helpers: socket-path construction under the per-user runtime
//! directory — `$XDG_RUNTIME_DIR/<short name>/` on Linux, the Darwin
//! per-user temp directory's `<short name>/` on macOS, and
//! `%LOCALAPPDATA%\<short name>\` on Windows.

use crate::product::ProductSpec;

/// The longest path a pathname Unix socket may occupy, terminator included:
/// the size of `sockaddr_un::sun_path`. Linux gives 108 bytes, macOS 104.
/// Callers that mint a socket *name* budget against this — see the subprocess
/// backend's instance key.
#[cfg(target_os = "linux")]
pub const SUN_PATH_MAX: usize = 108;
/// See [`SUN_PATH_MAX`].
#[cfg(target_os = "macos")]
pub const SUN_PATH_MAX: usize = 104;
/// See [`SUN_PATH_MAX`]. Windows serves a named pipe, not a socket, and the
/// pipe's name may be up to 256 characters. A backend's instance key is still
/// budgeted against its path, and Linux's budget fits in a pipe name.
#[cfg(windows)]
pub const SUN_PATH_MAX: usize = 108;

/// Directory prefixes a runtime path is allowed to resolve under.
///
/// The point is not that these are the only writable directories, but that
/// each is per-user and not attacker-controlled, so a socket bound below one
/// cannot be pre-created or swapped by another local user.
///
/// On Linux that is the systemd-provided `/run/user/<uid>`, plus `/tmp` for
/// the fallback and for hosts without a runtime dir.
#[cfg(target_os = "linux")]
const ALLOWED_PREFIXES: &[&str] = &["/run/user/", "/tmp/"];

/// See [`ALLOWED_PREFIXES`]. macOS has no `/run/user`; the equivalent is the
/// Darwin per-user temp directory, `/var/folders/<xx>/<hash>/T/`, which the
/// OS creates mode 0700 and owned by the user. Both spellings are listed
/// because `/var` is a symlink to `/private/var`, so canonicalizing any path
/// under it rewrites the prefix — likewise `/tmp` → `/private/tmp`.
#[cfg(target_os = "macos")]
const ALLOWED_PREFIXES: &[&str] = &[
    "/var/folders/",
    "/private/var/folders/",
    "/tmp/",
    "/private/tmp/",
];

/// The per-user runtime directory this platform puts sockets in, before any
/// validation.
///
/// Linux: `$XDG_RUNTIME_DIR`, falling back to the `/run/user/<uid>` systemd
/// would have set it to.
#[cfg(target_os = "linux")]
fn runtime_dir_hint() -> String {
    std::env::var("XDG_RUNTIME_DIR")
        .unwrap_or_else(|_| format!("/run/user/{}", unsafe { libc::getuid() }))
}

/// See [`runtime_dir_hint`].
///
/// macOS: `$XDG_RUNTIME_DIR` is honored when set — nothing on macOS sets it,
/// but the daemon's own integration tests do, and an override that works on
/// one platform should work on both. Otherwise the Darwin per-user temp
/// directory, read from `confstr(_CS_DARWIN_USER_TEMP_DIR)` rather than
/// `$TMPDIR`.
///
/// `confstr` rather than the environment variable because the two disagree
/// exactly when it matters: `$TMPDIR` is inherited, so a daemon started from
/// a shell with `TMPDIR` overridden — or a launchd agent, which is handed a
/// different environment entirely — would bind somewhere its clients do not
/// look. `confstr` asks the kernel and gives every process of this user the
/// same answer.
#[cfg(target_os = "macos")]
fn runtime_dir_hint() -> String {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
    {
        return xdg;
    }
    darwin_user_temp_dir().unwrap_or_else(|| "/tmp".to_string())
}

/// See [`runtime_dir_hint`].
///
/// Windows: `%LOCALAPPDATA%`, the user's own local application data folder,
/// which only that user, `SYSTEM` and administrators can open.
/// `$XDG_RUNTIME_DIR` is honored when set, as on macOS, for the daemon's own
/// tests; [`is_allowed`] still requires it to be under `%LOCALAPPDATA%`.
#[cfg(windows)]
fn runtime_dir_hint() -> String {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
    {
        return xdg;
    }
    local_app_data().map_or_else(String::new, |dir| dir.to_string_lossy().into_owned())
}

/// `%LOCALAPPDATA%`, as the shell knows it (`FOLDERID_LocalAppData`), not as
/// the environment variable says.
#[cfg(windows)]
fn local_app_data() -> Option<std::path::PathBuf> {
    dirs::data_local_dir()
}

/// `confstr(_CS_DARWIN_USER_TEMP_DIR)` — the per-user temp directory, e.g.
/// `/var/folders/xt/<hash>/T/`, with its trailing slash trimmed.
///
/// `None` when `confstr` reports the name is unavailable (it returns 0 and
/// sets `errno`), which in practice means a stripped-down environment with no
/// per-user directory provisioned. The caller degrades to `/tmp`.
#[cfg(target_os = "macos")]
fn darwin_user_temp_dir() -> Option<String> {
    // First call with a null buffer asks for the required size, terminator
    // included. `confstr` returns 0 for an unsupported name.
    let needed = unsafe { libc::confstr(libc::_CS_DARWIN_USER_TEMP_DIR, std::ptr::null_mut(), 0) };
    if needed == 0 {
        return None;
    }
    let mut buf = vec![0u8; needed];
    let written = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    // A second call that needs *more* room than the first reported means the
    // value changed underneath us; treat it as unavailable rather than
    // returning a truncated directory that would silently be the wrong one.
    if written == 0 || written > buf.len() {
        return None;
    }
    // `written` counts the NUL terminator.
    buf.truncate(written - 1);
    let dir = String::from_utf8(buf).ok()?;
    Some(dir.trim_end_matches('/').to_string())
}

/// Build a validated runtime path `<runtime dir>/<short name>/<relative>` with
/// path-traversal / prefix / length checks on the runtime dir and a
/// `/tmp/<short name>/<relative>` fallback. `relative` is a caller-controlled
/// subpath (a bare filename, or e.g. `backends/<name>.sock`) joined after the
/// product's directory.
///
/// The runtime dir is `$XDG_RUNTIME_DIR` on Linux and the Darwin per-user
/// temp directory on macOS — see [`runtime_dir_hint`].
///
/// Shared entry point for every runtime socket so callers can't bypass the
/// SSRF/traversal guards with a hand-rolled runtime-dir join.
#[must_use]
pub fn secure_runtime_path(product: &ProductSpec, relative: &str) -> std::path::PathBuf {
    let fallback = || fallback_path(product, relative);
    let runtime_dir = runtime_dir_hint();

    if runtime_dir.is_empty() || runtime_dir.len() > 256 {
        log::warn!("Invalid runtime dir length, using fallback");
        return fallback();
    }
    if runtime_dir.contains("..") || runtime_dir.contains('\0') {
        log::warn!("Potential path traversal in runtime dir, using fallback");
        return fallback();
    }
    if !is_allowed(&runtime_dir) {
        log::warn!("Runtime dir outside allowed directories: {runtime_dir}, using fallback");
        return fallback();
    }

    let path = std::path::PathBuf::from(runtime_dir)
        .join(product.short_name)
        .join(relative);
    if let Ok(canonical) = path.canonicalize() {
        if !is_allowed(&canonical.to_string_lossy()) {
            log::warn!("Canonical runtime path {relative} outside allowed directories, fallback");
            return fallback();
        }
        plain_path(canonical)
    } else {
        path
    }
}

/// Where [`secure_runtime_path`] puts `relative` when the runtime dir is
/// unusable: `/tmp/<short name>/<relative>`.
#[cfg(unix)]
fn fallback_path(product: &ProductSpec, relative: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("/tmp/{}/{relative}", product.short_name))
}

/// See the Unix [`fallback_path`]. Windows has no `/tmp`: the user's temp
/// folder, `%TEMP%\<short name>\<relative>`.
#[cfg(windows)]
fn fallback_path(product: &ProductSpec, relative: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(product.short_name).join(relative)
}

/// Whether `path` sits under one of [`ALLOWED_PREFIXES`].
#[cfg(unix)]
fn is_allowed(path: &str) -> bool {
    ALLOWED_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

/// Whether `path` sits under `%LOCALAPPDATA%`, the Windows counterpart of
/// [`ALLOWED_PREFIXES`]: a folder of the user's own, which no other user can
/// create anything in.
///
/// Windows paths compare without case, and a canonical one is spelled
/// `\\?\C:\...`, so both sides drop that prefix and are lowercased first.
#[cfg(windows)]
fn is_allowed(path: &str) -> bool {
    fn comparable(path: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(
            path.strip_prefix(VERBATIM_PREFIX)
                .unwrap_or(path)
                .to_lowercase(),
        )
    }
    local_app_data()
        .is_some_and(|root| comparable(path).starts_with(comparable(&root.to_string_lossy())))
}

/// Get the path of the product's HTTP-protocol Unix socket
/// (`<slug>-http.sock`) — the daemon's sole client-facing
/// listener, which all clients connect to.
///
/// A non-empty `<PREFIX>_HTTP_SOCKET` overrides the
/// path verbatim (tests use this to bind a unique socket per run without
/// touching the runtime dir). Both the daemon and every client resolve their
/// path through here, so the override applies uniformly — set it and both ends
/// agree. When unset, the path is `<runtime dir>/<short name>/<slug>-http.sock` via
/// [`secure_runtime_path`], which applies the traversal / prefix / length
/// guards.
#[must_use]
pub fn get_http_socket_path(product: &ProductSpec) -> std::path::PathBuf {
    if let Some(override_path) = std::env::var_os(product.env("HTTP_SOCKET"))
        && !override_path.is_empty()
    {
        return std::path::PathBuf::from(override_path);
    }
    secure_runtime_path(product, &product.socket_file())
}

/// The named pipe a daemon serves for the socket `path` on Windows:
/// `\\.\pipe\` and the path, lowercased, with its separators and drive
/// colon as `_`.
///
/// Windows has no Unix sockets for tokio to serve, so the daemon serves a
/// named pipe instead. Everything else still names the endpoint by its path:
/// the lock file beside it, `<PREFIX>_HTTP_SOCKET`, the log. The daemon and
/// every client derive the pipe's name from that path here, so they agree on
/// it as they agree on the path. The path is in the user's own
/// `%LOCALAPPDATA%`, so the name is per user too. What keeps other users off
/// the pipe is its ACL, not its name.
///
/// A pure function of the path's text, the same on every platform, so it is
/// tested everywhere.
#[must_use]
pub fn pipe_name(path: &std::path::Path) -> String {
    let path = path.to_string_lossy();
    let flat: String = path
        .strip_prefix(VERBATIM_PREFIX)
        .unwrap_or(&path)
        .chars()
        .map(|c| match c {
            '\\' | '/' | ':' => '_',
            c => c.to_ascii_lowercase(),
        })
        .collect();
    format!(r"\\.\pipe\{flat}")
}

/// The prefix Windows spells a canonical path with: `\\?\C:\...`.
const VERBATIM_PREFIX: &str = r"\\?\";

/// `path` without the `\\?\` prefix Windows gives a canonical path, when
/// the rest is an ordinary drive path that does not need it. Unchanged on
/// Unix.
///
/// The daemon canonicalizes the folders it hands a backend, and on Windows
/// that spells them `\\?\C:\...`. Rust opens such a path, but C code a
/// backend links may not: espeak-ng's `fopen` is one that cannot. A path the
/// prefix is needed for (a UNC path, or one over `MAX_PATH`) keeps it.
#[must_use]
pub fn plain_path(path: std::path::PathBuf) -> std::path::PathBuf {
    #[cfg(windows)]
    if let Some(plain) = path.to_str().and_then(strip_verbatim_drive) {
        return std::path::PathBuf::from(plain);
    }
    path
}

/// `path` after its `\\?\` prefix, when what follows is a drive path
/// (`C:\...`) short enough to need no prefix: under `MAX_PATH`, 260.
///
/// A pure function of the text, so it is tested on every platform.
#[cfg_attr(not(windows), allow(dead_code))]
fn strip_verbatim_drive(path: &str) -> Option<&str> {
    /// `MAX_PATH`: the longest path, terminator included, that Windows opens
    /// without the prefix.
    const MAX_PATH: usize = 260;
    let rest = path.strip_prefix(VERBATIM_PREFIX)?;
    let bytes = rest.as_bytes();
    let drive =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    (drive && rest.encode_utf16().count() < MAX_PATH).then_some(rest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_product::{OTHER, TEST};

    /// A runtime dir this platform accepts, used as the "honored" case below.
    #[cfg(target_os = "linux")]
    fn good_runtime_dir() -> String {
        "/run/user/1000".to_string()
    }
    #[cfg(target_os = "macos")]
    fn good_runtime_dir() -> String {
        "/tmp/super-engine-test-runtime".to_string()
    }
    #[cfg(windows)]
    fn good_runtime_dir() -> String {
        local_app_data()
            .expect("%LOCALAPPDATA%")
            .join("super-engine-test-runtime")
            .to_string_lossy()
            .into_owned()
    }

    /// A runtime dir this platform refuses, though it exists.
    #[cfg(unix)]
    const OUTSIDE_RUNTIME_DIR: &str = "/etc/passwd";
    #[cfg(windows)]
    const OUTSIDE_RUNTIME_DIR: &str = r"C:\Windows\System32";

    #[test]
    fn secure_runtime_path_guards_runtime_dir() {
        // A runtime dir on the allowlist is honored.
        unsafe {
            std::env::set_var("XDG_RUNTIME_DIR", good_runtime_dir());
        }
        let path = secure_runtime_path(&TEST, "super-test-http.sock");
        assert!(path.to_string_lossy().contains("super-test-http.sock"));

        // Path traversal falls back to /tmp/test/ (%TEMP%\test\ on Windows).
        unsafe {
            std::env::set_var("XDG_RUNTIME_DIR", "../../../etc");
        }
        assert_eq!(
            secure_runtime_path(&TEST, "super-test-http.sock"),
            fallback_path(&TEST, "super-test-http.sock")
        );

        // Directory outside the whitelist falls back.
        unsafe {
            std::env::set_var("XDG_RUNTIME_DIR", OUTSIDE_RUNTIME_DIR);
        }
        assert_eq!(
            secure_runtime_path(&TEST, "super-test-http.sock"),
            fallback_path(&TEST, "super-test-http.sock")
        );

        // Over-long dir falls back.
        let long_path = "a".repeat(300);
        unsafe {
            std::env::set_var("XDG_RUNTIME_DIR", &long_path);
        }
        assert_eq!(
            secure_runtime_path(&TEST, "super-test-http.sock"),
            fallback_path(&TEST, "super-test-http.sock")
        );

        // With no override at all, the platform default must still land
        // somewhere the guards accept. On macOS this is the regression that
        // matters most: the Linux default is `/run/user/<uid>`, which does
        // not exist there, so a daemon that kept it would fail to bind on
        // every start.
        //
        // Asserted here, inside the test that already owns
        // `XDG_RUNTIME_DIR`, rather than as tests of its own. Tests share one
        // process, so a separate test unsetting the variable would race the
        // cases above that set it.
        unsafe {
            std::env::remove_var("XDG_RUNTIME_DIR");
        }
        let path = secure_runtime_path(&TEST, "super-test-http.sock");
        let rendered = path.to_string_lossy().into_owned();
        assert!(
            is_allowed(&rendered),
            "default runtime path {rendered} is not under an allowed prefix"
        );
        assert!(path.ends_with("test/super-test-http.sock"), "{rendered}");

        // And it has to fit in `sun_path`. The default is the longest path
        // that is not caller-influenced, so if it does not fit, nothing will.
        let len = path.as_os_str().len();
        assert!(
            len < SUN_PATH_MAX,
            "default socket path is {len} bytes, sun_path holds {SUN_PATH_MAX} including the terminator"
        );
    }

    /// The Darwin per-user temp dir is what every macOS socket hangs off, so
    /// it has to be readable and has to be a directory that actually exists.
    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_user_temp_dir_resolves() {
        let dir = darwin_user_temp_dir().expect("confstr(_CS_DARWIN_USER_TEMP_DIR)");
        assert!(
            std::path::Path::new(&dir).is_dir(),
            "{dir} is not a directory"
        );
        assert!(!dir.ends_with('/'), "{dir} kept its trailing slash");
        assert!(is_allowed(&dir), "{dir} is not under an allowed prefix");
    }

    #[test]
    fn http_socket_path_honors_env_override() {
        // A non-empty override is returned verbatim so the daemon and its
        // clients — all resolving through this helper — agree on the path.
        unsafe {
            std::env::set_var("SUPER_TEST_HTTP_SOCKET", "/tmp/test/custom-run.sock");
        }
        assert_eq!(
            get_http_socket_path(&TEST),
            std::path::PathBuf::from("/tmp/test/custom-run.sock")
        );

        // Empty override is ignored — falls back to the runtime-dir path.
        unsafe {
            std::env::set_var("SUPER_TEST_HTTP_SOCKET", "");
        }
        assert!(
            get_http_socket_path(&TEST)
                .to_string_lossy()
                .ends_with("super-test-http.sock")
        );

        unsafe {
            std::env::remove_var("SUPER_TEST_HTTP_SOCKET");
        }
    }

    /// Two daemons can run at once, so each product's socket lives in its own
    /// runtime directory under its own name.
    #[test]
    fn each_product_has_its_own_socket() {
        let test = secure_runtime_path(&TEST, &TEST.socket_file());
        let other = secure_runtime_path(&OTHER, &OTHER.socket_file());
        assert!(
            test.ends_with("test/super-test-http.sock"),
            "{}",
            test.display()
        );
        assert!(
            other.ends_with("other/super-other-http.sock"),
            "{}",
            other.display()
        );
    }

    /// Both ends derive the pipe from the path, so the name must depend on
    /// the path alone, and spell a valid pipe name: no `\\` after the
    /// `\\.\pipe\` prefix, and the same for either spelling of one path.
    #[test]
    fn a_pipe_is_named_after_its_socket_path() {
        let path = std::path::Path::new(r"C:\Users\Ana\AppData\Local\voice\super-voice-http.sock");
        let name = pipe_name(path);
        assert_eq!(
            name,
            r"\\.\pipe\c__users_ana_appdata_local_voice_super-voice-http.sock"
        );
        assert!(!name[r"\\.\pipe\".len()..].contains('\\'), "{name}");
        // The canonical spelling and a different case name the same pipe.
        let verbatim =
            std::path::Path::new(r"\\?\c:\users\ana\appdata\local\VOICE\super-voice-http.sock");
        assert_eq!(pipe_name(verbatim), name);
        // Forward slashes, as a test or an override may write them.
        let forward =
            std::path::Path::new("C:/Users/Ana/AppData/Local/voice/super-voice-http.sock");
        assert_eq!(pipe_name(forward), name);
    }

    /// Two products, or a backend and its daemon, never share a pipe.
    #[test]
    fn different_paths_name_different_pipes() {
        let daemon = pipe_name(std::path::Path::new(r"C:\x\voice\super-voice-http.sock"));
        let backend = pipe_name(std::path::Path::new(
            r"C:\x\voice\backends\whisper-tiny.sock",
        ));
        let other = pipe_name(std::path::Path::new(r"C:\x\other\super-other-http.sock"));
        assert_ne!(daemon, backend);
        assert_ne!(daemon, other);
    }

    /// A backend is handed its folders as plain drive paths, and a path that
    /// needs the prefix keeps it.
    #[test]
    fn a_verbatim_drive_path_loses_its_prefix() {
        assert_eq!(
            strip_verbatim_drive(r"\\?\C:\Users\Ana\AppData\Local\voice\backends"),
            Some(r"C:\Users\Ana\AppData\Local\voice\backends")
        );
        // Already plain: nothing to strip.
        assert_eq!(strip_verbatim_drive(r"C:\Users\Ana"), None);
        // A share is not a drive path.
        assert_eq!(strip_verbatim_drive(r"\\?\UNC\server\share\x"), None);
        // A path too long to open without the prefix keeps it.
        let long = format!(r"\\?\C:\{}", "x".repeat(300));
        assert_eq!(strip_verbatim_drive(&long), None);
    }

    /// `plain_path` is the identity on Unix, and strips on Windows.
    #[test]
    fn plain_path_strips_only_on_windows() {
        let verbatim = std::path::PathBuf::from(r"\\?\C:\x\backends");
        let expected = if cfg!(windows) {
            std::path::PathBuf::from(r"C:\x\backends")
        } else {
            verbatim.clone()
        };
        assert_eq!(plain_path(verbatim), expected);
        let unix = std::path::PathBuf::from("/run/user/1000/test/backends");
        assert_eq!(plain_path(unix.clone()), unix);
    }
}
