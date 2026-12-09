// SPDX-License-Identifier: GPL-3.0-only
use super::refusal::RefusalReason;
use super_engine_protocol::ProductSpec;

/// Errors returned by every HTTP-protocol call. The `Display` impl
/// reproduces the legacy `String` error wording so existing UI
/// error-toast plumbing keeps working unchanged.
#[derive(Debug, Clone)]
pub enum HttpError {
    /// Daemon rejected the bearer token. Mirrors the 401
    /// `{ "message": "invalid_session", "data": { "reason": ... } }`
    /// response body. Callers should drop the cached token
    /// (`session::forget`) and re-`obtain`.
    InvalidSession {
        /// The daemon's reason: `unknown`, `expired`, `exe_changed`, … Always
        /// one of [`RefusalReason`]'s codes, or `other` for a reason this
        /// client does not know: never other text from the answer.
        reason: String,
    },
    /// The daemon refused the caller. Mirrors the `auth_denied` body: the
    /// answer to `POST /auth/request` when the user or the daemon declined,
    /// and the 403 of a route the caller may not use, such as one for the
    /// product's own clients only (`not_official_client`).
    AuthDenied {
        /// The daemon's reason: `user_denied`, `user_denied_cached`,
        /// `user_dismissed`, `popup_failed`, `not_official_client`, … Always
        /// one of [`RefusalReason`]'s codes, `other` for a reason this client
        /// does not know, or `auth_denied` when the answer named none: never
        /// other text from the answer.
        reason: String,
    },
    /// The token is valid, but the daemon did not grant it a scope the
    /// route requires. Mirrors the 403 `{ "message": "scope_denied" }`
    /// response body.
    ///
    /// Distinct from [`Self::InvalidSession`] because the token is fine and
    /// distinct from [`Self::AuthDenied`] because nobody was asked anything:
    /// this is a token minted for a narrower scope set than the caller now
    /// needs, which is what happens when a client grows a feature and its
    /// users still hold a token from the version before. Callers should drop
    /// the cached token and re-obtain with the scopes they need.
    ScopeDenied,
    /// The daemon answered with an error status that none of the variants
    /// above covers: an operational failure, such as `409`
    /// `recording_in_progress`. Built by
    /// [`daemon_error`](super::transport::daemon_error) from the daemon's
    /// `{"status":"error", …}` envelope, with its parts kept apart so a
    /// caller decides by [`Self::code`] or [`Self::status`] instead of
    /// reading them back out of the text.
    ///
    /// Its [`Display`](std::fmt::Display) is the text such an error always
    /// had: `code: message (HTTP nnn)`.
    Daemon {
        /// The HTTP status the daemon answered with.
        status: u16,
        /// The daemon's stable error code: the body's `error_code`, or the
        /// registry envelope's legacy `error`. `None` when the body named
        /// neither, or was not JSON.
        code: Option<String>,
        /// The body's `message`, when it had one. It may be a backend's
        /// words, so it is for logs and for [`Self::user_message`], never for
        /// deciding anything.
        message: Option<String>,
    },
    /// Anything else: daemon unreachable, transport error, a success body
    /// that does not parse, etc.
    Other(String),
}

impl HttpError {
    /// True if the error means "your bearer token is no longer good"
    /// — the only condition that should trigger a re-`obtain`.
    /// Convenience helper for the small handful of retry-on-401 sites.
    #[must_use]
    pub const fn is_invalid_session(&self) -> bool {
        matches!(self, Self::InvalidSession { .. })
    }

    /// True if the error means "your token is good but does not carry this
    /// permission" — the other condition that a re-`obtain` can fix, because
    /// the new token is requested with the scopes the caller actually needs.
    #[must_use]
    pub const fn is_scope_denied(&self) -> bool {
        matches!(self, Self::ScopeDenied)
    }

    /// Why the daemon refused the caller, when it did: the reason of an
    /// [`Self::InvalidSession`] or an [`Self::AuthDenied`], as one of the
    /// daemon's own codes. A client that says why picks its own words by
    /// this, and never shows the answer's text.
    #[must_use]
    pub fn refusal(&self) -> Option<RefusalReason> {
        match self {
            Self::InvalidSession { reason } | Self::AuthDenied { reason } => {
                Some(RefusalReason::from_code(reason))
            }
            Self::ScopeDenied | Self::Daemon { .. } | Self::Other(_) => None,
        }
    }

    /// The HTTP status of a [`Self::Daemon`] error. `None` for every other
    /// variant: the refusals are told apart by their variant, and the rest
    /// never got an answer from the daemon.
    #[must_use]
    pub const fn status(&self) -> Option<u16> {
        match self {
            Self::Daemon { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// The daemon's error code of a [`Self::Daemon`] error, such as
    /// `recording_in_progress`, when its answer named one. `None` for every
    /// other variant.
    #[must_use]
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Daemon { code, .. } => code.as_deref(),
            _ => None,
        }
    }

    /// The human half, for text put in front of a person.
    ///
    /// [`Display`](std::fmt::Display) is shaped for logs: it carries the
    /// daemon's stable error token and the HTTP status beside the message,
    /// which is what made issue #423 diagnosable from a log alone. Neither
    /// belongs in a drawer — `not_found: no published release at ... (HTTP
    /// 404)` reads as a stack trace to the person who just pasted a URL. This
    /// drops exactly the decorations
    /// [`daemon_error`](super::transport::daemon_error) adds and returns the
    /// sentence the daemon wrote.
    ///
    /// A message that carries no such decoration is returned unchanged, so an
    /// error from anywhere else still reads as itself.
    ///
    /// `product` is the daemon the error came from, which the two auth
    /// messages name.
    #[must_use]
    pub fn user_message(&self, product: &ProductSpec) -> String {
        match self {
            Self::InvalidSession { .. } => format!(
                "The session with the {} service expired. Reconnecting.",
                product.display_name
            ),
            Self::AuthDenied { .. } | Self::ScopeDenied => format!(
                "{} did not grant this app permission for that.",
                product.display_name
            ),
            Self::Daemon { .. } => strip_log_decoration(&self.to_string()),
            Self::Other(s) => strip_log_decoration(s),
        }
    }
}

/// Remove the ` (HTTP nnn)` suffix and a leading `snake_case_token: ` prefix
/// that `daemon_error` adds, leaving the daemon's own sentence.
///
/// The prefix is only dropped when it really is one of the daemon's error
/// tokens — lowercase, no spaces — so a message that merely contains a colon
/// ("Reaches: nothing", a Windows path) survives intact.
fn strip_log_decoration(s: &str) -> String {
    let mut out = s.trim();

    if let Some(open) = out.rfind(" (HTTP ")
        && out.ends_with(')')
        && out[open + 7..out.len() - 1]
            .chars()
            .all(|c| c.is_ascii_digit())
    {
        out = out[..open].trim_end();
    }

    if let Some((head, rest)) = out.split_once(": ")
        && !head.is_empty()
        && head
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && !rest.trim().is_empty()
    {
        out = rest.trim_start();
    }

    out.to_string()
}

#[cfg(test)]
mod user_message_tests {
    use super::HttpError;
    use super_engine_protocol::test_product::{OTHER, TEST};

    /// The auth messages name the daemon the error came from.
    #[test]
    fn the_auth_messages_name_the_product() {
        let denied = HttpError::AuthDenied {
            reason: "user_denied".into(),
        };
        assert_eq!(
            denied.user_message(&TEST),
            "Super Test did not grant this app permission for that."
        );
        assert_eq!(
            denied.user_message(&OTHER),
            "Super Other did not grant this app permission for that."
        );
    }

    /// The exact string issue #423's drawer would have shown.
    #[test]
    fn drops_the_token_and_the_status() {
        let e = HttpError::Other(
            "not_found: no published release at `github.com/o/b`. A fork does not inherit \
             the upstream's releases (HTTP 404)"
                .to_string(),
        );
        assert_eq!(
            e.user_message(&TEST),
            "no published release at `github.com/o/b`. A fork does not inherit the \
             upstream's releases"
        );
    }

    /// A daemon error typed as such reads the same to a person as its text
    /// did.
    #[test]
    fn a_daemon_error_says_only_its_message() {
        let e = HttpError::Daemon {
            status: 404,
            code: Some("not_found".to_string()),
            message: Some("no published release at `github.com/o/b`".to_string()),
        };
        assert_eq!(
            e.to_string(),
            "not_found: no published release at `github.com/o/b` (HTTP 404)"
        );
        assert_eq!(
            e.user_message(&TEST),
            "no published release at `github.com/o/b`"
        );

        let bare = HttpError::Daemon {
            status: 503,
            code: Some("registry_unavailable".to_string()),
            message: None,
        };
        assert_eq!(bare.user_message(&TEST), "registry_unavailable");
    }

    /// The log form keeps both, because that is what made the bug reportable.
    #[test]
    fn display_is_left_alone() {
        let raw = "not_found: no release (HTTP 404)";
        assert_eq!(HttpError::Other(raw.to_string()).to_string(), raw);
    }

    #[test]
    fn a_colon_inside_the_sentence_survives() {
        for raw in [
            "Reaches: nothing at all",
            "C:/Users/alice/backend has no manifest",
            "Not Found",
        ] {
            assert_eq!(
                HttpError::Other(raw.to_string()).user_message(&TEST),
                raw,
                "{raw}"
            );
        }
    }

    #[test]
    fn a_bare_token_with_no_message_is_kept() {
        // Nothing human to fall back on, so the token is better than "".
        assert_eq!(
            HttpError::Other("registry_unavailable (HTTP 503)".to_string()).user_message(&TEST),
            "registry_unavailable"
        );
    }
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSession { reason } => write!(f, "invalid_session ({reason})"),
            Self::AuthDenied { reason } => write!(f, "auth_denied ({reason})"),
            // The wording the untyped path produced, kept so UI toasts and
            // the strings tests match on do not move with the typing.
            Self::ScopeDenied => f.write_str("scope_denied (HTTP 403)"),
            Self::Daemon {
                status,
                code,
                message,
            } => match (code, message) {
                // Envelopes that carry no human text set `message` to the code
                // itself; don't say it twice.
                (Some(code), Some(message)) if code == message => {
                    write!(f, "{code} (HTTP {status})")
                }
                (Some(code), Some(message)) => write!(f, "{code}: {message} (HTTP {status})"),
                (Some(text), None) | (None, Some(text)) => write!(f, "{text} (HTTP {status})"),
                (None, None) => write!(f, "daemon returned HTTP {status}"),
            },
            Self::Other(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for HttpError {}

/// Internal `?`-bridge: a handful of helpers inside this crate
/// (`build_request`, `connect_socket`, …) return `Result<_, String>`
/// for transport-level failures that don't have a typed variant. Wrap
/// those in `HttpError::Other` so callers can keep using `?` against
/// `HttpResult<T>`.
///
/// **This produces `Other` only.** A `String` whose text happens to
/// match the `Display` of `InvalidSession`/`AuthDenied` (e.g. round-
/// tripping `HttpError → String → HttpError`) does NOT round-trip back
/// to the original typed variant; `is_invalid_session()` would
/// disagree with `Display`. Don't reach for this conversion as a way
/// to parse a wire string back into a typed error — construct the
/// variant directly at the production site (the `send_request` 401
/// path, the `auth_request` 4xx path) where the structured info is
/// available.
impl From<String> for HttpError {
    fn from(s: String) -> Self {
        Self::Other(s)
    }
}

/// `From<HttpError> for String` lets existing UI plumbing that uses
/// `Result<T, String>` propagate an HTTP-typed error via `?` without
/// rewriting every iced task closure. Equivalent to
/// `e.to_string()` — preserves the wire-visible message text.
impl From<HttpError> for String {
    fn from(e: HttpError) -> Self {
        e.to_string()
    }
}

/// Result type for all HTTP-protocol calls. `HttpError` formats to the
/// same string the previous `Result<T, String>` produced, so callers
/// that only care about the message text don't change.
pub type HttpResult<T> = Result<T, HttpError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_error_display_locks_wire_format() {
        // `Display` is the human string shown in UI toasts and stored in
        // `DaemonStatus::Blocked`/`Error`. The retry and blocked-vs-error
        // decisions now match the typed variant (not this text), but the wording
        // is still user-visible, so pin it.
        let e = HttpError::InvalidSession {
            reason: "expired".to_string(),
        };
        assert_eq!(e.to_string(), "invalid_session (expired)");
        assert!(e.to_string().starts_with("invalid_session ("));

        let e = HttpError::AuthDenied {
            reason: "user_denied_cached".to_string(),
        };
        assert_eq!(e.to_string(), "auth_denied (user_denied_cached)");

        // Other variants don't share the InvalidSession prefix.
        let e = HttpError::Other("Daemon HTTP listener not running.".to_string());
        assert!(!e.to_string().starts_with("invalid_session ("));
    }

    #[test]
    fn http_error_is_invalid_session_helper_matches_only_invalid_session() {
        assert!(
            HttpError::InvalidSession {
                reason: "unknown".into()
            }
            .is_invalid_session()
        );
        assert!(
            !HttpError::AuthDenied {
                reason: "user_denied".into()
            }
            .is_invalid_session()
        );
        assert!(!HttpError::Other("anything".into()).is_invalid_session());
    }
}
