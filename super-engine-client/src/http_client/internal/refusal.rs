// SPDX-License-Identifier: GPL-3.0-only
//! Why the daemon refused a call, as one of the reasons it writes itself.

/// The `data.reason` of an `invalid_session` or `auth_denied` answer, as one
/// of the codes the daemon makes.
///
/// Only these codes are carried. A reason this client does not know becomes
/// [`Self::Other`], which holds no text: what a client says about a refusal is
/// its own words, picked by the code, and never text read from the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefusalReason {
    /// `unknown`: the daemon has no session for the token.
    Unknown,
    /// `expired`: the session is past its life.
    Expired,
    /// `exe_changed`: the caller is no longer the binary the session was
    /// made for, as when the app was rebuilt or replaced while it ran.
    ExeChanged,
    /// `wrong_caller`: an assistant key, presented somewhere other than the
    /// assistant routes.
    WrongCaller,
    /// `invalid_body`: the token request could not be read.
    InvalidBody,
    /// `invalid_scope`: the token request named a scope the daemon doesn't
    /// have.
    InvalidScope,
    /// `uid_mismatch`: the caller runs as another user than the daemon.
    UidMismatch,
    /// `user_denied`: the user refused the app.
    UserDenied,
    /// `user_denied_cached`: the user refused the app before, and the daemon
    /// remembers.
    UserDeniedCached,
    /// `user_dismissed`: the user closed the consent dialog without an
    /// answer.
    UserDismissed,
    /// `popup_failed`: the consent dialog could not be shown.
    PopupFailed,
    /// `peer_unverifiable`: the daemon could not tell which binary is asking.
    PeerUnverifiable,
    /// `origin_not_allowed`: a web page the user has not allowed.
    OriginNotAllowed,
    /// `browser_not_allowed`: a web page, on a route for programs only.
    BrowserNotAllowed,
    /// `host_not_allowed`: a request naming a host other than this machine.
    HostNotAllowed,
    /// `not_official_client`: a route for the product's own clients,
    /// installed beside the daemon, and the caller is not one of them.
    NotOfficialClient,
    /// Any reason this client does not know, or none.
    Other,
}

impl RefusalReason {
    /// Every reason but [`Self::Other`], for tests and for clients that list
    /// what they say about each.
    pub const KNOWN: [Self; 16] = [
        Self::Unknown,
        Self::Expired,
        Self::ExeChanged,
        Self::WrongCaller,
        Self::InvalidBody,
        Self::InvalidScope,
        Self::UidMismatch,
        Self::UserDenied,
        Self::UserDeniedCached,
        Self::UserDismissed,
        Self::PopupFailed,
        Self::PeerUnverifiable,
        Self::OriginNotAllowed,
        Self::BrowserNotAllowed,
        Self::HostNotAllowed,
        Self::NotOfficialClient,
    ];

    /// The reason the daemon's `code` names, or [`Self::Other`].
    #[must_use]
    pub fn from_code(code: &str) -> Self {
        Self::KNOWN
            .into_iter()
            .find(|reason| reason.code() == code)
            .unwrap_or(Self::Other)
    }

    /// The code the daemon writes for this reason; `other` for
    /// [`Self::Other`].
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Expired => "expired",
            Self::ExeChanged => "exe_changed",
            Self::WrongCaller => "wrong_caller",
            Self::InvalidBody => "invalid_body",
            Self::InvalidScope => "invalid_scope",
            Self::UidMismatch => "uid_mismatch",
            Self::UserDenied => "user_denied",
            Self::UserDeniedCached => "user_denied_cached",
            Self::UserDismissed => "user_dismissed",
            Self::PopupFailed => "popup_failed",
            Self::PeerUnverifiable => "peer_unverifiable",
            Self::OriginNotAllowed => "origin_not_allowed",
            Self::BrowserNotAllowed => "browser_not_allowed",
            Self::HostNotAllowed => "host_not_allowed",
            Self::NotOfficialClient => "not_official_client",
            Self::Other => "other",
        }
    }
}

impl std::fmt::Display for RefusalReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

#[cfg(test)]
mod tests {
    use super::RefusalReason;

    #[test]
    fn every_known_code_reads_back_as_itself() {
        for reason in RefusalReason::KNOWN {
            assert_eq!(RefusalReason::from_code(reason.code()), reason);
            assert_ne!(reason, RefusalReason::Other);
        }
    }

    /// Anything else is `Other`, which keeps none of the text it was given.
    #[test]
    fn an_unknown_code_is_other_with_no_text() {
        for text in [
            "",
            "other",
            "Not_Official_Client",
            " exe_changed",
            "the backend said: rm -rf ~",
        ] {
            let reason = RefusalReason::from_code(text);
            assert_eq!(reason, RefusalReason::Other, "{text:?}");
            assert_eq!(reason.code(), "other");
        }
    }
}
