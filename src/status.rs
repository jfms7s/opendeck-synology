//! The connection's state as the user should see it - in the settings
//! panel's status line, and on keys when nothing can be shown.

use crate::dsm::error::{AuthError, DsmError};

#[derive(Debug, Clone, PartialEq, Default)]
pub enum ConnStatus {
    NotConfigured,
    #[default]
    Connecting,
    Connected {
        account: String,
    },
    Auth(AuthError),
    Certificate {
        fingerprint: String,
        changed: bool,
    },
    Unreachable(String),
    /// The keyring holds the password (or might) but can't be read now.
    Keyring(String),
    /// The keyring refused to hand the password over (a denied access
    /// prompt, a dismissed unlock prompt). Not retried by itself, since
    /// each try may prompt again: waits for a key press or a save.
    KeyringRefused(String),
    /// A keyring call is waiting on the user: macOS's Keychain access
    /// prompt (shown after each update) or a Secret Service unlock prompt.
    KeyringPending,
    /// The saved connection is unencrypted HTTP (`https: false`, from a version
    /// before 0.7.0). The plugin only speaks HTTPS: nothing is read from
    /// the keyring and nothing is sent until the user saves an HTTPS one.
    HttpsRequired,
}

/// The status line for a sign-in error.
fn auth_message(a: AuthError) -> String {
    match a {
        AuthError::NeedOtp => "Needs 2FA code".into(),
        AuthError::BadCredentials => "Wrong account or password".into(),
        AuthError::BadOtp => "Wrong 2FA code - try again".into(),
        AuthError::Blocked => {
            "IP blocked by DSM - unblock it in Control Panel › Security › Protection".into()
        }
        other => format!("Sign-in failed: {other}"),
    }
}

/// The panel tag for a sign-in error: the 2FA ones show the code field.
fn auth_kind(a: AuthError) -> &'static str {
    match a {
        AuthError::NeedOtp | AuthError::BadOtp => "needOtp",
        _ => "auth",
    }
}

/// The status line for a pinned-certificate mismatch.
fn certificate_message(changed: bool) -> &'static str {
    if changed {
        "Certificate changed"
    } else {
        "Certificate not trusted"
    }
}

impl ConnStatus {
    /// The status an error implies, or `None` when the error is about one
    /// endpoint (permission, API error) rather than the connection.
    pub fn from_error(e: &DsmError) -> Option<Self> {
        Some(match e {
            DsmError::NotConfigured => Self::NotConfigured,
            DsmError::Transport(msg) => Self::Unreachable(msg.clone()),
            DsmError::Auth(a) => Self::Auth(*a),
            DsmError::CertificateNotTrusted { fingerprint } => Self::Certificate {
                fingerprint: fingerprint.clone(),
                changed: false,
            },
            DsmError::CertificateChanged { fingerprint } => Self::Certificate {
                fingerprint: fingerprint.clone(),
                changed: true,
            },
            DsmError::Permission { .. } | DsmError::Api { .. } | DsmError::Parse { .. } => {
                return None;
            }
        })
    }

    pub fn describe(&self) -> String {
        match self {
            Self::NotConfigured => "Not configured".into(),
            Self::Connecting => "Connecting…".into(),
            Self::Connected { account } => format!("Connected as {account}"),
            Self::Auth(a) => auth_message(*a),
            Self::Certificate { changed, .. } => certificate_message(*changed).into(),
            Self::Unreachable(msg) => format!("Unreachable: {msg}"),
            Self::Keyring(msg) => format!("Can't read the password from the system keyring: {msg}"),
            Self::KeyringRefused(msg) => format!(
                "The system keyring refused access to the password ({msg}) - press a key or save to ask again"
            ),
            Self::KeyringPending => {
                "Waiting for the system keyring - allow access in the system prompt".into()
            }
            Self::HttpsRequired => {
                "HTTPS required: unencrypted HTTP is no longer supported. Enable \
                 HTTPS in DSM (Control Panel › Login Portal), set the port to 5001 \
                 and save"
                    .into()
            }
        }
    }

    /// Machine-readable tag the settings panel switches on.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::NotConfigured => "notConfigured",
            Self::Connecting => "connecting",
            Self::Connected { .. } => "connected",
            Self::Auth(a) => auth_kind(*a),
            Self::Certificate { .. } => "certificate",
            Self::Unreachable(_) => "unreachable",
            Self::Keyring(_) => "keyring",
            Self::KeyringRefused(_) => "keyringRefused",
            Self::KeyringPending => "keyringPending",
            Self::HttpsRequired => "httpsRequired",
        }
    }

    /// How the settings panel colours the status line: "ok", "bad" or
    /// "neutral" - decided here, next to the states, not in the panel.
    pub fn severity(&self) -> &'static str {
        match self {
            Self::Connected { .. } => "ok",
            Self::NotConfigured
            | Self::Connecting
            | Self::KeyringPending
            | Self::Auth(AuthError::NeedOtp) => "neutral",
            Self::Auth(_)
            | Self::Certificate { .. }
            | Self::Unreachable(_)
            | Self::Keyring(_)
            | Self::KeyringRefused(_)
            | Self::HttpsRequired => "bad",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_connection_level_errors() {
        assert_eq!(
            ConnStatus::from_error(&DsmError::Auth(AuthError::NeedOtp)),
            Some(ConnStatus::Auth(AuthError::NeedOtp))
        );
        assert_eq!(
            ConnStatus::from_error(&DsmError::CertificateChanged {
                fingerprint: "ab".into()
            }),
            Some(ConnStatus::Certificate {
                fingerprint: "ab".into(),
                changed: true
            })
        );
        assert_eq!(
            ConnStatus::from_error(&DsmError::Transport("timed out".into())),
            Some(ConnStatus::Unreachable("timed out".into()))
        );
    }

    #[test]
    fn endpoint_level_errors_leave_the_connection_alone() {
        assert_eq!(
            ConnStatus::from_error(&DsmError::Permission { api: "x".into() }),
            None
        );
        assert_eq!(
            ConnStatus::from_error(&DsmError::Api {
                api: "x".into(),
                code: 117
            }),
            None
        );
    }

    #[test]
    fn describes_states_for_the_settings_panel() {
        assert_eq!(
            ConnStatus::Connected {
                account: "jf".into()
            }
            .describe(),
            "Connected as jf"
        );
        assert_eq!(
            ConnStatus::Auth(AuthError::NeedOtp).describe(),
            "Needs 2FA code"
        );
        assert_eq!(ConnStatus::Auth(AuthError::NeedOtp).kind(), "needOtp");
        assert!(
            ConnStatus::Auth(AuthError::Blocked)
                .describe()
                .contains("blocked")
        );
        assert_eq!(ConnStatus::Keyring("locked".into()).kind(), "keyring");
        assert_eq!(ConnStatus::KeyringPending.kind(), "keyringPending");
        assert_eq!(ConnStatus::HttpsRequired.kind(), "httpsRequired");
        assert!(
            ConnStatus::HttpsRequired
                .describe()
                .contains("port to 5001"),
            "says what to do: {}",
            ConnStatus::HttpsRequired.describe()
        );
        assert_eq!(
            ConnStatus::KeyringRefused("denied".into()).kind(),
            "keyringRefused"
        );
        assert!(
            ConnStatus::KeyringRefused("denied".into())
                .describe()
                .contains("press a key"),
            "says what to do: nothing retries by itself"
        );
        assert!(
            ConnStatus::KeyringPending.describe().contains("allow"),
            "{}",
            ConnStatus::KeyringPending.describe()
        );
    }

    #[test]
    fn severity_tells_the_panel_how_to_colour_the_status() {
        let connected = ConnStatus::Connected {
            account: "jf".into(),
        };
        assert_eq!(connected.severity(), "ok");
        assert_eq!(ConnStatus::Auth(AuthError::NeedOtp).severity(), "neutral");
        assert_eq!(ConnStatus::Auth(AuthError::BadOtp).severity(), "bad");
        assert_eq!(ConnStatus::Keyring("x".into()).severity(), "bad");
        assert_eq!(ConnStatus::KeyringRefused("x".into()).severity(), "bad");
        assert_eq!(ConnStatus::HttpsRequired.severity(), "bad");
        assert_eq!(ConnStatus::Connecting.severity(), "neutral");
        // Waiting on the user, not failed.
        assert_eq!(ConnStatus::KeyringPending.severity(), "neutral");
    }

    /// Pins describe(), kind() and severity() for every variant.
    #[test]
    fn every_state_has_a_pinned_message_kind_and_severity() {
        let cert = |changed| ConnStatus::Certificate {
            fingerprint: "ab".into(),
            changed,
        };
        let cases = [
            (
                ConnStatus::NotConfigured,
                "Not configured",
                "notConfigured",
                "neutral",
            ),
            (
                ConnStatus::Connecting,
                "Connecting…",
                "connecting",
                "neutral",
            ),
            (
                ConnStatus::Connected {
                    account: "jf".into(),
                },
                "Connected as jf",
                "connected",
                "ok",
            ),
            (
                ConnStatus::Auth(AuthError::NeedOtp),
                "Needs 2FA code",
                "needOtp",
                "neutral",
            ),
            (
                ConnStatus::Auth(AuthError::BadCredentials),
                "Wrong account or password",
                "auth",
                "bad",
            ),
            (
                ConnStatus::Auth(AuthError::BadOtp),
                "Wrong 2FA code - try again",
                "needOtp",
                "bad",
            ),
            (
                ConnStatus::Auth(AuthError::Blocked),
                "IP blocked by DSM - unblock it in Control Panel › Security › Protection",
                "auth",
                "bad",
            ),
            (
                ConnStatus::Auth(AuthError::PasswordExpired),
                "Sign-in failed: password expired",
                "auth",
                "bad",
            ),
            (
                ConnStatus::Auth(AuthError::OtpEnforced),
                "Sign-in failed: 2FA is enforced but not set up for this account",
                "auth",
                "bad",
            ),
            (
                ConnStatus::Auth(AuthError::Disabled),
                "Sign-in failed: account disabled or not allowed to sign in",
                "auth",
                "bad",
            ),
            (cert(false), "Certificate not trusted", "certificate", "bad"),
            (cert(true), "Certificate changed", "certificate", "bad"),
            (
                ConnStatus::Unreachable("timed out".into()),
                "Unreachable: timed out",
                "unreachable",
                "bad",
            ),
            (
                ConnStatus::Keyring("locked".into()),
                "Can't read the password from the system keyring: locked",
                "keyring",
                "bad",
            ),
            (
                ConnStatus::KeyringRefused("denied".into()),
                "The system keyring refused access to the password (denied) - press a key or save to ask again",
                "keyringRefused",
                "bad",
            ),
            (
                ConnStatus::KeyringPending,
                "Waiting for the system keyring - allow access in the system prompt",
                "keyringPending",
                "neutral",
            ),
            (
                ConnStatus::HttpsRequired,
                "HTTPS required: unencrypted HTTP is no longer supported. Enable HTTPS in DSM (Control Panel › Login Portal), set the port to 5001 and save",
                "httpsRequired",
                "bad",
            ),
        ];
        for (status, message, kind, severity) in cases {
            assert_eq!(status.describe(), message, "{status:?}");
            assert_eq!(status.kind(), kind, "{status:?}");
            assert_eq!(status.severity(), severity, "{status:?}");
        }
    }
}
