use crate::core::model::UrlContext;
use crate::core::text::with_lower_ascii;

const AUTH_CORE_KEYS: &[&str] = &[
    "code",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "code_verifier",
    "redirect_uri",
    "response_type",
    "response_mode",
    "client_id",
    "id_token",
    "access_token",
    "refresh_token",
    "samlrequest",
    "samlresponse",
    "relaystate",
    "login_hint",
    "acr_values",
    "authuser",
    "prompt",
    "scope",
    "otp",
    "verify_token",
    "magic_token",
    "confirm_token",
    "activation_token",
    "unsubscribe_token",
    "action_token",
    "invitation_token",
    "verification_token",
    "pwd",
    "passcode",
];

const AUTH_PATH_MARKERS: &[&str] = &[
    "/oauth",
    "/oidc",
    "/authorize",
    "/auth",
    "/login",
    "/signin",
    "/logout",
    "/signout",
    "/sign-out",
    "/log-out",
    "/magic-login",
    "/sso",
    "/saml",
    "/callback",
    "/token",
    "/verify",
    "/confirm",
    "/confirm-email",
    "/activate",
    "/deactivate",
    "/accept-invite",
    "/reset-password",
];

const OPTOUT_PATH_MARKERS: &[&str] = &[
    "/unsubscribe",
    "/opt-out",
    "/optout",
    "/opt_out",
    "/preferences",
    "/manage-preferences",
    "/email-preferences",
];

const TRANSACTIONAL_PATH_MARKERS: &[&str] = &[
    "/cart",
    "/checkout",
    "/signup",
    "/register",
    "/account",
    "/billing",
    "/invite",
    "/subscription",
    "/delete-account",
];

/// Returns true when the URL path represents an email opt-out or preference-center endpoint.
///
/// Time Complexity:  O(|path|)
/// Space Complexity: O(1) stack scratch for |path| <= 96
pub fn is_optout_path(path: &str) -> bool {
    with_lower_ascii(path, |lower_path| {
        OPTOUT_PATH_MARKERS.iter().any(|m| lower_path.contains(m))
    })
}

/// Returns true when the URL path represents a state-mutating, account, commerce, or opt-out flow.
///
/// Used both to preserve user form fields (`email`, `checkout[email]`) and to block side-effecting
/// Clean-Probe background requests.
///
/// Time Complexity:  O(|path|)
/// Space Complexity: O(1) stack scratch for |path| <= 96
pub fn url_has_transactional_context(path: &str) -> bool {
    with_lower_ascii(path, |lower_path| {
        OPTOUT_PATH_MARKERS.iter().any(|m| lower_path.contains(m))
            || AUTH_PATH_MARKERS.iter().any(|m| lower_path.contains(m))
            || TRANSACTIONAL_PATH_MARKERS
                .iter()
                .any(|m| lower_path.contains(m))
    })
}

/// Returns `true` when query parameters carry a state-changing GET verb or single-use action token
/// (e.g. `?action=unsubscribe`, `?cmd=activate`, `?confirm_token=...`) that must neither be stripped
/// nor auto-probed in the background.
///
/// Time Complexity:  O(P) where P = query parameter count
/// Space Complexity: O(1) stack scratch
pub fn url_has_action_verb_query(pairs: &[(String, String)]) -> bool {
    for (raw_key, raw_val) in pairs {
        let matched = with_lower_ascii(raw_key, |k| {
            if matches!(
                k,
                "confirm_token"
                    | "activation_token"
                    | "unsubscribe_token"
                    | "action_token"
                    | "invitation_token"
                    | "verification_token"
                    | "verify_token"
                    | "magic_token"
                    | "reset_token"
            ) {
                return true;
            }
            if matches!(k, "action" | "do" | "op" | "cmd" | "task") {
                return with_lower_ascii(raw_val, |v| {
                    matches!(
                        v,
                        "verify"
                            | "confirm"
                            | "unsubscribe"
                            | "optout"
                            | "opt-out"
                            | "activate"
                            | "deactivate"
                            | "logout"
                            | "signout"
                            | "cancel"
                            | "delete"
                            | "accept"
                            | "decline"
                    )
                });
            }
            false
        });
        if matched {
            return true;
        }
    }
    false
}

/// Determines whether the URL is an authentication, OAuth, OIDC, or SAML handshake.
///
/// Time Complexity:  O(P + |path|) where P = parameter count
/// Space Complexity: O(1) stack scratch
pub fn url_has_auth_context(path: &str, pairs: &[(String, String)]) -> bool {
    if url_has_action_verb_query(pairs) {
        return true;
    }

    let path_is_auth = with_lower_ascii(path, |lower_path| {
        AUTH_PATH_MARKERS.iter().any(|m| lower_path.contains(m))
    });

    let mut auth_key_hits = 0usize;
    for (raw_key, _) in pairs {
        let is_immediate_auth = with_lower_ascii(raw_key, |k| {
            if matches!(
                k,
                "code_challenge"
                    | "redirect_uri"
                    | "response_type"
                    | "samlrequest"
                    | "samlresponse"
                    | "id_token"
                    | "access_token"
                    | "relaystate"
                    | "nonce"
            ) {
                return true;
            }
            if AUTH_CORE_KEYS.contains(&k) {
                auth_key_hits += 1;
            }
            false
        });
        if is_immediate_auth {
            return true;
        }
    }

    (path_is_auth && auth_key_hits >= 1) || auth_key_hits >= 2
}

/// Checks if a query parameter participates in an authentication, capability-token, or security handshake.
///
/// Time Complexity:  O(|key|)
/// Space Complexity: O(1) stack scratch
pub fn check_auth_param(ctx: &UrlContext, key: &str) -> Option<&'static str> {
    with_lower_ascii(key, |k| {
        if matches!(
            k,
            "code_challenge"
                | "code_challenge_method"
                | "code_verifier"
                | "redirect_uri"
                | "response_type"
                | "response_mode"
                | "samlrequest"
                | "samlresponse"
                | "relaystate"
                | "id_token"
                | "access_token"
                | "refresh_token"
                | "auth_token"
                | "download_token"
                | "magic_token"
                | "verify_token"
                | "confirm_token"
                | "activation_token"
                | "unsubscribe_token"
                | "action_token"
                | "invitation_token"
                | "verification_token"
                | "reset_token"
                | "invite_token"
                | "share_token"
                | "csrf_token"
                | "token"
                | "jwt"
                | "ticket"
                | "secret"
                | "api_key"
                | "apikey"
                | "pwd"
                | "passcode"
        ) {
            return Some("authentication, capability, or security token parameter");
        }

        if matches!(k, "next" | "continue" | "return_to" | "redirect_to") {
            return Some("post-authentication or workflow continuation path");
        }

        if ctx.has_auth_context
            && (AUTH_CORE_KEYS.contains(&k)
                || matches!(k, "error" | "action" | "do" | "op" | "cmd" | "task"))
        {
            return Some("active OAuth/SSO or workflow handshake parameter");
        }
        None
    })
}
