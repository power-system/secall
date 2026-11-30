use url::Url;

use crate::error::Error;
use crate::{AllowPolicy, Result, Target};

/// Headers the agent may never supply: the server owns the injection points.
pub const BLOCKED_REQUEST_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "api-key",
];

pub fn contains_placeholder(text: &str) -> bool {
    text.contains("{{") && text.contains("}}")
}

/// Runs before any plaintext is fetched.
pub fn policy_check(policy: &AllowPolicy, target: &Target) -> Result<()> {
    let url = Url::parse(&target.url)
        .map_err(|err| Error::PolicyDenied(format!("invalid url: {err}")))?;

    let host = url
        .host_str()
        .ok_or_else(|| Error::PolicyDenied("url has no host".into()))?;

    let scheme_ok = url.scheme() == "https"
        || (policy.allow_http_loopback
            && url.scheme() == "http"
            && matches!(host, "127.0.0.1" | "localhost" | "::1"));

    // Exact equality, not suffix/prefix matching.
    let host_ok = policy.hosts.iter().any(|allowed| allowed == host);
    let method_ok = policy
        .methods
        .iter()
        .any(|m| m.eq_ignore_ascii_case(&target.method));

    // A prefix without a trailing '/' could match `api.x.com.evil.com`.
    let path_ok = policy
        .path_prefixes
        .iter()
        .any(|prefix| prefix.ends_with('/') && url.path().starts_with(prefix));

    let body_len = target.body.as_ref().map(|b| b.len()).unwrap_or(0);
    let body_ok = body_len <= policy.max_request_bytes
        && target
            .body
            .as_deref()
            .is_none_or(|body| !contains_placeholder(body));

    let headers_ok = target
        .headers
        .keys()
        .all(|name| !BLOCKED_REQUEST_HEADERS.contains(&name.to_ascii_lowercase().as_str()));

    if scheme_ok && host_ok && method_ok && path_ok && body_ok && headers_ok {
        Ok(())
    } else {
        Err(Error::PolicyDenied(
            "target is not pre-approved for this credential".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CredentialAction;

    fn policy() -> AllowPolicy {
        AllowPolicy {
            hosts: vec!["api.deepseek.com".into()],
            methods: vec!["POST".into()],
            path_prefixes: vec!["/chat/".into()],
            action: CredentialAction::Bearer,
            ..AllowPolicy::default()
        }
    }

    #[test]
    fn accepts_preapproved_target() {
        let target = Target {
            method: "POST".into(),
            url: "https://api.deepseek.com/chat/completions".into(),
            headers: Default::default(),
            body: Some("{\"model\":\"x\"}".into()),
        };
        assert!(policy_check(&policy(), &target).is_ok());
    }

    #[test]
    fn rejects_lookalike_host() {
        let target = Target {
            method: "POST".into(),
            url: "https://api.deepseek.com.evil.com/chat/completions".into(),
            headers: Default::default(),
            body: None,
        };
        assert!(policy_check(&policy(), &target).is_err());
    }

    #[test]
    fn rejects_agent_supplied_authorization() {
        let mut headers = std::collections::BTreeMap::new();
        headers.insert("Authorization".into(), "Bearer stolen".into());
        let target = Target {
            method: "POST".into(),
            url: "https://api.deepseek.com/chat/completions".into(),
            headers,
            body: None,
        };
        assert!(policy_check(&policy(), &target).is_err());
    }

    #[test]
    fn rejects_placeholder_in_body() {
        let target = Target {
            method: "POST".into(),
            url: "https://api.deepseek.com/chat/completions".into(),
            headers: Default::default(),
            body: Some("{\"key\":\"{{secret}}\"}".into()),
        };
        assert!(policy_check(&policy(), &target).is_err());
    }

    #[test]
    fn empty_whitelist_denies_everything() {
        let target = Target {
            method: "POST".into(),
            url: "https://api.deepseek.com/chat/completions".into(),
            headers: Default::default(),
            body: None,
        };
        assert!(policy_check(&AllowPolicy::default(), &target).is_err());
    }
}
