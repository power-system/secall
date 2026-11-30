use base64::Engine;

use crate::egress::sink::RawReceipt;
use crate::{
    CallRequest, ResponseMode, Result, SecretMeta, UseReceipt,
};

/// Short values would match almost anything and cause false positives.
const MIN_ECHO_LENGTH: usize = 8;

/// `String::truncate` panics on a non-char boundary; back off to the nearest
/// valid one instead.
fn truncate_utf8(text: &mut String, max: usize) -> bool {
    if text.len() <= max {
        return false;
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    true
}

fn url_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len() * 3);
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn echo_variants(plain: &str) -> Vec<String> {
    vec![
        plain.to_owned(),
        base64::engine::general_purpose::STANDARD.encode(plain),
        url_encode(plain),
        hex::encode(plain),
    ]
}

/// Produces the ONLY object allowed to travel back to the model.
pub fn redact(
    raw: RawReceipt,
    req: &CallRequest,
    meta: &SecretMeta,
    plain: &str,
) -> Result<UseReceipt> {
    let mut redactions: Vec<String> = Vec::new();
    let mut body_preview;

    let echoed = plain.len() >= MIN_ECHO_LENGTH && {
        let body_text = String::from_utf8_lossy(&raw.body);
        let header_text = raw
            .headers
            .iter()
            .map(|(name, value)| format!("{name}: {value}"))
            .collect::<Vec<_>>()
            .join("\n");
        echo_variants(plain)
            .iter()
            .any(|variant| body_text.contains(variant) || header_text.contains(variant))
    };

    if echoed {
        tracing::warn!(
            id = %meta.id.as_str(),
            "credential echo detected in upstream response; body discarded"
        );
        redactions.push("credential-echo".into());
        body_preview = "[redacted: upstream echoed the credential]".to_owned();
    } else {
        body_preview = String::from_utf8_lossy(&raw.body).into_owned();
        redactions.push("filtered-response-headers".into());
    }

    if req.response_mode == ResponseMode::StatusOnly {
        redactions.push("status-only".into());
        body_preview.clear();
    }

    let truncated = truncate_utf8(&mut body_preview, meta.policy.max_response_bytes);
    if truncated {
        redactions.push("truncated".into());
    }

    Ok(UseReceipt {
        id: meta.id.as_str().to_owned(),
        method: req.target.method.clone(),
        url: req.target.url.clone(),
        status: raw.status,
        elapsed_ms: raw.elapsed_ms,
        fingerprint: meta.fingerprint.clone(),
        body_preview,
        truncated,
        redactions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AllowPolicy, SecretId, SecretKind, Locator, RotationPolicy, Target};
    use std::collections::BTreeSet;

    fn meta() -> SecretMeta {
        SecretMeta {
            id: SecretId::try_from("DEEPSEEK_PROD_KEY").unwrap(),
            kind: SecretKind::ApiKey,
            backend: "keyring".into(),
            locator: Locator::new("DEEPSEEK_PROD_KEY"),
            policy: AllowPolicy::default(),
            fingerprint: "sha256:deadbeef".into(),
            rotation: RotationPolicy::default(),
            tags: BTreeSet::new(),
            created_at: 0,
            last_used_at: None,
        }
    }

    fn req() -> CallRequest {
        CallRequest {
            id: SecretId::try_from("DEEPSEEK_PROD_KEY").unwrap(),
            target: Target {
                method: "POST".into(),
                url: "https://api.deepseek.com/chat/completions".into(),
                headers: Default::default(),
                body: None,
            },
            response_mode: ResponseMode::Redacted,
        }
    }

    fn raw(body: &[u8]) -> RawReceipt {
        RawReceipt {
            status: 200,
            headers: vec![],
            body: body.to_vec(),
            elapsed_ms: 12,
        }
    }

    #[test]
    fn discards_body_when_value_is_echoed() {
        let value = "sk-0123456789abcdef";
        let receipt = redact(raw(value.as_bytes()), &req(), &meta(), value).unwrap();
        assert!(!receipt.body_preview.contains(value));
        assert!(receipt.redactions.contains(&"credential-echo".to_owned()));
    }

    #[test]
    fn detects_base64_variant() {
        let value = "sk-0123456789abcdef";
        let encoded = base64::engine::general_purpose::STANDARD.encode(value);
        let receipt = redact(raw(encoded.as_bytes()), &req(), &meta(), value).unwrap();
        assert!(receipt.redactions.contains(&"credential-echo".to_owned()));
    }

    #[test]
    fn detects_hex_variant() {
        let value = "sk-0123456789abcdef";
        let receipt = redact(raw(hex::encode(value).as_bytes()), &req(), &meta(), value).unwrap();
        assert!(receipt.redactions.contains(&"credential-echo".to_owned()));
    }

    #[test]
    fn truncates_on_char_boundary() {
        let mut text = "a".repeat(10) + "€";
        assert!(truncate_utf8(&mut text, 12));
        assert!(text.is_char_boundary(text.len()));
    }
}
