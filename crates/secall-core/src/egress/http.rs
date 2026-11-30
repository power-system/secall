use std::time::{Duration, Instant};

use base64::Engine;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy;

use crate::egress::policy::BLOCKED_REQUEST_HEADERS;
use crate::egress::sink::{EgressSink, Pending, RawReceipt};
use crate::error::Error;
use crate::{AllowPolicy, CallRequest, CredentialAction, Result};

const RESPONSE_HEADERS_TO_DROP: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "set-cookie",
    "www-authenticate",
];

pub struct HttpSink {
    client: reqwest::Client,
}

impl HttpSink {
    pub fn new() -> Result<Self> {
        let client = reqwest::Client::builder()
            // A redirect could carry the credential to a different host.
            .redirect(Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|err| Error::Egress(err.to_string()))?;
        Ok(Self { client })
    }
}

#[async_trait::async_trait]
impl EgressSink for HttpSink {
    fn prepare(&self, req: &CallRequest, policy: &AllowPolicy) -> Result<Pending> {
        let method = reqwest::Method::from_bytes(req.target.method.as_bytes())
            .map_err(|err| Error::Egress(format!("invalid method: {err}")))?;
        let url = url::Url::parse(&req.target.url)
            .map_err(|err| Error::Egress(format!("invalid url: {err}")))?;

        let mut headers = HeaderMap::new();
        for (name, value) in &req.target.headers {
            if BLOCKED_REQUEST_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
                continue; // the server owns every injection point
            }
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|err| Error::Egress(format!("invalid header name: {err}")))?;
            let value = HeaderValue::from_str(value)
                .map_err(|err| Error::Egress(format!("invalid header value: {err}")))?;
            headers.insert(name, value);
        }

        let body = req
            .target
            .body
            .as_ref()
            .map(|text| text.as_bytes().to_vec());

        Ok(Pending {
            method,
            url,
            headers,
            body,
            max_response_bytes: policy.max_response_bytes,
        })
    }

    fn apply(
        &self,
        pending: &mut Pending,
        plain: &str,
        action: &CredentialAction,
    ) -> Result<()> {
        // `HeaderValue::from_str` rejects CR/LF, so header injection is blocked.
        let header_value = |value: String| -> Result<HeaderValue> {
            HeaderValue::from_str(&value)
                .map_err(|err| Error::Egress(format!("credential is not header-safe: {err}")))
        };

        match action {
            CredentialAction::Bearer => {
                pending.headers.insert(
                    reqwest::header::AUTHORIZATION,
                    header_value(format!("Bearer {plain}"))?,
                );
            }
            CredentialAction::Header(name) => {
                let name = HeaderName::from_bytes(name.as_bytes())
                    .map_err(|err| Error::Egress(format!("invalid header name: {err}")))?;
                pending.headers.insert(name, header_value(plain.to_owned())?);
            }
            CredentialAction::BasicAuth { user } => {
                let encoded = base64::engine::general_purpose::STANDARD
                    .encode(format!("{user}:{plain}"));
                pending.headers.insert(
                    reqwest::header::AUTHORIZATION,
                    header_value(format!("Basic {encoded}"))?,
                );
            }
            CredentialAction::QueryParam(name) => {
                pending
                    .url
                    .query_pairs_mut()
                    .append_pair(name, plain);
            }
            CredentialAction::BodyField(field) => {
                let raw = pending.body.take().unwrap_or_else(|| b"{}".to_vec());
                let mut value: serde_json::Value = serde_json::from_slice(&raw)
                    .map_err(|err| Error::Egress(format!("body is not JSON: {err}")))?;
                let object = value
                    .as_object_mut()
                    .ok_or_else(|| Error::Egress("body must be a JSON object".into()))?;
                object.insert(
                    field.clone(),
                    serde_json::Value::String(plain.to_owned()),
                );
                pending.body = Some(serde_json::to_vec(&value)?);
            }
        }
        Ok(())
    }

    async fn send(&self, pending: Pending) -> Result<RawReceipt> {
        let max_response_bytes = pending.max_response_bytes;
        let mut builder = self
            .client
            .request(pending.method, pending.url)
            .headers(pending.headers);
        if let Some(body) = pending.body {
            builder = builder.body(body);
        }

        let started = Instant::now();
        let response = builder
            .send()
            .await
            .map_err(|err| Error::Egress(err.to_string()))?;
        let status = response.status().as_u16();

        let headers = response
            .headers()
            .iter()
            .filter(|(name, _)| {
                !RESPONSE_HEADERS_TO_DROP.contains(&name.as_str().to_ascii_lowercase().as_str())
            })
            .filter_map(|(name, value)| {
                value
                    .to_str()
                    .ok()
                    .map(|text| (name.as_str().to_owned(), text.to_owned()))
            })
            .collect();

        // NOTE: `bytes()` buffers the whole response. For a production build,
        // stream with a hard cap of `max_response_bytes` instead.
        let mut body = response
            .bytes()
            .await
            .map_err(|err| Error::Egress(err.to_string()))?
            .to_vec();
        if body.len() > max_response_bytes {
            body.truncate(max_response_bytes);
        }

        Ok(RawReceipt {
            status,
            headers,
            body,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }
}
