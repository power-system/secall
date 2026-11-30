//! MCP adapter. Nothing here ever handles a plaintext value.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, Content};
use rmcp::schemars::JsonSchema;
use rmcp::{tool, tool_router, ErrorData as McpError, ServiceExt};
use serde::{Deserialize, Serialize};

use secall_core::{
    AllowPolicy, CallRequest, CredentialAction, Locator, RegisterRequest, ResponseMode,
    SecretId, SecretKind, SecallService, Target,
};

#[cfg(feature = "http")]
pub mod http;

// ---------------------------------------------------------------------------
// Parameters. Only String / numbers / maps / options: all trivially JsonSchema.
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListArgs {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct IdArgs {
    pub id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AuditArgs {
    #[serde(default)]
    pub since: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TargetArgs {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Raw request body (usually a JSON string). Placeholders are rejected.
    #[serde(default)]
    pub body: Option<String>,
}

impl From<TargetArgs> for Target {
    fn from(value: TargetArgs) -> Self {
        Self {
            method: value.method,
            url: value.url,
            headers: value.headers,
            body: value.body,
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CallArgs {
    pub id: String,
    pub target: TargetArgs,
    #[serde(default)]
    pub response_mode: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RegisterArgs {
    pub id: String,
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default)]
    pub locator: Option<String>,
    /// Exact hosts. Must not be empty (empty means deny-all).
    pub hosts: Vec<String>,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub path_prefixes: Vec<String>,
    /// `bearer` | `header:NAME` | `basic:USER` | `query:NAME` | `body:FIELD`
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub hint: Option<String>,
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// `Clone` matches the official `rmcp` tools-only server example; the
/// generated `ServerHandler` expects a clonable handler.
#[derive(Clone)]
pub struct SecallServer {
    service: Arc<SecallService>,
    tool_router: ToolRouter<Self>,
}

impl SecallServer {
    pub fn new(service: Arc<SecallService>) -> Self {
        Self {
            service,
            tool_router: Self::tool_router(),
        }
    }
}

fn to_mcp<E: std::fmt::Display>(err: E) -> McpError {
    McpError::internal_error(err.to_string(), None)
}

fn json_ok<T: Serialize>(value: &T) -> Result<CallToolResult, McpError> {
    let text = serde_json::to_string(value).map_err(to_mcp)?;
    Ok(CallToolResult::success(vec![Content::text(text)]))
}

fn parse_id(raw: String) -> Result<SecretId, McpError> {
    SecretId::try_from(raw).map_err(to_mcp)
}

fn parse_action(raw: Option<String>) -> Result<CredentialAction, McpError> {
    let raw = raw.unwrap_or_else(|| "bearer".into());
    CredentialAction::parse(&raw).map_err(to_mcp)
}

fn parse_mode(raw: Option<String>) -> ResponseMode {
    match raw.as_deref() {
        Some("status_only") => ResponseMode::StatusOnly,
        _ => ResponseMode::Redacted,
    }
}

#[tool_router(server_handler)]
impl SecallServer {
    #[tool(description = "List credential metadata. No secret values are ever returned.")]
    async fn secret_list(
        &self,
        Parameters(args): Parameters<ListArgs>,
    ) -> Result<CallToolResult, McpError> {
        let entries = self
            .service
            .list(args.query.as_deref(), args.tag.as_deref())
            .map_err(to_mcp)?;
        json_ok(&entries)
    }

    #[tool(description = "Describe one credential's metadata, policy and rotation state.")]
    async fn secret_describe(
        &self,
        Parameters(args): Parameters<IdArgs>,
    ) -> Result<CallToolResult, McpError> {
        let id = parse_id(args.id)?;
        let meta = self.service.describe(&id).map_err(to_mcp)?;
        json_ok(&meta)
    }

    #[tool(description = "Register credential metadata. This tool never accepts a secret value.")]
    async fn secret_register(
        &self,
        Parameters(args): Parameters<RegisterArgs>,
    ) -> Result<CallToolResult, McpError> {
        let default_locator = args.id.clone();
        let id = parse_id(args.id)?;
        let backend = args.backend.unwrap_or_else(|| "keyring".into());
        let locator = Locator::new(args.locator.unwrap_or(default_locator));

        let policy = AllowPolicy {
            hosts: args.hosts,
            methods: if args.methods.is_empty() {
                vec!["POST".into()]
            } else {
                args.methods
            },
            path_prefixes: if args.path_prefixes.is_empty() {
                vec!["/".into()]
            } else {
                args.path_prefixes
            },
            action: parse_action(args.action)?,
            ..AllowPolicy::default()
        };

        let request = RegisterRequest {
            id,
            kind: SecretKind::ApiKey,
            backend,
            locator,
            policy,
            tags: args.tags.into_iter().collect::<BTreeSet<_>>(),
            hint: args.hint.unwrap_or_default(),
        };
        let reference = self.service.register(request).map_err(to_mcp)?;
        json_ok(&reference)
    }

    #[tool(description = "Use a stored credential against a pre-approved target. The value is never returned.")]
    async fn secret_call(
        &self,
        Parameters(args): Parameters<CallArgs>,
    ) -> Result<CallToolResult, McpError> {
        let request = CallRequest {
            id: parse_id(args.id)?,
            target: args.target.into(),
            response_mode: parse_mode(args.response_mode),
        };
        let receipt = self.service.call(request).await.map_err(to_mcp)?;
        json_ok(&receipt)
    }

    #[tool(description = "Report health, expiry and rotation status for one credential.")]
    async fn secret_check(
        &self,
        Parameters(args): Parameters<IdArgs>,
    ) -> Result<CallToolResult, McpError> {
        let id = parse_id(args.id)?;
        let report = self.service.check(&id).map_err(to_mcp)?;
        json_ok(&report)
    }

    #[tool(description = "Read the value-free audit log since a Unix timestamp.")]
    async fn secret_audit(
        &self,
        Parameters(args): Parameters<AuditArgs>,
    ) -> Result<CallToolResult, McpError> {
        let events = self.service.audit(args.since.unwrap_or(0)).map_err(to_mcp)?;
        json_ok(&events)
    }
}

/// Start a stdio MCP server. stdout belongs exclusively to JSON-RPC; all logs
/// are on stderr (configured in `src/main.rs`).
pub async fn serve_stdio(server: SecallServer) -> anyhow::Result<()> {
    use tokio::io::{stdin, stdout};
    let running = server.serve((stdin(), stdout())).await?;
    running.waiting().await?;
    Ok(())
}
