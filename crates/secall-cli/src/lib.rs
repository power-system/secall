//! Human-side CLI.
//!
//! The MCP stdio server must never write to stdout, but this crate is a normal
//! CLI and legitimately prints results. The workspace `print_stdout` lint is
//! lowered here and stays denied in `secall-mcp`.
#![allow(clippy::print_stdout)]

use std::collections::BTreeSet;
use std::io::Read;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use secall_core::{
    AllowPolicy, AppContext, CredentialAction, Fingerprint, Locator, RotationPolicy, SecretId,
    SecretKind, SecretMeta, SecretRef,
};
use secall_mcp::SecallServer;
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(name = "secall", version, about = "No read tool. Only call.")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Register metadata and write a value from stdin (or generate one).
    Add {
        id: String,
        #[arg(long, default_value = "keyring")]
        backend: String,
        #[arg(long)]
        locator: Option<String>,
        /// Exact allowed host. Repeatable. At least one is required.
        #[arg(long, required = true)]
        host: Vec<String>,
        #[arg(long)]
        method: Vec<String>,
        /// Must end with `/`.
        #[arg(long)]
        path: Vec<String>,
        #[arg(long, default_value = "bearer")]
        action: String,
        #[arg(long)]
        tag: Vec<String>,
        #[arg(long)]
        every_days: Option<u32>,
        #[arg(long)]
        expires_at: Option<i64>,
        #[arg(long)]
        allow_http_loopback: bool,
        /// Read the value from stdin. The value never enters argv or history.
        #[arg(long)]
        stdin: bool,
        /// Ask the backend to generate a value of this length instead.
        #[arg(long)]
        generate: Option<usize>,
    },
    /// List metadata only.
    List {
        query: Option<String>,
        #[arg(long)]
        tag: Option<String>,
    },
    /// Delete a credential from both index and backend.
    Rm { id: String },
    /// Report backend health, entry count and rotation status.
    Doctor,
    /// Show the value-free audit log.
    Audit {
        #[arg(long, default_value_t = 0)]
        since: i64,
    },
    /// Run the stdio MCP server (this is what MCP clients launch).
    Mcp,
    #[cfg(feature = "http")]
    /// Run the optional Streamable HTTP server (loopback only).
    ServeHttp {
        #[arg(long, default_value = "127.0.0.1:7926")]
        addr: String,
    },
}

pub async fn main_entry(ctx: Arc<AppContext>) -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Add {
            id,
            backend,
            locator,
            host,
            method,
            path,
            action,
            tag,
            every_days,
            expires_at,
            allow_http_loopback,
            stdin,
            generate,
        } => {
            add(
                &ctx,
                AddOptions {
                    id,
                    backend,
                    locator,
                    hosts: host,
                    methods: method,
                    paths: path,
                    action,
                    tags: tag,
                    every_days,
                    expires_at,
                    allow_http_loopback,
                    stdin,
                    generate,
                },
            )
            .await
        }
        Command::List { query, tag } => {
            let entries = ctx.index.list(query.as_deref(), tag.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&entries)?);
            Ok(())
        }
        Command::Rm { id } => {
            let id = SecretId::try_from(id)?;
            let meta = ctx.index.get(&id)?;
            ctx.registry.delete(&meta).await?;
            ctx.index.remove(&id)?;
            println!("removed {}", id.as_str());
            Ok(())
        }
        Command::Doctor => {
            let health = ctx.registry.health().await;
            let count = ctx.index.len()?;
            let due = ctx.index.rotation_due()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "backends": health,
                    "entries": count,
                    "rotation_due": due,
                }))?
            );
            Ok(())
        }
        Command::Audit { since } => {
            for event in ctx.audit.read(since)? {
                println!("{}", serde_json::to_string(&event)?);
            }
            Ok(())
        }
        Command::Mcp => secall_mcp::serve_stdio(SecallServer::new(ctx.service.clone())).await,
        #[cfg(feature = "http")]
        Command::ServeHttp { addr } => {
            let addr: std::net::SocketAddr = addr.parse().context("invalid listen address")?;
            if !addr.ip().is_loopback() {
                bail!("Streamable HTTP must bind to a loopback address");
            }
            secall_mcp::http::serve_http(ctx.service.clone(), addr).await
        }
    }
}

struct AddOptions {
    id: String,
    backend: String,
    locator: Option<String>,
    hosts: Vec<String>,
    methods: Vec<String>,
    paths: Vec<String>,
    action: String,
    tags: Vec<String>,
    every_days: Option<u32>,
    expires_at: Option<i64>,
    allow_http_loopback: bool,
    stdin: bool,
    generate: Option<usize>,
}

async fn add(ctx: &Arc<AppContext>, opt: AddOptions) -> Result<()> {
    if opt.stdin == opt.generate.is_some() {
        bail!("choose exactly one of --stdin or --generate LEN");
    }

    let id = SecretId::try_from(opt.id.clone())?;
    let locator = Locator::new(opt.locator.unwrap_or_else(|| opt.id.clone()));

    let mut meta = SecretMeta {
        id: id.clone(),
        kind: SecretKind::ApiKey,
        backend: opt.backend,
        locator,
        policy: AllowPolicy {
            hosts: opt.hosts,
            methods: if opt.methods.is_empty() {
                vec!["POST".into()]
            } else {
                opt.methods
            },
            path_prefixes: if opt.paths.is_empty() {
                vec!["/".into()]
            } else {
                opt.paths
            },
            action: CredentialAction::parse(&opt.action)?,
            allow_http_loopback: opt.allow_http_loopback,
            ..AllowPolicy::default()
        },
        fingerprint: String::new(),
        rotation: RotationPolicy {
            every_days: opt.every_days,
            expires_at: opt.expires_at,
        },
        tags: opt.tags.into_iter().collect::<BTreeSet<_>>(),
        created_at: secall_core::now_ts(),
        last_used_at: None,
    };

    // Insert metadata first so the registry can look up the backend config.
    ctx.index.insert(meta.clone())?;

    let outcome: Result<Fingerprint> = async {
        if opt.stdin {
            let mut buffer = String::new();
            std::io::stdin()
                .read_to_string(&mut buffer)
                .context("failed to read value from stdin")?;
            let value = Zeroizing::new(buffer.trim_end_matches(['\n', '\r']).to_owned());
            if value.is_empty() {
                bail!("empty value on stdin");
            }
            Ok(ctx.registry.put(&meta, value.as_str()).await?)
        } else {
            let len = opt.generate.unwrap_or(32);
            Ok(ctx.registry.generate(&meta, len).await?)
        }
    }
    .await;

    let fingerprint = match outcome {
        Ok(fp) => fp,
        Err(err) => {
            // Roll back metadata so no half-initialized entry survives.
            let _ = ctx.index.remove(&id);
            return Err(err);
        }
    };

    meta.fingerprint = fingerprint.clone();
    ctx.index.insert(meta)?;

    let reference = SecretRef {
        id,
        fingerprint,
        hint: "stored via secall add".into(),
    };
    println!("{}", serde_json::to_string(&reference)?);
    Ok(())
}
