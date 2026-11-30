//! `secall` binary entry point.
//!
//! Environment scrubbing happens in `main`, BEFORE the Tokio runtime is built,
//! because mutating the process environment is unsafe once worker threads exist.

use std::sync::Arc;

use anyhow::Result;
use secall_backends::default_registry;
use secall_core::{
    AppContext, AuditLog, BackendRegistry, Broker, HttpSink, MetaIndex, Paths, SecretsEnv,
    SecallService, EgressSink,
};

fn main() -> Result<()> {
    // Single-threaded startup: safe to remove sensitive variables here.
    let secrets_env = Arc::new(SecretsEnv::capture());

    // MCP stdio owns stdout; all logs go to stderr.
    tracing_subscriber::fmt().with_writer(std::io::stderr).init();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(run(secrets_env))
}

async fn run(secrets_env: Arc<SecretsEnv>) -> Result<()> {
    let paths = Paths::from_env()?;
    paths.ensure()?;

    let index = Arc::new(MetaIndex::open(paths.index.clone())?);
    let audit = Arc::new(AuditLog::open(paths.audit.clone())?);

    let registry: Arc<BackendRegistry> =
        Arc::new(default_registry(secrets_env.clone()));

    let sink: Arc<dyn EgressSink> = Arc::new(HttpSink::new()?);
    let broker = Arc::new(Broker::new(
        registry.clone(),
        index.clone(),
        sink,
        audit.clone(),
    ));
    let service = Arc::new(SecallService::new(
        broker,
        index.clone(),
        audit.clone(),
    ));

    let ctx = Arc::new(AppContext::new(registry, index, audit, service));
    secall_cli::main_entry(ctx).await
}
