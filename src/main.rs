#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use rspamd_mammoth::audit::replay_audit_log;
use rspamd_mammoth::config::AppConfig;
use rspamd_mammoth::model::ClassifyRequest;
use rspamd_mammoth::server::{serve, AppState};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "rspamd-mammoth",
    version,
    about = "High-performance Rust sidecar for Rspamd System-1 spam/phishing classification via mammoth-1"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the HTTP classification sidecar daemon.
    Serve {
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Validate configuration file and check secret availability.
    CheckConfig {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Classify a single ClassifyRequest JSON file against the configured Mammoth backend.
    Classify {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(short, long)]
        input: PathBuf,
    },
    /// Replay a JSONL audit log offline against a policy config (zero API calls).
    Replay {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(short, long)]
        audit_log: PathBuf,
    },
}

fn load_config(path: Option<PathBuf>) -> Result<AppConfig, Box<dyn std::error::Error>> {
    match path {
        Some(p) => Ok(AppConfig::load_from_path(&p)?),
        None => {
            let mut cfg = AppConfig::default();
            cfg.apply_env_overrides();
            cfg.validate()?;
            Ok(cfg)
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Command::Serve { config } => {
            let cfg = load_config(config)?;
            let secrets = cfg.checked_secrets()?;
            let state = AppState::build(cfg, secrets)?;
            serve(state).await?;
        }
        Command::CheckConfig { config } => {
            let cfg = AppConfig::load_from_path(&config)?;
            let secrets = cfg.checked_secrets()?;
            println!(
                "config OK: bind={} url={} shadow_mode={} mammoth_key={} fallback_enabled={} fallback_key={}",
                cfg.server.bind,
                cfg.mammoth.url,
                cfg.policy.shadow_mode,
                secrets.mammoth_api_key.is_some(),
                cfg.fallback.enabled,
                secrets.fallback_api_key.is_some(),
            );
        }
        Command::Classify { config, input } => {
            let cfg = load_config(config)?;
            let secrets = cfg.checked_secrets()?;
            let state = AppState::build(cfg, secrets)?;
            let raw = fs::read_to_string(&input)?;
            let req: ClassifyRequest = serde_json::from_str(&raw)?;
            let result = state.classify_request(req).await;
            state.audit.flush().await?;
            match result {
                Ok(resp) => println!("{}", serde_json::to_string_pretty(&resp)?),
                Err((code, msg)) => return Err(format!("HTTP {code}: {msg}").into()),
            }
        }
        Command::Replay { config, audit_log } => {
            let cfg = load_config(config)?;
            let rep = replay_audit_log(&audit_log, &cfg.policy)?;
            println!(
                "Replay summary ({} records, {} parse errors):",
                rep.total_records, rep.parse_errors
            );
            println!("  Verdicts: {:?}", rep.verdict_counts);
            println!("  Symbols:  {:?}", rep.symbol_counts);
            println!(
                "  Active score buckets: >=8.0: {}, 4.0..8.0: {}, <0.0 (legit): {}",
                rep.would_add_score_ge_8, rep.would_add_score_ge_4, rep.would_subtract_score
            );
            println!(
                "  vs existing GPT_SPAM: agreed_spam={}, mammoth_only={}, gpt_only={}",
                rep.agreed_with_existing_gpt_spam,
                rep.mammoth_spam_but_gpt_low,
                rep.gpt_spam_but_mammoth_clean
            );
        }
    }
    Ok(())
}
