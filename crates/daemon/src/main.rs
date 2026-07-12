//! `heuricored` — the always-on real-time scan service.
//!
//! Watches one or more directories and scans files as they are created or
//! modified, using the strict threshold policy by default. On a malicious verdict
//! it raises an alert and, if a quarantine directory is configured, moves the file
//! out of harm's way.
//!
//! Quarantine is **opt-in** (`--quarantine <dir>`): moving a user's files is a
//! mutating action, so absent that flag the daemon only observes and reports.
//!
//! This is a portable, user-space watcher built on filesystem notifications. A
//! production endpoint agent would additionally hook the OS at a lower level
//! (a kernel minifilter on Windows, `fanotify` on Linux, an Endpoint Security
//! extension on macOS) to scan *before* a file is opened/executed; that requires
//! platform-specific, privileged components outside this cross-platform core.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::Parser;
use heuricore_core::{Engine, EngineConfig, Quarantine, RuleSet, ScanResult, Verdict};
use notify::{EventKind, RecursiveMode, Watcher};
use tracing::{error, info, warn};

#[derive(Parser)]
#[command(
    name = "heuricored",
    about = "Real-time heuristic scan daemon.",
    version
)]
struct Cli {
    /// Directories to watch (recursively).
    #[arg(required = true)]
    watch: Vec<PathBuf>,

    /// Directory of signature rules to load.
    #[arg(long, default_value = "rules")]
    rules: PathBuf,

    /// Move files with a malicious verdict here. If unset, only alert (no moves).
    #[arg(long)]
    quarantine: Option<PathBuf>,

    /// Use the balanced (non-strict) thresholds instead of the strict default.
    #[arg(long)]
    lax: bool,

    /// Also act on `suspicious`, not just `malicious`, when quarantining.
    #[arg(long)]
    quarantine_suspicious: bool,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();

    let rules = Arc::new(
        RuleSet::from_dir(&cli.rules)
            .with_context(|| format!("loading rules from {}", cli.rules.display()))?,
    );
    info!(rules = rules.len(), "loaded signature rules");
    if rules.is_empty() {
        warn!("no rules loaded — signature analyzer will not fire");
    }

    let config = if cli.lax {
        EngineConfig::default()
    } else {
        EngineConfig::strict()
    };
    let engine = Engine::with_defaults(rules, config);

    let mut store = match &cli.quarantine {
        Some(dir) => {
            let q = Quarantine::open(dir)
                .with_context(|| format!("opening quarantine store {}", dir.display()))?;
            info!(dir = %dir.display(), "quarantine enabled");
            Some(q)
        }
        None => {
            info!("quarantine disabled — will alert only");
            None
        }
    };

    // Bridge notify's callback thread to this thread via a channel.
    let (tx, rx) = mpsc::channel();
    let mut watcher = notify::recommended_watcher(move |res| {
        let _ = tx.send(res);
    })
    .context("initializing filesystem watcher")?;

    for dir in &cli.watch {
        watcher
            .watch(dir, RecursiveMode::Recursive)
            .with_context(|| format!("watching {}", dir.display()))?;
        info!(dir = %dir.display(), "watching");
    }

    run_loop(&engine, &cli, &mut store, rx);
    Ok(())
}

/// Drain filesystem events and scan touched files. A tiny time-based dedupe keeps
/// editor "save storms" (many events for one file) from causing redundant scans.
fn run_loop(
    engine: &Engine,
    cli: &Cli,
    store: &mut Option<Quarantine>,
    rx: mpsc::Receiver<notify::Result<notify::Event>>,
) {
    let mut recent: Vec<(PathBuf, Instant)> = Vec::new();
    const DEDUPE_WINDOW: Duration = Duration::from_millis(500);

    for res in rx {
        let event = match res {
            Ok(e) => e,
            Err(e) => {
                error!(error = %e, "watch error");
                continue;
            }
        };

        if !matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_)) {
            continue;
        }

        let now = Instant::now();
        recent.retain(|(_, t)| now.duration_since(*t) < DEDUPE_WINDOW);

        let mut seen: HashSet<PathBuf> = HashSet::new();
        for path in event.paths {
            if !path.is_file() || !seen.insert(path.clone()) {
                continue;
            }
            if recent.iter().any(|(p, _)| p == &path) {
                continue;
            }
            recent.push((path.clone(), now));
            handle_file(engine, cli, store, &path);
        }
    }
}

fn handle_file(engine: &Engine, cli: &Cli, store: &mut Option<Quarantine>, path: &Path) {
    let result = match engine.scan_file(path) {
        Ok(r) => r,
        Err(e) => {
            // File may have vanished between the event and the scan; that's normal.
            warn!(path = %path.display(), error = %e, "could not scan");
            return;
        }
    };

    match result.verdict {
        Verdict::Clean => {
            info!(path = %path.display(), score = format_score(&result), "clean");
        }
        Verdict::Suspicious => {
            warn!(
                path = %path.display(),
                score = format_score(&result),
                reasons = ?result.reasons(),
                "SUSPICIOUS"
            );
            if cli.quarantine_suspicious {
                do_quarantine(store, &result, path);
            }
        }
        Verdict::Malicious => {
            error!(
                path = %path.display(),
                score = format_score(&result),
                reasons = ?result.reasons(),
                "MALICIOUS"
            );
            do_quarantine(store, &result, path);
        }
    }
}

fn do_quarantine(store: &mut Option<Quarantine>, result: &ScanResult, path: &Path) {
    let Some(q) = store.as_mut() else {
        return; // alert-only mode
    };
    match q.quarantine(path, result) {
        Ok(record) => warn!(
            from = %path.display(),
            stored_as = %record.stored_as,
            "quarantined (journaled; restore with `heuricore quarantine restore`)"
        ),
        Err(e) => error!(
            path = %path.display(),
            error = %e,
            "FAILED to quarantine — file left in place"
        ),
    }
}

fn format_score(result: &ScanResult) -> String {
    format!("{:.2}", result.total_score)
}
