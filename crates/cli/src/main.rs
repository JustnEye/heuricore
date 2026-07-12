//! `heuricore` — command-line front end to the scan engine.
//!
//! Examples:
//! ```text
//! heuricore scan ./samples --rules ./rules --strict
//! heuricore scan suspect.exe --json
//! heuricore validate-rules ./rules
//! ```

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use heuricore_core::{Engine, EngineConfig, Quarantine, RuleSet, ScanResult, Verdict};

#[derive(Parser)]
#[command(
    name = "heuricore",
    about = "Heuristic malware scanner (static, explainable).",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a file or directory tree.
    Scan(ScanArgs),
    /// Compile a rule directory and report how many rules loaded (or why not).
    ValidateRules {
        /// Directory of `.yml`/`.yaml` signature rules.
        path: PathBuf,
    },
    /// Inspect or restore quarantined files.
    Quarantine {
        #[command(subcommand)]
        cmd: QuarantineCmd,
    },
}

#[derive(Subcommand)]
enum QuarantineCmd {
    /// List everything currently in a quarantine store.
    List {
        /// Quarantine directory.
        dir: PathBuf,
    },
    /// Restore a quarantined file (by SHA-256) to its original path or `--to`.
    Restore {
        /// Quarantine directory.
        dir: PathBuf,
        /// SHA-256 of the file to restore (see `quarantine list`).
        sha256: String,
        /// Restore to this path instead of the original location.
        #[arg(long)]
        to: Option<PathBuf>,
    },
}

#[derive(Parser)]
struct ScanArgs {
    /// Files or directories to scan.
    #[arg(required = true)]
    paths: Vec<PathBuf>,

    /// Directory of signature rules to load.
    #[arg(long, default_value = "rules")]
    rules: PathBuf,

    /// Use the aggressive "very strict" thresholds (favors detection).
    #[arg(long)]
    strict: bool,

    /// Load engine config (weights, thresholds, allowlist) from a YAML file.
    /// Overrides `--strict` when provided.
    #[arg(long)]
    config: Option<PathBuf>,

    /// Emit results as a JSON array instead of human-readable text.
    #[arg(long)]
    json: bool,

    /// Only report results at or above this verdict.
    #[arg(long, value_enum, default_value_t = MinVerdict::Suspicious)]
    min_verdict: MinVerdict,
}

#[derive(Copy, Clone, ValueEnum)]
enum MinVerdict {
    Clean,
    Suspicious,
    Malicious,
}

impl MinVerdict {
    fn as_verdict(self) -> Verdict {
        match self {
            MinVerdict::Clean => Verdict::Clean,
            MinVerdict::Suspicious => Verdict::Suspicious,
            MinVerdict::Malicious => Verdict::Malicious,
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Command::ValidateRules { path } => {
            let set = RuleSet::from_dir(&path)
                .with_context(|| format!("loading rules from {}", path.display()))?;
            println!("OK: {} rule(s) compiled from {}", set.len(), path.display());
            Ok(ExitCode::SUCCESS)
        }
        Command::Scan(args) => run_scan(args),
        Command::Quarantine { cmd } => run_quarantine(cmd),
    }
}

fn run_quarantine(cmd: QuarantineCmd) -> Result<ExitCode> {
    match cmd {
        QuarantineCmd::List { dir } => {
            let q = Quarantine::open(&dir)
                .with_context(|| format!("opening quarantine store {}", dir.display()))?;
            let records = q.records();
            if records.is_empty() {
                println!("quarantine is empty ({})", dir.display());
            } else {
                println!("{} file(s) in {}:", records.len(), dir.display());
                for r in records {
                    println!(
                        "  {}  [{}] {:.2}  {}",
                        r.sha256, r.verdict, r.score, r.original_path
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        QuarantineCmd::Restore { dir, sha256, to } => {
            let mut q = Quarantine::open(&dir)
                .with_context(|| format!("opening quarantine store {}", dir.display()))?;
            let dest = q
                .restore(&sha256, to.as_deref())
                .with_context(|| format!("restoring {sha256}"))?;
            println!("restored to {}", dest.display());
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_scan(args: ScanArgs) -> Result<ExitCode> {
    let rules = Arc::new(
        RuleSet::from_dir(&args.rules)
            .with_context(|| format!("loading rules from {}", args.rules.display()))?,
    );
    if rules.is_empty() {
        eprintln!(
            "warning: no rules loaded from {} — signature analyzer will not fire",
            args.rules.display()
        );
    }

    let config = match &args.config {
        Some(path) => EngineConfig::from_yaml_file(path)
            .with_context(|| format!("loading config {}", path.display()))?,
        None if args.strict => EngineConfig::strict(),
        None => EngineConfig::default(),
    };
    let engine = Engine::with_defaults(rules, config);

    let mut results: Vec<ScanResult> = Vec::new();
    for path in &args.paths {
        if path.is_dir() {
            results.extend(engine.scan_tree(path));
        } else {
            let r = engine
                .scan_file(path)
                .with_context(|| format!("scanning {}", path.display()))?;
            results.push(r);
        }
    }

    // Strongest verdicts first, then by score.
    results.sort_by(|a, b| {
        b.verdict
            .cmp(&a.verdict)
            .then(b.total_score.partial_cmp(&a.total_score).unwrap())
    });

    let threshold = args.min_verdict.as_verdict();
    let shown: Vec<&ScanResult> = results.iter().filter(|r| r.verdict >= threshold).collect();

    if args.json {
        println!("{}", serde_json::to_string_pretty(&shown)?);
    } else {
        print_human(&shown, &results);
    }

    let any_malicious = results.iter().any(|r| r.verdict == Verdict::Malicious);
    Ok(if any_malicious {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn print_human(shown: &[&ScanResult], all: &[ScanResult]) {
    for r in shown {
        let tag = match r.verdict {
            Verdict::Malicious => "MALICIOUS",
            Verdict::Suspicious => "SUSPECT  ",
            Verdict::Clean => "clean    ",
        };
        println!("[{tag}] {:.2}  {}", r.total_score, r.path);
        for reason in r.reasons() {
            println!("           - {reason}");
        }
    }

    let (mut clean, mut suspicious, mut malicious) = (0u64, 0u64, 0u64);
    for r in all {
        match r.verdict {
            Verdict::Clean => clean += 1,
            Verdict::Suspicious => suspicious += 1,
            Verdict::Malicious => malicious += 1,
        }
    }
    println!(
        "\nscanned {} file(s): {} malicious, {} suspicious, {} clean",
        all.len(),
        malicious,
        suspicious,
        clean
    );
}
