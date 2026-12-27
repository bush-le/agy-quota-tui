//! `agy-top` (`agy-quota`) — Security-hardened Multi-Account Quota & Local Efficiency Monitor.

#![forbid(unsafe_code)]

pub mod analytics;
pub mod collector;
pub mod models;
pub mod profiles;
pub mod security;
pub mod snapshot;
pub mod sqlite_reader;
pub mod telemetry;
pub mod tui;

use std::env;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;

use crate::analytics::{
    compute_overview, filter_sessions, render_inspect_to_stdout, render_sessions_to_stdout,
    render_stats_to_stdout, rollup_sessions_with_thresholds, TimeWindow,
};
use crate::collector::{compute_recommendations, QuotaCollector};
use crate::models::now_epoch_secs;
use crate::profiles::get_active_profiles_fast;
use crate::security::{ensure_non_root, redact_sensitive_text, SecurityError};
use crate::snapshot::{print_profiles_table, render_snapshot_to_stdout};
use crate::telemetry::{analyze_session_diagnostics, collect_all_profile_sessions};
use crate::tui::run_live_tui;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CliArgs {
    pub status: bool,
    pub only_5h: bool,
    pub cached: bool,
    pub json: bool,
    pub list_profiles: bool,
    pub help: bool,
    pub version: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatsArgs {
    pub window: TimeWindow,
    pub profile: Option<String>,
    pub project: Option<String>,
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionSort {
    Recent,
    Score,
    Tokens,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionsArgs {
    pub window: TimeWindow,
    pub profile: Option<String>,
    pub project: Option<String>,
    pub flagged: bool,
    pub limit: usize,
    pub sort: SessionSort,
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectArgs {
    pub cid_prefix: Option<String>,
    pub profile: Option<String>,
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Legacy(CliArgs),
    Stats(StatsArgs),
    Sessions(SessionsArgs),
    Inspect(InspectArgs),
    Help,
}

pub fn parse_cli_args<I, S>(args: I) -> Result<CliArgs, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out = CliArgs::default();
    for raw in args {
        let arg = raw.as_ref();
        match arg {
            "-s" | "--status" => out.status = true,
            "-5" | "--only-5h" => out.only_5h = true,
            "-c" | "--cached" => out.cached = true,
            "-sc" | "-cs" => {
                out.status = true;
                out.cached = true;
            }
            "-s5" | "-5s" => {
                out.status = true;
                out.only_5h = true;
            }
            "--json" => out.json = true,
            "--list-profiles" => out.list_profiles = true,
            "-h" | "--help" => out.help = true,
            "-v" | "-V" | "--version" => out.version = true,
            unknown => {
                return Err(format!(
                    "Unknown argument: {unknown}\nRun 'agy-top --help' for usage."
                ))
            }
        }
    }
    Ok(out)
}

fn next_flag_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("Missing value for {flag}"))
}

pub fn parse_cli_command(raw_args: &[String]) -> Result<CliCommand, String> {
    let Some(first) = raw_args.first() else {
        return Ok(CliCommand::Legacy(CliArgs::default()));
    };
    match first.as_str() {
        "stats" => {
            let mut window = TimeWindow::D7;
            let mut profile = None;
            let mut project = None;
            let mut json = false;
            let mut i = 1usize;
            while i < raw_args.len() {
                match raw_args[i].as_str() {
                    "-h" | "--help" => return Ok(CliCommand::Help),
                    "--window" | "-w" => {
                        let v = next_flag_value(raw_args, &mut i, "--window")?;
                        window = TimeWindow::parse(&v)
                            .ok_or_else(|| format!("Invalid --window '{v}' (use 24h|7d|30d|all)"))?;
                    }
                    "--profile" => profile = Some(next_flag_value(raw_args, &mut i, "--profile")?),
                    "--project" => project = Some(next_flag_value(raw_args, &mut i, "--project")?),
                    "--json" => json = true,
                    unknown => {
                        return Err(format!(
                            "Unknown stats argument: {unknown}\nRun 'agy-top --help' for usage."
                        ))
                    }
                }
                i += 1;
            }
            Ok(CliCommand::Stats(StatsArgs {
                window,
                profile,
                project,
                json,
            }))
        }
        "sessions" => {
            let mut window = TimeWindow::D30;
            let mut profile = None;
            let mut project = None;
            let mut flagged = false;
            let mut limit = 20usize;
            let mut sort = SessionSort::Recent;
            let mut json = false;
            let mut i = 1usize;
            while i < raw_args.len() {
                match raw_args[i].as_str() {
                    "-h" | "--help" => return Ok(CliCommand::Help),
                    "--window" | "-w" => {
                        let v = next_flag_value(raw_args, &mut i, "--window")?;
                        window = TimeWindow::parse(&v)
                            .ok_or_else(|| format!("Invalid --window '{v}' (use 24h|7d|30d|all)"))?;
                    }
                    "--profile" => profile = Some(next_flag_value(raw_args, &mut i, "--profile")?),
                    "--project" => project = Some(next_flag_value(raw_args, &mut i, "--project")?),
                    "--flagged" => flagged = true,
                    "--limit" | "-n" => {
                        let v = next_flag_value(raw_args, &mut i, "--limit")?;
                        limit = v
                            .parse::<usize>()
                            .ok()
                            .filter(|&n| (1..=500).contains(&n))
                            .ok_or_else(|| format!("Invalid --limit '{v}' (use 1..=500)"))?;
                    }
                    "--sort" => {
                        let v = next_flag_value(raw_args, &mut i, "--sort")?;
                        sort = match v.to_ascii_lowercase().as_str() {
                            "recent" => SessionSort::Recent,
                            "score" => SessionSort::Score,
                            "tokens" => SessionSort::Tokens,
                            _ => {
                                return Err(format!(
                                    "Invalid --sort '{v}' (use recent|score|tokens)"
                                ))
                            }
                        };
                    }
                    "--json" => json = true,
                    unknown => {
                        return Err(format!(
                            "Unknown sessions argument: {unknown}\nRun 'agy-top --help' for usage."
                        ))
                    }
                }
                i += 1;
            }
            Ok(CliCommand::Sessions(SessionsArgs {
                window,
                profile,
                project,
                flagged,
                limit,
                sort,
                json,
            }))
        }
        "inspect" => {
            let mut cid_prefix = None;
            let mut profile = None;
            let mut json = false;
            let mut i = 1usize;
            while i < raw_args.len() {
                match raw_args[i].as_str() {
                    "-h" | "--help" => return Ok(CliCommand::Help),
                    "--profile" => profile = Some(next_flag_value(raw_args, &mut i, "--profile")?),
                    "--json" => json = true,
                    other if !other.starts_with('-') && cid_prefix.is_none() => {
                        let ok_hex = !other.is_empty()
                            && other.len() <= 36
                            && other
                                .bytes()
                                .all(|b| b.is_ascii_hexdigit() || b == b'-');
                        if !ok_hex {
                            return Err(format!("Invalid conversation ID prefix: {other}"));
                        }
                        cid_prefix = Some(other.to_ascii_lowercase());
                    }
                    unknown => {
                        return Err(format!(
                            "Unknown inspect argument: {unknown}\nRun 'agy-top --help' for usage."
                        ))
                    }
                }
                i += 1;
            }
            Ok(CliCommand::Inspect(InspectArgs {
                cid_prefix,
                profile,
                json,
            }))
        }
        _ => Ok(CliCommand::Legacy(parse_cli_args(raw_args)?)),
    }
}

pub fn print_help() {
    println!(
        "agy-top {VERSION} — Minimalist Local Quota & Token Efficiency Monitor for Antigravity CLI

USAGE:
    agy-top [OPTIONS]
    agy-top <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
    stats       Local summary, cache-loss root causes & top fixes [--window 24h|7d|30d|all] [--profile ID] [--project NAME] [--json]
    sessions    Audit sessions [--window ...] [--profile ID] [--project NAME] [--flagged] [--limit N] [--sort recent|score|tokens] [--json]
    inspect     Deep visual diagnostics for a session [CID_PREFIX] [--profile ID] [--json]

OPTIONS:
    -s, --status          Print a 24-bit colorized quota snapshot table to stdout and exit
    -5, --only-5h         Show only 5-hour rolling quota limits
    -c, --cached          Use the most recent cached snapshot if available (<10ms)
        --json            Output sanitized quota snapshots and recommendations as JSON
        --list-profiles   List auto-discovered or configured Antigravity profiles
    -v, --version         Print version information and exit
    -h, --help            Print this help message and exit"
    );
}

pub fn run_cli() -> i32 {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let cmd = match parse_cli_command(&raw_args) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("{}", redact_sensitive_text(&msg, 240));
            return 2;
        }
    };

    if matches!(cmd, CliCommand::Help) {
        print_help();
        return 0;
    }

    if let CliCommand::Legacy(ref a) = cmd {
        if a.help {
            print_help();
            return 0;
        }
        if a.version {
            println!("agy-top {VERSION}");
            return 0;
        }
    }

    let result = (|| -> Result<i32, SecurityError> {
        ensure_non_root()?;
        let probe_containers = match &cmd {
            CliCommand::Stats(_) | CliCommand::Sessions(_) | CliCommand::Inspect(_) => false,
            CliCommand::Legacy(a) if a.cached && (a.status || a.json) && !a.list_profiles => false,
            _ => true,
        };
        let (mut config, profiles) = get_active_profiles_fast(None, probe_containers)?;

        match cmd {
            CliCommand::Help => Ok(0),
            CliCommand::Stats(sa) => {
                let raw = collect_all_profile_sessions(&profiles, None);
                let rolled = rollup_sessions_with_thresholds(raw, &config.alert_thresholds);
                let now = now_epoch_secs();
                let filtered = filter_sessions(
                    &rolled,
                    sa.window,
                    sa.profile.as_deref(),
                    sa.project.as_deref(),
                    false,
                    now,
                );
                let overview = compute_overview(&filtered, sa.window);
                if sa.json {
                    if let Ok(pretty) = serde_json::to_string_pretty(&overview) {
                        println!("{pretty}");
                    }
                } else {
                    render_stats_to_stdout(&overview, &config.theme);
                }
                Ok(0)
            }
            CliCommand::Sessions(sa) => {
                let raw = collect_all_profile_sessions(&profiles, None);
                let rolled = rollup_sessions_with_thresholds(raw, &config.alert_thresholds);
                let now = now_epoch_secs();
                let mut filtered = filter_sessions(
                    &rolled,
                    sa.window,
                    sa.profile.as_deref(),
                    sa.project.as_deref(),
                    sa.flagged,
                    now,
                );
                match sa.sort {
                    SessionSort::Recent => {
                        filtered.sort_by(|a, b| {
                            b.effective_last_modified_epoch
                                .partial_cmp(&a.effective_last_modified_epoch)
                                .unwrap_or(std::cmp::Ordering::Equal)
                        });
                    }
                    SessionSort::Score => {
                        filtered.sort_by_key(|s| {
                            (
                                s.evaluation.overall_score,
                                std::cmp::Reverse(s.combined_total_tokens),
                            )
                        });
                    }
                    SessionSort::Tokens => {
                        filtered.sort_by_key(|s| std::cmp::Reverse(s.combined_total_tokens));
                    }
                }
                filtered.truncate(sa.limit);
                if sa.json {
                    if let Ok(pretty) = serde_json::to_string_pretty(&filtered) {
                        println!("{pretty}");
                    }
                } else {
                    render_sessions_to_stdout(&filtered, &config.theme);
                }
                Ok(0)
            }
            CliCommand::Inspect(ia) => {
                let raw = collect_all_profile_sessions(&profiles, None);
                let scoped: Vec<_> = if let Some(ref pf) = ia.profile {
                    raw.into_iter()
                        .filter(|s| s.profile_id.eq_ignore_ascii_case(pf.trim()))
                        .collect()
                } else {
                    raw
                };
                // Fast targeted rollup: score only the matched root session + its descendants
                // instead of scoring all 1,000+ sessions.
                let targeted_subset = {
                    let known_ids: std::collections::BTreeSet<&str> = scoped
                        .iter()
                        .map(|s| s.conversation_id.as_str())
                        .collect();
                    let target_root = match ia.cid_prefix {
                        Some(ref pref) => scoped
                            .iter()
                            .filter(|s| {
                                s.conversation_id.to_ascii_lowercase().starts_with(pref)
                            })
                            .max_by(|a, b| {
                                a.last_modified_epoch
                                    .total_cmp(&b.last_modified_epoch)
                            }),
                        None => scoped
                            .iter()
                            .filter(|s| {
                                s.parent_cid.is_empty()
                                    || !known_ids.contains(s.parent_cid.as_str())
                            })
                            .max_by(|a, b| {
                                a.last_modified_epoch
                                    .total_cmp(&b.last_modified_epoch)
                            }),
                    };
                    target_root.map(|root| {
                        let mut keep = std::collections::BTreeSet::new();
                        keep.insert(root.conversation_id.clone());
                        // Expand descendants transitively within the same profile.
                        loop {
                            let before = keep.len();
                            for s in &scoped {
                                if s.profile_id == root.profile_id
                                    && ((!s.parent_cid.is_empty() && keep.contains(&s.parent_cid))
                                        || (!s.spawner_cid.is_empty()
                                            && keep.contains(&s.spawner_cid)))
                                {
                                    keep.insert(s.conversation_id.clone());
                                }
                            }
                            if keep.len() == before {
                                break;
                            }
                        }
                        scoped
                            .iter()
                            .filter(|s| s.profile_id == root.profile_id && keep.contains(&s.conversation_id))
                            .cloned()
                            .collect::<Vec<_>>()
                    })
                };
                let rolled = match targeted_subset {
                    Some(sub) if !sub.is_empty() => {
                        rollup_sessions_with_thresholds(sub, &config.alert_thresholds)
                    }
                    _ => rollup_sessions_with_thresholds(scoped, &config.alert_thresholds),
                };
                let matched = rolled.iter().find(|s| match ia.cid_prefix {
                    Some(ref pref) => s
                        .root
                        .conversation_id
                        .to_ascii_lowercase()
                        .starts_with(pref),
                    None => true,
                });
                let Some(sess) = matched else {
                    eprintln!("No matching session found.");
                    return Ok(1);
                };
                let Some(prof) = profiles.iter().find(|p| p.id == sess.root.profile_id) else {
                    eprintln!("Profile '{}' not found.", sess.root.profile_id);
                    return Ok(1);
                };
                let diag = analyze_session_diagnostics(
                    std::path::Path::new(&prof.home_dir),
                    &sess.root.conversation_id,
                    6,
                    None,
                );
                if ia.json {
                    let payload = json!({
                        "session": sess,
                        "diagnostics": diag,
                    });
                    if let Ok(pretty) = serde_json::to_string_pretty(&payload) {
                        println!("{pretty}");
                    }
                } else {
                    render_inspect_to_stdout(sess, &diag, &config.theme);
                }
                Ok(0)
            }
            CliCommand::Legacy(args) => {
                if args.list_profiles {
                    print_profiles_table(&config, &profiles);
                    return Ok(0);
                }

                if args.only_5h {
                    config.filter_mode = "5h".to_string();
                }

                let collector = Arc::new(QuotaCollector::new(profiles, Duration::from_secs(3)));

                if args.status || args.json {
                    let mut snapshots = if args.cached {
                        collector.load_cached()
                    } else {
                        Vec::new()
                    };
                    if snapshots.is_empty() {
                        let (_, full_profiles) = get_active_profiles_fast(None, true)?;
                        let full_collector = QuotaCollector::new(full_profiles, Duration::from_secs(3));
                        snapshots = full_collector.collect_all(true);
                    }

                    if args.json {
                        let recs = compute_recommendations(&snapshots);
                        let payload = json!({
                            "accounts": snapshots,
                            "recommendations": recs,
                        });
                        if let Ok(pretty) = serde_json::to_string_pretty(&payload) {
                            println!("{pretty}");
                        }
                        return Ok(0);
                    }

                    render_snapshot_to_stdout(&snapshots, config.filter_mode == "5h", &config.theme);
                    return Ok(0);
                }

                if let Err(e) = run_live_tui(&collector, config) {
                    eprintln!("TUI error: {}", redact_sensitive_text(&e.to_string(), 240));
                    return Ok(1);
                }
                Ok(0)
            }
        }
    })();

    match result {
        Ok(code) => code,
        Err(sec_err) => {
            eprintln!(
                "[SecurityError] {}",
                redact_sensitive_text(&sec_err.to_string(), 240)
            );
            2
        }
    }
}
