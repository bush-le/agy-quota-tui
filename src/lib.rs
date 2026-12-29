//! `agy-top` (`agy-quota`) — Security-hardened Multi-Account Quota & Local Efficiency Monitor.

#![forbid(unsafe_code)]

pub mod analytics;
pub mod collector;
pub mod models;
pub mod profiles;
pub mod resets;
pub mod security;
pub mod snapshot;
pub mod sqlite_reader;
pub mod telemetry;
pub mod tui;

use std::collections::BTreeMap;
use std::env;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use crate::analytics::{
    compute_overview, filter_sessions, render_inspect_to_stdout, render_sessions_to_stdout,
    render_stats_to_stdout, rollup_sessions_with_thresholds, TimeWindow,
};
use crate::collector::{compute_recommendations, QuotaCollector};
use crate::models::now_epoch_secs;
use crate::profiles::get_active_profiles_fast;
use crate::resets::{correlate_global_resets, filter_resets, GlobalClusterInfo, ResetEvent};
use crate::security::{ensure_non_root, redact_sensitive_text, validate_identifier, SecurityError};
use crate::snapshot::{
    compute_reset_kpis, print_profiles_table, render_resets_to_stdout,
    render_snapshot_with_resets_to_stdout, ResetKpiSummary,
};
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
pub struct ResetsArgs {
    pub window: TimeWindow,
    pub profile: Option<String>,
    pub early: bool,
    pub limit: usize,
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Legacy(CliArgs),
    Stats(StatsArgs),
    Sessions(SessionsArgs),
    Inspect(InspectArgs),
    Resets(ResetsArgs),
    ResetsHelp,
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
        "resets" => {
            let mut window = TimeWindow::D30;
            let mut profile = None;
            let mut early = false;
            let mut limit = 50usize;
            let mut json = false;
            let mut i = 1usize;
            while i < raw_args.len() {
                match raw_args[i].as_str() {
                    "-h" | "--help" => return Ok(CliCommand::ResetsHelp),
                    "--window" | "-w" => {
                        let v = next_flag_value(raw_args, &mut i, "--window")?;
                        window = TimeWindow::parse(&v)
                            .ok_or_else(|| format!("Invalid --window '{v}' (use 24h|7d|30d|all)"))?;
                    }
                    "--profile" => {
                        let v = next_flag_value(raw_args, &mut i, "--profile")?;
                        let trimmed = v.trim();
                        validate_identifier(trimmed, "--profile").map_err(|e| e.to_string())?;
                        profile = Some(trimmed.to_string());
                    }
                    "--early" => early = true,
                    "--limit" | "-n" => {
                        let v = next_flag_value(raw_args, &mut i, "--limit")?;
                        limit = v
                            .parse::<usize>()
                            .ok()
                            .filter(|&n| (1..=1000).contains(&n))
                            .ok_or_else(|| format!("Invalid --limit '{v}' (use 1..=1000)"))?;
                    }
                    "--json" => json = true,
                    unknown => {
                        return Err(format!(
                            "Unknown resets argument: {unknown}\nRun 'agy-top --help' for usage."
                        ))
                    }
                }
                i += 1;
            }
            Ok(CliCommand::Resets(ResetsArgs {
                window,
                profile,
                early,
                limit,
                json,
            }))
        }
        _ => Ok(CliCommand::Legacy(parse_cli_args(raw_args)?)),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_resets_json_payload(
    window: TimeWindow,
    early_only: bool,
    profile_filter: Option<&str>,
    total_profiles: usize,
    summary: ResetKpiSummary,
    total_matching: usize,
    limit: usize,
    events: &[&ResetEvent],
    global_clusters: &BTreeMap<String, GlobalClusterInfo>,
) -> Value {
    let mut items = Vec::with_capacity(events.len());
    for &ev in events {
        if let Ok(mut val) = serde_json::to_value(ev) {
            if let Some(obj) = val.as_object_mut() {
                let cluster_val = match global_clusters.get(&ev.event_id).copied() {
                    Some(info) => serde_json::to_value(info).unwrap_or(Value::Null),
                    None => Value::Null,
                };
                obj.insert("global_cluster".to_string(), cluster_val);
            }
            items.push(val);
        }
    }
    json!({
        "window": window.as_str(),
        "early_only": early_only,
        "profile_filter": profile_filter,
        "total_profiles": total_profiles,
        "total_matching": total_matching,
        "limit": limit,
        "truncated": total_matching > events.len(),
        "summary": summary,
        "events": items,
    })
}

pub fn format_resets_help() -> String {
    format!(
        "agy-top {VERSION} resets — Inspect persisted weekly quota reset history

USAGE:
    agy-top resets [OPTIONS]

OPTIONS:
    -w, --window <SPAN>   Time window: 24h | 7d | 30d | all (default: 30d)
        --profile <ID>    Filter events to a single profile ID
        --early           Show only early resets (excludes scheduled & shift events)
    -n, --limit <N>       Maximum events returned: 1..=1000 (default: 50)
        --json            Emit JSON (summary covers all matches; events truncated to limit)
    -h, --help            Print this help message and exit"
    )
}

pub fn print_resets_help() {
    println!("{}", format_resets_help());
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
    resets      Weekly quota reset history [-w|--window 24h|7d|30d|all (default 30d)] [--profile ID] [--early] [-n|--limit 1..=1000 (default 50)] [--json]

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
    if matches!(cmd, CliCommand::ResetsHelp) {
        print_resets_help();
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
            CliCommand::Stats(_)
            | CliCommand::Sessions(_)
            | CliCommand::Inspect(_)
            | CliCommand::Resets(_) => false,
            CliCommand::Legacy(a) if a.cached && (a.status || a.json) && !a.list_profiles => false,
            _ => true,
        };
        let (mut config, profiles) = get_active_profiles_fast(None, probe_containers)?;

        match cmd {
            CliCommand::Help | CliCommand::ResetsHelp => Ok(0),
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
                                .total_cmp(&a.effective_last_modified_epoch)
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
            CliCommand::Resets(ra) => {
                let store = resets::load_reset_store(None);
                let store_has_any = !store.events.is_empty();
                let now = now_epoch_secs();
                let clusters = correlate_global_resets(&store.events, profiles.len());
                let filtered = filter_resets(
                    &store.events,
                    ra.window,
                    ra.profile.as_deref(),
                    ra.early,
                    now,
                );
                let summary = compute_reset_kpis(&filtered, &clusters);
                let total_matching = filtered.len();
                let mut shown = filtered;
                shown.truncate(ra.limit);
                if ra.json {
                    let payload = build_resets_json_payload(
                        ra.window,
                        ra.early,
                        ra.profile.as_deref(),
                        profiles.len(),
                        summary,
                        total_matching,
                        ra.limit,
                        &shown,
                        &clusters,
                    );
                    if let Ok(pretty) = serde_json::to_string_pretty(&payload) {
                        println!("{pretty}");
                    }
                } else {
                    render_resets_to_stdout(
                        &shown,
                        total_matching,
                        store_has_any,
                        &clusters,
                        &summary,
                        ra.window,
                        ra.profile.as_deref(),
                        ra.early,
                        &config.theme,
                    );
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

                let initial_profiles_len = profiles.len();
                let collector = Arc::new(QuotaCollector::new(profiles, Duration::from_secs(3)));

                if args.status || args.json {
                    let mut snapshots = if args.cached {
                        collector.load_cached()
                    } else {
                        Vec::new()
                    };
                    let (reset_events, active_profiles_len) = if snapshots.is_empty() {
                        let (_, full_profiles) = get_active_profiles_fast(None, true)?;
                        let full_len = full_profiles.len();
                        let full_collector =
                            QuotaCollector::new(full_profiles, Duration::from_secs(3));
                        snapshots = full_collector.collect_all(true);
                        if args.json {
                            (Vec::new(), full_len)
                        } else {
                            (full_collector.load_reset_events(), full_len)
                        }
                    } else if args.json {
                        (Vec::new(), initial_profiles_len)
                    } else {
                        (collector.load_reset_events(), initial_profiles_len)
                    };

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

                    let clusters = correlate_global_resets(&reset_events, active_profiles_len);
                    render_snapshot_with_resets_to_stdout(
                        &snapshots,
                        config.filter_mode == "5h",
                        &config.theme,
                        &reset_events,
                        &clusters,
                    );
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resets::ResetKind;

    fn sv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_resets_defaults_and_flags() {
        match parse_cli_command(&sv(&["resets"])).expect("default resets") {
            CliCommand::Resets(ra) => {
                assert_eq!(ra.window, TimeWindow::D30);
                assert_eq!(ra.profile, None);
                assert!(!ra.early);
                assert_eq!(ra.limit, 50);
                assert!(!ra.json);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        match parse_cli_command(&sv(&[
            "resets", "-w", "24h", "--profile", "work-1", "--early", "-n", "100", "--json",
        ]))
        .expect("short flags")
        {
            CliCommand::Resets(ra) => {
                assert_eq!(ra.window, TimeWindow::H24);
                assert_eq!(ra.profile.as_deref(), Some("work-1"));
                assert!(ra.early);
                assert_eq!(ra.limit, 100);
                assert!(ra.json);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        match parse_cli_command(&sv(&["resets", "--window", "all", "--limit", "1000"]))
            .expect("long flags")
        {
            CliCommand::Resets(ra) => {
                assert_eq!(ra.window, TimeWindow::All);
                assert_eq!(ra.limit, 1000);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        assert_eq!(
            parse_cli_command(&sv(&["resets", "--help"])).expect("long help"),
            CliCommand::ResetsHelp
        );
        assert_eq!(
            parse_cli_command(&sv(&["resets", "-h"])).expect("short help"),
            CliCommand::ResetsHelp
        );
        let help = format_resets_help();
        assert!(help.contains("-w, --window"));
        assert!(help.contains("-n, --limit"));
        assert!(help.contains("default: 30d"));
        assert!(help.contains("default: 50"));
        assert!(help.contains("1..=1000"));
    }

    #[test]
    fn parse_resets_rejects_invalid_args() {
        for bad in [
            &["resets", "--window", "90d"][..],
            &["resets", "--window"][..],
            &["resets", "--limit", "0"][..],
            &["resets", "--limit", "1001"][..],
            &["resets", "--limit", "abc"][..],
            &["resets", "-n"][..],
            &["resets", "--profile", "-bad"][..],
            &["resets", "--profile", "foo/bar"][..],
            &["resets", "--profile"][..],
            &["resets", "--bogus"][..],
        ] {
            assert!(
                parse_cli_command(&sv(bad)).is_err(),
                "expected error for args {bad:?}"
            );
        }
    }

    #[test]
    fn resets_json_payload_structure() {
        let e1 = ResetEvent {
            schema_version: 1,
            event_id: "rst-1".to_string(),
            kind: ResetKind::Early,
            profile_id: "p1".to_string(),
            label: "Work".to_string(),
            group_name: "Gemini 4 Argon".to_string(),
            bucket_id: "bw".to_string(),
            window: "weekly".to_string(),
            prev_fraction: 0.18,
            new_fraction: 0.99,
            prev_reset_epoch: Some(1_760_200_000.0),
            new_reset_epoch: Some(1_760_600_000.0),
            prev_fetched_at_epoch: 1_759_999_700.0,
            detected_at_epoch: 1_760_000_000.0,
        };
        let e2 = ResetEvent {
            schema_version: 1,
            event_id: "rst-2".to_string(),
            kind: ResetKind::Scheduled,
            profile_id: "p2".to_string(),
            label: "Personal".to_string(),
            group_name: "Gemini Models".to_string(),
            bucket_id: "b5".to_string(),
            window: "5h".to_string(),
            prev_fraction: 0.25,
            new_fraction: 1.0,
            prev_reset_epoch: Some(1_759_999_900.0),
            new_reset_epoch: Some(1_760_018_000.0),
            prev_fetched_at_epoch: 1_759_999_600.0,
            detected_at_epoch: 1_759_999_950.0,
        };
        let mut clusters = BTreeMap::new();
        clusters.insert(
            "rst-1".to_string(),
            GlobalClusterInfo {
                distinct_profiles: 2,
                total_profiles: 3,
            },
        );
        let summary = ResetKpiSummary {
            total: 5,
            early: 2,
            scheduled: 2,
            shift: 1,
            global_clusters: 1,
        };
        let shown = [&e1, &e2];
        let payload = build_resets_json_payload(
            TimeWindow::D7,
            false,
            Some("p1"),
            3,
            summary,
            5,
            2,
            &shown,
            &clusters,
        );

        assert_eq!(payload["window"], "7d");
        assert_eq!(payload["early_only"], false);
        assert_eq!(payload["profile_filter"], "p1");
        assert_eq!(payload["total_profiles"], 3);
        assert_eq!(payload["total_matching"], 5);
        assert_eq!(payload["limit"], 2);
        assert_eq!(payload["truncated"], true);
        assert_eq!(payload["summary"]["total"], 5);
        assert_eq!(payload["summary"]["early"], 2);
        assert_eq!(payload["summary"]["scheduled"], 2);
        assert_eq!(payload["summary"]["shift"], 1);
        assert_eq!(payload["summary"]["global_clusters"], 1);
        assert_eq!(payload["events"].as_array().map(Vec::len), Some(2));
        assert_eq!(payload["events"][0]["kind"], "early");
        assert_eq!(payload["events"][0]["global_cluster"]["distinct_profiles"], 2);
        assert_eq!(payload["events"][0]["global_cluster"]["total_profiles"], 3);
        assert_eq!(payload["events"][1]["kind"], "scheduled");
        assert!(payload["events"][1]["global_cluster"].is_null());

        let untruncated = build_resets_json_payload(
            TimeWindow::D7,
            false,
            None,
            3,
            summary,
            2,
            50,
            &shown,
            &clusters,
        );
        assert_eq!(untruncated["total_matching"], 2);
        assert_eq!(untruncated["limit"], 50);
        assert_eq!(untruncated["truncated"], false);
    }
}
