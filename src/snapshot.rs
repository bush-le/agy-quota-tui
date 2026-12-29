//! 24-bit TrueColor terminal snapshot renderer (`agy-top -s`, `agy-top resets`, & `agy-top --list-profiles`).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Local, Utc};
use serde::Serialize;

use crate::analytics::TimeWindow;
use crate::collector::compute_recommendations;
use crate::models::{now_epoch_secs, safe_epoch, safe_fraction, AccountSnapshot, BucketQuota, ProfileSpec};
use crate::profiles::AppConfig;
use crate::resets::{
    count_global_clusters, format_relative_ago, has_recent_early_reset, is_likely_auto_prime,
    GlobalClusterInfo, ResetEvent, ResetKind,
};
use crate::security::anonymize_home_path;

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";

const BOX_WIDTH: usize = 93;
const EARLY_CARD_MAX_AGE_SECS: f64 = 24.0 * 3600.0;
const BUCKET_CUE_MAX_AGE_SECS: f64 = 48.0 * 3600.0;
const GAP_WARN_SECS: f64 = 900.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ResetKpiSummary {
    pub total: usize,
    pub early: usize,
    pub scheduled: usize,
    pub shift: usize,
    pub global_clusters: usize,
}

fn ansi_color(c: ratatui::style::Color) -> String {
    match c {
        ratatui::style::Color::Rgb(r, g, b) => format!("\x1b[38;2;{r};{g};{b}m"),
        _ => "\x1b[39m".to_string(),
    }
}

pub struct AnsiPalette {
    pub blue: String,
    pub cyan: String,
    pub green: String,
    pub lime: String,
    pub amber: String,
    pub red: String,
    pub purple: String,
    pub text: String,
    pub muted: String,
    pub bar_bg: String,
}

impl AnsiPalette {
    pub fn for_theme(name: &str) -> Self {
        let pal = crate::tui::palette_for_theme(name);
        Self {
            blue: ansi_color(pal.accent),
            cyan: ansi_color(pal.cyan),
            green: ansi_color(pal.ok),
            lime: ansi_color(pal.best),
            amber: ansi_color(pal.warn),
            red: ansi_color(pal.crit),
            purple: ansi_color(pal.purple),
            text: ansi_color(pal.fg),
            muted: ansi_color(pal.muted),
            bar_bg: ansi_color(pal.bar_empty),
        }
    }
}

fn color_for_fraction(frac: f64, pal: &AnsiPalette) -> &str {
    let clamped = safe_fraction(frac);
    if clamped < 0.25 {
        &pal.red
    } else if clamped < 0.60 {
        &pal.amber
    } else {
        &pal.green
    }
}

fn render_bar(frac: f64, width: usize, pal: &AnsiPalette) -> String {
    let clamped = safe_fraction(frac);
    let filled = ((clamped * width as f64).round() as usize).min(width);
    let empty = width.saturating_sub(filled);
    let color = color_for_fraction(clamped, pal);
    let bar_bg = &pal.bar_bg;
    format!(
        "{BOLD}{color}{}{RESET}{DIM}{bar_bg}{}{RESET}",
        "━".repeat(filled),
        "╌".repeat(empty)
    )
}

fn format_bucket_reset_ansi(
    bucket: &BucketQuota,
    now_epoch: f64,
    pal: &AnsiPalette,
    show_local: bool,
) -> String {
    let lime = &pal.lime;
    let cyan = &pal.cyan;
    let muted = &pal.muted;
    if bucket.window == "5h" && bucket.is_full() {
        return format!("{DIM}{lime}Ready (5h){RESET}");
    }
    let cd = bucket.format_countdown(now_epoch, false);
    if !show_local {
        return format!("{cyan}Reset: {cd}{RESET}");
    }
    let local = bucket.format_local_reset();
    if local.is_empty() {
        format!("{cyan}Reset: {cd}{RESET}")
    } else {
        format!("{cyan}Reset: {cd}{RESET} {DIM}{muted}({local}){RESET}")
    }
}

fn pad_right(s: &str, width: usize) -> String {
    let count = s.chars().count();
    if count >= width {
        s.chars().take(width).collect()
    } else {
        format!("{s}{}", " ".repeat(width - count))
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else if max_chars == 1 {
        "…".to_string()
    } else {
        let mut out: String = s.chars().take(max_chars - 1).collect();
        out.push('…');
        out
    }
}

fn fit_col(s: &str, width: usize) -> String {
    let truncated = truncate_chars(s, width);
    let count = truncated.chars().count();
    if count >= width {
        truncated
    } else {
        format!("{truncated}{}", " ".repeat(width - count))
    }
}

fn profile_early_badge(
    events: &[ResetEvent],
    profile_id: &str,
    global_clusters: &BTreeMap<String, GlobalClusterInfo>,
    now_epoch: f64,
) -> Option<bool> {
    has_recent_early_reset(events, profile_id, EARLY_CARD_MAX_AGE_SECS, now_epoch)?;
    let is_global = events.iter().any(|e| {
        e.kind == ResetKind::Early
            && e.profile_id == profile_id
            && (now_epoch - e.detected_at_epoch) <= EARLY_CARD_MAX_AGE_SECS
            && global_clusters.contains_key(&e.event_id)
    });
    Some(is_global)
}

fn latest_early_bucket_reset<'a>(
    events: &'a [ResetEvent],
    profile_id: &str,
    group_name: &str,
    bucket_id: &str,
    max_age_secs: f64,
    now_epoch: f64,
) -> Option<&'a ResetEvent> {
    events
        .iter()
        .filter(|e| {
            e.kind == ResetKind::Early
                && e.profile_id == profile_id
                && e.group_name == group_name
                && e.bucket_id == bucket_id
                && (now_epoch - e.detected_at_epoch) <= max_age_secs
        })
        .max_by(|a, b| {
            a.detected_at_epoch
                .total_cmp(&b.detected_at_epoch)
                .then_with(|| a.event_id.cmp(&b.event_id))
        })
}

fn format_bucket_reset_cue_ansi(
    events: &[ResetEvent],
    global_clusters: &BTreeMap<String, GlobalClusterInfo>,
    profile_id: &str,
    group_name: &str,
    bucket_id: &str,
    now_epoch: f64,
    pal: &AnsiPalette,
) -> String {
    let Some(ev) = latest_early_bucket_reset(
        events,
        profile_id,
        group_name,
        bucket_id,
        BUCKET_CUE_MAX_AGE_SECS,
        now_epoch,
    ) else {
        return String::new();
    };
    let ago = format_relative_ago(ev.detected_at_epoch, now_epoch);
    if global_clusters.contains_key(&ev.event_id) {
        format!(" {BOLD}{}· Reset {ago} ago (GLOBAL){RESET}", pal.blue)
    } else {
        format!(" {BOLD}{}· Reset {ago} ago (EARLY){RESET}", pal.purple)
    }
}

fn format_compact_span(abs_secs: f64) -> String {
    let total = abs_secs.max(0.0) as i64;
    if total < 60 {
        "<1m".to_string()
    } else if total < 3_600 {
        format!("{}m", total / 60)
    } else if total < 86_400 {
        let h = total / 3_600;
        let m = (total % 3_600) / 60;
        if m == 0 {
            format!("{h}h")
        } else {
            format!("{h}h{m:02}m")
        }
    } else {
        let d = total / 86_400;
        let h = (total % 86_400) / 3_600;
        if h == 0 {
            format!("{d}d")
        } else {
            format!("{d}d{h:02}h")
        }
    }
}

fn format_detected_local(epoch: f64) -> String {
    let Some(ep) = safe_epoch(Some(epoch)).filter(|&t| t > 0.0) else {
        return "—".to_string();
    };
    let Some(dt_utc) = DateTime::<Utc>::from_timestamp(ep.trunc() as i64, 0) else {
        return "—".to_string();
    };
    dt_utc
        .with_timezone(&Local)
        .format("%m-%d %H:%M")
        .to_string()
}

fn format_gap_duration(prev_epoch: f64, detected_epoch: f64) -> (String, bool) {
    let gap = (detected_epoch - prev_epoch).max(0.0);
    let is_long = gap > GAP_WARN_SECS;
    (format_compact_span(gap), is_long)
}

fn format_short_bucket(group_name: &str, window: &str) -> String {
    let lower = group_name.trim().to_ascii_lowercase();
    let base = if lower.contains("argon") {
        "Gemini 4 Arg".to_string()
    } else if lower.contains("gemini") {
        "Gemini".to_string()
    } else if lower.contains("claude") || lower.contains("gpt") {
        "Claude & GPT".to_string()
    } else {
        truncate_chars(group_name.trim(), 13)
    };
    let win_trimmed = window.trim();
    let tag = if win_trimmed.is_empty() {
        String::new()
    } else if win_trimmed.eq_ignore_ascii_case("5h") {
        "(5h)".to_string()
    } else if win_trimmed.eq_ignore_ascii_case("weekly") {
        "(wk)".to_string()
    } else {
        format!("({})", truncate_chars(win_trimmed, 4))
    };
    let combined = if tag.is_empty() {
        base
    } else {
        format!("{base} {tag}")
    };
    truncate_chars(&combined, 17)
}

fn format_kind_label(
    ev: &ResetEvent,
    global: Option<GlobalClusterInfo>,
    pal: &AnsiPalette,
) -> (String, String) {
    match ev.kind {
        ResetKind::Early => match global {
            Some(info) => (
                format!("GLOBAL {}/{}", info.distinct_profiles, info.total_profiles),
                format!("{BOLD}{}", pal.blue),
            ),
            None => ("EARLY".to_string(), format!("{BOLD}{}", pal.purple)),
        },
        ResetKind::Scheduled => {
            if ev.window.eq_ignore_ascii_case("weekly") {
                ("SCHED (wk)".to_string(), pal.green.clone())
            } else {
                ("SCHED (5h)".to_string(), pal.muted.clone())
            }
        }
        ResetKind::Shift => ("SHIFT".to_string(), pal.muted.clone()),
    }
}

fn format_delta_note(ev: &ResetEvent) -> String {
    match ev.kind {
        ResetKind::Early => {
            let mut note = match ev.prev_reset_epoch {
                Some(prev_rep) => {
                    format!(
                        "{} early",
                        format_compact_span((prev_rep - ev.detected_at_epoch).max(0.0))
                    )
                }
                None => "early".to_string(),
            };
            if is_likely_auto_prime(ev) {
                let pct = (safe_fraction(ev.new_fraction) * 100.0).round() as u8;
                note.push_str(&format!(" · ~{pct}%"));
            }
            note
        }
        ResetKind::Scheduled => match ev.prev_reset_epoch {
            Some(prev_rep) => format!("sched {}", format_detected_local(prev_rep)),
            None => "scheduled".to_string(),
        },
        ResetKind::Shift => match (ev.prev_reset_epoch, ev.new_reset_epoch) {
            (Some(prev_rep), Some(new_rep)) => {
                let diff = new_rep - prev_rep;
                let sign = if diff >= 0.0 { "+" } else { "-" };
                format!("{sign}{} shift", format_compact_span(diff.abs()))
            }
            _ => "schedule shift".to_string(),
        },
    }
}

fn format_header_border(title: &str) -> String {
    let max_title = BOX_WIDTH.saturating_sub(5);
    let safe_title = truncate_chars(title, max_title);
    let prefix = format!("╭─ {safe_title} ");
    let dash_count = BOX_WIDTH.saturating_sub(prefix.chars().count() + 1);
    format!("{prefix}{}╮", "─".repeat(dash_count))
}

fn format_footer_border() -> String {
    format!("╰{}╯", "─".repeat(BOX_WIDTH.saturating_sub(2)))
}

/// Compute KPI totals over the provided (typically full filtered, pre-limit) slice of reset events.
pub fn compute_reset_kpis(
    events: &[&ResetEvent],
    global_clusters: &BTreeMap<String, GlobalClusterInfo>,
) -> ResetKpiSummary {
    let mut early = 0usize;
    let mut scheduled = 0usize;
    let mut shift = 0usize;

    for &ev in events {
        match ev.kind {
            ResetKind::Early => early += 1,
            ResetKind::Scheduled => scheduled += 1,
            ResetKind::Shift => shift += 1,
        }
    }

    ResetKpiSummary {
        total: events.len(),
        early,
        scheduled,
        shift,
        global_clusters: count_global_clusters(events, global_clusters),
    }
}

fn format_snapshot_lines(
    snapshots: &[AccountSnapshot],
    only_5h: bool,
    theme: &str,
    reset_events: &[ResetEvent],
    global_clusters: &BTreeMap<String, GlobalClusterInfo>,
    now_epoch: f64,
    now_str: &str,
) -> Vec<String> {
    let pal = AnsiPalette::for_theme(theme);
    let recs = compute_recommendations(snapshots);
    let top_ids: BTreeSet<&str> = recs.iter().map(|r| r.profile_id.as_str()).collect();

    let blue = &pal.blue;
    let amber = &pal.amber;
    let muted = &pal.muted;
    let text = &pal.text;
    let green = &pal.green;
    let red = &pal.red;
    let lime = &pal.lime;
    let purple = &pal.purple;

    let mut lines = Vec::new();
    lines.push(format!(
        "{BOLD}{blue}╭─  AGY MULTI-ACCOUNT QUOTA MONITOR · {now_str}  ────────────────────────────────────────────╮{RESET}"
    ));

    let mut best_line = format!("{BOLD}{blue}│{RESET} {BOLD}{amber}BEST ACCOUNT  >  {RESET}");
    if recs.is_empty() {
        best_line.push_str(&format!("{DIM}{muted}No account data available{RESET}"));
    } else {
        for (idx, rec) in recs.iter().enumerate() {
            if idx > 0 {
                best_line.push_str(&format!("   {DIM}{muted}│{RESET}   "));
            }
            best_line.push_str(&format!(
                "{text}{}: {RESET}{BOLD}{green}{}{RESET} {muted}({}){RESET}",
                rec.family, rec.command_hint, rec.reason
            ));
        }
    }
    lines.push(best_line);
    lines.push(format!("{BOLD}{blue}{}{RESET}", format_footer_border()));

    for (i, snap) in snapshots.iter().enumerate() {
        let idx = i + 1;
        let is_top = top_ids.contains(snap.profile_id.as_str());
        let (badge, border_col) = if !snap.ok {
            (format!("{BOLD}{red}[ERR]{RESET}"), red)
        } else if is_top && snap.health_state() == "ok" {
            (format!("{BOLD}{lime}[BEST]{RESET}"), green)
        } else if snap.health_state() == "crit" {
            (format!("{BOLD}{red}[LOW]{RESET}"), red)
        } else if snap.health_state() == "warn" {
            (format!("{BOLD}{amber}[WARN]{RESET}"), amber)
        } else {
            (format!("{BOLD}{green}[OK]{RESET}"), blue)
        };

        let early_badge = if snap.ok {
            match profile_early_badge(reset_events, &snap.profile_id, global_clusters, now_epoch) {
                Some(true) => format!(" {BOLD}{blue}[GLOBAL]{RESET}"),
                Some(false) => format!(" {BOLD}{purple}[EARLY]{RESET}"),
                None => String::new(),
            }
        } else {
            String::new()
        };

        lines.push(format!(
            "{border_col}╭─{RESET} {BOLD}{text}[{idx}] {}{RESET} {badge}{early_badge} {DIM}{muted}(cmd: {}){RESET}",
            snap.label, snap.command_hint
        ));

        if !snap.ok {
            let err_msg = if snap.error.is_empty() {
                "Not logged in or connection error."
            } else {
                &snap.error
            };
            lines.push(format!(
                "{border_col}│{RESET}   {BOLD}{red}[ERROR] Failed to fetch quota:{RESET} {text}{err_msg}{RESET}"
            ));
            lines.push(format!("{border_col}{}{RESET}", format_footer_border()));
            continue;
        }

        let buckets_5h: Vec<(String, &str, &BucketQuota)> = snap
            .groups
            .iter()
            .flat_map(|g| {
                let g_short = g.short_name();
                g.buckets
                    .iter()
                    .filter(|b| b.window == "5h")
                    .map(move |b| (g_short.clone(), g.name.as_str(), b))
            })
            .collect();
        if !buckets_5h.is_empty() {
            lines.push(format!("{border_col}│{RESET} {BOLD}{blue}5-HOUR LIMIT{RESET}"));
            for (g_short, g_name, b) in &buckets_5h {
                let label_col = pad_right(g_short, 22);
                let bar = render_bar(b.remaining_fraction, 10, &pal);
                let pct_col = color_for_fraction(b.remaining_fraction, &pal);
                let pct = b.remaining_pct();
                let cue = format_bucket_reset_cue_ansi(
                    reset_events,
                    global_clusters,
                    &snap.profile_id,
                    g_name,
                    &b.id,
                    now_epoch,
                    &pal,
                );
                let rst = format_bucket_reset_ansi(b, now_epoch, &pal, cue.is_empty());
                lines.push(format!(
                    "{border_col}│{RESET}   {text}{label_col}{RESET} {bar} {BOLD}{pct_col}{pct:3}%{RESET}  {rst}{cue}"
                ));
            }
        }

        if !only_5h {
            let buckets_wk: Vec<(String, &str, &BucketQuota)> = snap
                .groups
                .iter()
                .flat_map(|g| {
                    let g_short = g.short_name();
                    g.buckets
                        .iter()
                        .filter(|b| b.window != "5h")
                        .map(move |b| (g_short.clone(), g.name.as_str(), b))
                })
                .collect();
            if !buckets_wk.is_empty() {
                lines.push(format!(
                    "{border_col}│{RESET} {BOLD}{purple}WEEKLY LIMIT{RESET}"
                ));
                for (g_short, g_name, b) in &buckets_wk {
                    let label_col = pad_right(g_short, 22);
                    let bar = render_bar(b.remaining_fraction, 10, &pal);
                    let pct_col = color_for_fraction(b.remaining_fraction, &pal);
                    let pct = b.remaining_pct();
                    let cue = format_bucket_reset_cue_ansi(
                        reset_events,
                        global_clusters,
                        &snap.profile_id,
                        g_name,
                        &b.id,
                        now_epoch,
                        &pal,
                    );
                    let rst = format_bucket_reset_ansi(b, now_epoch, &pal, cue.is_empty());
                    lines.push(format!(
                        "{border_col}│{RESET}   {text}{label_col}{RESET} {bar} {BOLD}{pct_col}{pct:3}%{RESET}  {rst}{cue}"
                    ));
                }
            }
        }

        lines.push(format!("{border_col}{}{RESET}", format_footer_border()));
    }

    lines
}

pub fn render_snapshot_to_stdout(snapshots: &[AccountSnapshot], only_5h: bool, theme: &str) {
    let empty_clusters = BTreeMap::new();
    render_snapshot_with_resets_to_stdout(snapshots, only_5h, theme, &[], &empty_clusters);
}

pub fn render_snapshot_with_resets_to_stdout(
    snapshots: &[AccountSnapshot],
    only_5h: bool,
    theme: &str,
    reset_events: &[ResetEvent],
    global_clusters: &BTreeMap<String, GlobalClusterInfo>,
) {
    let now_epoch = now_epoch_secs();
    let now_str = Local::now().format("%H:%M:%S").to_string();
    for line in format_snapshot_lines(
        snapshots,
        only_5h,
        theme,
        reset_events,
        global_clusters,
        now_epoch,
        &now_str,
    ) {
        println!("{line}");
    }
}

#[allow(clippy::too_many_arguments)]
fn format_resets_lines(
    events: &[&ResetEvent],
    total_matching: usize,
    store_has_any: bool,
    global_clusters: &BTreeMap<String, GlobalClusterInfo>,
    summary: &ResetKpiSummary,
    window: TimeWindow,
    profile_filter: Option<&str>,
    early_only: bool,
    theme: &str,
) -> Vec<String> {
    let pal = AnsiPalette::for_theme(theme);
    let blue = &pal.blue;
    let cyan = &pal.cyan;
    let green = &pal.green;
    let amber = &pal.amber;
    let purple = &pal.purple;
    let text = &pal.text;
    let muted = &pal.muted;

    let mut suffix_parts = Vec::new();
    if let Some(pf) = profile_filter.map(str::trim).filter(|s| !s.is_empty()) {
        suffix_parts.push(format!("profile: {pf}"));
    }
    if early_only {
        suffix_parts.push("early only".to_string());
    }
    let filter_suffix = if suffix_parts.is_empty() {
        String::new()
    } else {
        format!(" · {}", suffix_parts.join(" · "))
    };
    let count_label = if total_matching > events.len() {
        format!("{}/{} events", events.len(), total_matching)
    } else if total_matching == 1 {
        "1 event".to_string()
    } else {
        format!("{total_matching} events")
    };
    let title = format!(
        "AGY QUOTA RESET HISTORY ({count_label} · window: {}{filter_suffix})",
        window.as_str()
    );

    let mut lines = Vec::new();
    lines.push(format!("{BOLD}{blue}{}{RESET}", format_header_border(&title)));
    lines.push(format!(
        "{BOLD}{blue}│{RESET} {muted}Total:{RESET} {text}{}{RESET}   {muted}Early:{RESET} {BOLD}{purple}{}{RESET}   {muted}Scheduled:{RESET} {green}{}{RESET}   {muted}Shift:{RESET} {muted}{}{RESET}   {muted}Global:{RESET} {BOLD}{blue}{}{RESET}",
        summary.total, summary.early, summary.scheduled, summary.shift, summary.global_clusters
    ));

    if events.is_empty() {
        if store_has_any {
            lines.push(format!(
                "{BOLD}{blue}│{RESET}   {DIM}{muted}No resets match current filter — widen -w or drop filters.{RESET}"
            ));
        } else {
            lines.push(format!(
                "{BOLD}{blue}│{RESET}   {DIM}{muted}No weekly quota resets recorded yet — baseline seeded.{RESET}"
            ));
            lines.push(format!(
                "{BOLD}{blue}│{RESET}   {DIM}{muted}Resets appear here after the next weekly recovery or cycle shift.{RESET}"
            ));
        }
        lines.push(format!("{BOLD}{blue}{}{RESET}", format_footer_border()));
        return lines;
    }

    lines.push(format!(
        "{BOLD}{blue}│{RESET} {BOLD}{cyan}{} {} {} {} {} {} Note{RESET}",
        pad_right("Detected", 11),
        pad_right("Gap", 6),
        pad_right("Kind", 12),
        pad_right("Prof", 7),
        pad_right("Bucket", 17),
        pad_right("Prev→New", 10),
    ));

    let mut has_long_gap = false;
    for &ev in events {
        let detected = pad_right(&format_detected_local(ev.detected_at_epoch), 11);
        let (gap_raw, is_long) = format_gap_duration(ev.prev_fetched_at_epoch, ev.detected_at_epoch);
        if is_long {
            has_long_gap = true;
        }
        let gap_col = fit_col(&gap_raw, 6);
        let gap_ansi = if is_long { amber } else { muted };
        let (kind_raw, kind_ansi) =
            format_kind_label(ev, global_clusters.get(&ev.event_id).copied(), &pal);
        let kind_col = fit_col(&kind_raw, 12);
        let prof_col = fit_col(&ev.profile_id, 7);
        let bucket_col = fit_col(&format_short_bucket(&ev.group_name, &ev.window), 17);
        let prev_pct = (safe_fraction(ev.prev_fraction) * 100.0).round() as u8;
        let new_pct = (safe_fraction(ev.new_fraction) * 100.0).round() as u8;
        let change_col = pad_right(&format!("{prev_pct}%→{new_pct}%"), 10);
        let note_col = truncate_chars(&format_delta_note(ev), 20);

        lines.push(format!(
            "{BOLD}{blue}│{RESET} {muted}{detected}{RESET} {gap_ansi}{gap_col}{RESET} {kind_ansi}{kind_col}{RESET} {text}{prof_col}{RESET} {text}{bucket_col}{RESET} {text}{change_col}{RESET} {muted}{note_col}{RESET}"
        ));
    }

    lines.push(format!("{BOLD}{blue}{}{RESET}", format_footer_border()));
    if total_matching > events.len() {
        lines.push(format!(
            "{DIM}{muted}Showing {} of {} matching events (use --limit N to see more).{RESET}",
            events.len(),
            total_matching
        ));
    }
    if has_long_gap {
        lines.push(format!(
            "{DIM}{muted}Gap >15m = offline/sleep window (reset occurred between prev and detected poll).{RESET}"
        ));
    }

    lines
}

#[allow(clippy::too_many_arguments)]
pub fn render_resets_to_stdout(
    events: &[&ResetEvent],
    total_matching: usize,
    store_has_any: bool,
    global_clusters: &BTreeMap<String, GlobalClusterInfo>,
    summary: &ResetKpiSummary,
    window: TimeWindow,
    profile_filter: Option<&str>,
    early_only: bool,
    theme: &str,
) {
    for line in format_resets_lines(
        events,
        total_matching,
        store_has_any,
        global_clusters,
        summary,
        window,
        profile_filter,
        early_only,
        theme,
    ) {
        println!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{BucketQuota, GroupQuota};
    use crate::resets::correlate_global_resets;

    fn strip_ansi(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\x1b' && chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
                continue;
            }
            out.push(ch);
        }
        out
    }

    fn make_snapshot(profile_id: &str, ok: bool) -> AccountSnapshot {
        AccountSnapshot {
            profile_id: profile_id.to_string(),
            label: profile_id.to_string(),
            command_hint: format!("agy-{profile_id}"),
            mode: "host".to_string(),
            ok,
            fetched_at_epoch: 1_760_000_000.0,
            groups: vec![GroupQuota {
                name: "Gemini Models".to_string(),
                buckets: vec![
                    BucketQuota {
                        id: "b5".to_string(),
                        name: "5h".to_string(),
                        window: "5h".to_string(),
                        remaining_fraction: 1.0,
                        reset_time_iso: String::new(),
                        reset_epoch: Some(1_760_018_000.0),
                    },
                    BucketQuota {
                        id: "bw".to_string(),
                        name: "weekly".to_string(),
                        window: "weekly".to_string(),
                        remaining_fraction: 0.99,
                        reset_time_iso: String::new(),
                        reset_epoch: Some(1_760_500_000.0),
                    },
                ],
            }],
            error: if ok {
                String::new()
            } else {
                "Offline".to_string()
            },
            recent_sessions: Vec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_event(
        id: &str,
        kind: ResetKind,
        profile_id: &str,
        group_name: &str,
        bucket_id: &str,
        window: &str,
        prev_frac: f64,
        new_frac: f64,
        prev_reset: Option<f64>,
        new_reset: Option<f64>,
        prev_fetched: f64,
        detected: f64,
    ) -> ResetEvent {
        ResetEvent {
            schema_version: 1,
            event_id: id.to_string(),
            kind,
            profile_id: profile_id.to_string(),
            label: profile_id.to_string(),
            group_name: group_name.to_string(),
            bucket_id: bucket_id.to_string(),
            window: window.to_string(),
            prev_fraction: prev_frac,
            new_fraction: new_frac,
            prev_reset_epoch: prev_reset,
            new_reset_epoch: new_reset,
            prev_fetched_at_epoch: prev_fetched,
            detected_at_epoch: detected,
        }
    }

    #[test]
    fn snapshot_badges_early_global_and_ignores_shift_or_offline() {
        let now = 1_760_000_000.0;
        let pal = AnsiPalette::for_theme("tokyo-night");
        let snaps = vec![
            make_snapshot("p1", true),
            make_snapshot("p2", true),
            make_snapshot("p3", true),
            make_snapshot("p4", false),
        ];
        let events = vec![
            // p1 and p2 form a GLOBAL cluster within 30m
            make_event(
                "e1",
                ResetKind::Early,
                "p1",
                "Gemini Models",
                "bw",
                "weekly",
                0.2,
                0.99,
                Some(now + 200_000.0),
                Some(now + 600_000.0),
                now - 3_800.0,
                now - 3_600.0,
            ),
            make_event(
                "e2",
                ResetKind::Early,
                "p2",
                "Gemini Models",
                "bw",
                "weekly",
                0.3,
                0.99,
                Some(now + 200_000.0),
                Some(now + 600_000.0),
                now - 3_500.0,
                now - 3_300.0,
            ),
            // p3 has only a Shift and an old (>24h) Early reset on a different bucket
            make_event(
                "e3",
                ResetKind::Shift,
                "p3",
                "Gemini Models",
                "bw",
                "weekly",
                0.5,
                0.5,
                Some(now + 10_000.0),
                Some(now + 20_000.0),
                now - 1_000.0,
                now - 900.0,
            ),
            make_event(
                "e4",
                ResetKind::Early,
                "p3",
                "Gemini Models",
                "b5",
                "5h",
                0.2,
                1.0,
                Some(now + 5_000.0),
                Some(now + 18_000.0),
                now - 30.0 * 3600.0,
                now - 29.0 * 3600.0,
            ),
            // p4 is offline so must not show [EARLY]
            make_event(
                "e5",
                ResetKind::Early,
                "p4",
                "Gemini Models",
                "b5",
                "5h",
                0.1,
                1.0,
                Some(now + 5_000.0),
                Some(now + 18_000.0),
                now - 1_000.0,
                now - 900.0,
            ),
        ];
        let clusters = correlate_global_resets(&events, 3);
        let lines = format_snapshot_lines(&snaps, false, "tokyo-night", &events, &clusters, now, "12:00:00");
        let joined = lines.join("\n");
        let plain = strip_ansi(&joined);

        assert!(plain.contains("[1] p1 [BEST] [GLOBAL]") || plain.contains("[1] p1 [OK] [GLOBAL]"));
        assert!(!plain.contains("[GLOBAL] [EARLY]"));
        assert!(joined.contains(&format!("{BOLD}{}[GLOBAL]{RESET}", pal.blue)));
        assert!(!plain.contains("[3] p3 [OK] [EARLY]"));
        assert!(!plain.contains("[3] p3 [BEST] [EARLY]"));
        assert!(plain.contains("[4] p4 [ERR] (cmd: agy-p4)"));
        // p3's 29h-old Early reset still gets a 48h inline bucket cue (formatted as 1d by format_relative_ago)
        assert!(plain.contains("Ready (5h) · Reset 1d ago (EARLY)"));
        // Blue on p1 GLOBAL cue and purple on p3 EARLY cue
        assert!(joined.contains(&format!("{BOLD}{}· Reset 1h ago (GLOBAL){RESET}", pal.blue)));
        assert!(joined.contains(&format!("{BOLD}{}· Reset 1d ago (EARLY){RESET}", pal.purple)));
    }

    #[test]
    fn newer_shift_does_not_mask_48h_early_bucket_cue() {
        let now = 1_760_000_000.0;
        let pal = AnsiPalette::for_theme("tokyo-night");
        let snaps = vec![make_snapshot("work", true)];
        let events = vec![
            make_event(
                "e-early",
                ResetKind::Early,
                "work",
                "Gemini Models",
                "b5",
                "5h",
                0.2,
                1.0,
                Some(now + 10_000.0),
                Some(now + 18_000.0),
                now - 7_500.0,
                now - 7_200.0,
            ),
            make_event(
                "e-shift",
                ResetKind::Shift,
                "work",
                "Gemini Models",
                "b5",
                "5h",
                1.0,
                1.0,
                Some(now + 18_000.0),
                Some(now + 22_000.0),
                now - 900.0,
                now - 600.0,
            ),
        ];
        let clusters = BTreeMap::new();
        let lines = format_snapshot_lines(&snaps, true, "tokyo-night", &events, &clusters, now, "12:00:00");
        let joined = lines.join("\n");
        let plain = strip_ansi(&joined);

        assert!(plain.contains("[EARLY]"));
        assert!(plain.contains("Ready (5h) · Reset 2h ago (EARLY)"));
        assert!(joined.contains(&format!("{BOLD}{}[EARLY]{RESET}", pal.purple)));
        assert!(joined.contains(&format!("{BOLD}{}· Reset 2h ago (EARLY){RESET}", pal.purple)));
    }

    #[test]
    fn resets_empty_state_and_box_width() {
        let clusters = BTreeMap::new();
        let summary = compute_reset_kpis(&[], &clusters);
        let store_empty = format_resets_lines(
            &[],
            0,
            false,
            &clusters,
            &summary,
            TimeWindow::D30,
            None,
            false,
            "tokyo-night",
        );
        let plain_lines: Vec<String> = store_empty.iter().map(|l| strip_ansi(l)).collect();
        assert_eq!(plain_lines[0].chars().count(), BOX_WIDTH);
        assert_eq!(plain_lines[plain_lines.len() - 1].chars().count(), BOX_WIDTH);
        assert!(plain_lines.iter().any(|l| {
            l.contains("No weekly quota resets recorded yet — baseline seeded.")
        }));
        assert!(plain_lines.iter().any(|l| {
            l.contains("Resets appear here after the next weekly recovery or cycle shift.")
        }));
        for line in &plain_lines {
            assert!(
                line.chars().count() <= BOX_WIDTH,
                "empty-state line exceeded {BOX_WIDTH} chars ({}): {line}",
                line.chars().count()
            );
        }
        assert!(!plain_lines.iter().any(|l| l.contains("Gap >15m")));

        let filtered_empty = format_resets_lines(
            &[],
            0,
            true,
            &clusters,
            &summary,
            TimeWindow::H24,
            Some("work"),
            true,
            "tokyo-night",
        );
        let filtered_plain: Vec<String> = filtered_empty.iter().map(|l| strip_ansi(l)).collect();
        assert!(filtered_plain
            .iter()
            .any(|l| l.contains("No resets match current filter — widen -w or drop filters.")));
        assert!(!filtered_plain.iter().any(|l| l.contains("baseline seeded")));
    }

    #[test]
    fn snapshot_weekly_cue_drops_local_and_fits_93_cols() {
        let now = 1_760_000_000.0;
        let snaps = vec![AccountSnapshot {
            profile_id: "p1".to_string(),
            label: "Work".to_string(),
            command_hint: "agy-work".to_string(),
            mode: "host".to_string(),
            ok: true,
            fetched_at_epoch: now,
            groups: vec![GroupQuota {
                name: "Gemini 4 Argon".to_string(),
                buckets: vec![BucketQuota {
                    id: "bw".to_string(),
                    name: "weekly".to_string(),
                    window: "weekly".to_string(),
                    remaining_fraction: 1.0,
                    reset_time_iso: String::new(),
                    reset_epoch: Some(now + 6.0 * 86_400.0 + 23.0 * 3600.0 + 59.0 * 60.0 + 30.0),
                }],
            }],
            error: String::new(),
            recent_sessions: Vec::new(),
        }];
        let events = vec![
            make_event(
                "g1",
                ResetKind::Early,
                "p1",
                "Gemini 4 Argon",
                "bw",
                "weekly",
                0.1,
                1.0,
                Some(now + 200_000.0),
                Some(now + 600_000.0),
                now - 23.0 * 3600.0 - 60.0,
                now - 23.0 * 3600.0,
            ),
            make_event(
                "g2",
                ResetKind::Early,
                "p2",
                "Gemini 4 Argon",
                "bw",
                "weekly",
                0.2,
                1.0,
                Some(now + 200_000.0),
                Some(now + 600_000.0),
                now - 23.0 * 3600.0 - 30.0,
                now - 23.0 * 3600.0 + 10.0,
            ),
        ];
        let clusters = correlate_global_resets(&events, 3);
        let lines =
            format_snapshot_lines(&snaps, false, "tokyo-night", &events, &clusters, now, "12:00:00");
        let plain: Vec<String> = lines.iter().map(|l| strip_ansi(l)).collect();
        let wk_line = plain
            .iter()
            .find(|l| l.contains("Gemini 4 Argon") && l.contains("(GLOBAL)"))
            .expect("weekly cue line");
        assert!(wk_line.contains("Reset: 6d 23h 59m · Reset 23h ago (GLOBAL)"));
        assert!(!wk_line.contains(") · Reset"));
        assert!(
            wk_line.chars().count() <= BOX_WIDTH,
            "weekly cue line exceeded {BOX_WIDTH} chars ({}): {wk_line}",
            wk_line.chars().count()
        );
    }

    #[test]
    fn resets_table_colors_legend_and_truncation() {
        let now = 1_760_000_000.0;
        let pal = AnsiPalette::for_theme("tokyo-night");
        let e_g1 = make_event(
            "g1",
            ResetKind::Early,
            "very-long-profile-name",
            "Gemini 4 Argon",
            "bw",
            "weekly",
            0.18,
            0.99,
            Some(now + 3.0 * 86_400.0 + 4.0 * 3600.0),
            Some(now + 7.0 * 86_400.0),
            now - 300.0,
            now,
        );
        let e_g2 = make_event(
            "g2",
            ResetKind::Early,
            "p2",
            "Gemini 4 Argon",
            "bw",
            "weekly",
            0.22,
            0.99,
            Some(now + 2.0 * 86_400.0),
            Some(now + 7.0 * 86_400.0),
            now - 120.0,
            now + 60.0,
        );
        let e_early = make_event(
            "e1",
            ResetKind::Early,
            "p3",
            "Claude & GPT",
            "bw",
            "weekly",
            0.10,
            1.0,
            Some(now - 10_000.0 + 86_400.0),
            Some(now + 600_000.0),
            now - 30_000.0, // >15m gap (5h+)
            now - 10_000.0,
        );
        let e_sched_wk = make_event(
            "sw",
            ResetKind::Scheduled,
            "p1",
            "Gemini Models",
            "bw",
            "weekly",
            0.12,
            1.0,
            Some(now - 20_000.0),
            Some(now + 600_000.0),
            now - 20_100.0,
            now - 19_900.0,
        );
        let e_sched_5h = make_event(
            "s5",
            ResetKind::Scheduled,
            "p1",
            "Gemini Models",
            "b5",
            "5h",
            0.40,
            1.0,
            Some(now - 30_000.0),
            Some(now + 18_000.0),
            now - 30_100.0,
            now - 29_900.0,
        );
        let e_shift = make_event(
            "sh",
            ResetKind::Shift,
            "p1",
            "Gemini Models",
            "bw",
            "weekly",
            0.50,
            0.50,
            Some(now + 100_000.0),
            Some(now + 100_000.0 + 4.0 * 86_400.0 + 2.0 * 3600.0),
            now - 40_100.0,
            now - 40_000.0,
        );

        let all = vec![e_g1.clone(), e_g2.clone(), e_early.clone(), e_sched_wk.clone(), e_sched_5h.clone(), e_shift.clone()];
        let clusters = correlate_global_resets(&all, 3);
        let refs_all: Vec<&ResetEvent> = all.iter().collect();
        let summary = compute_reset_kpis(&refs_all, &clusters);
        assert_eq!(summary.total, 6);
        assert_eq!(summary.early, 3);
        assert_eq!(summary.scheduled, 2);
        assert_eq!(summary.shift, 1);
        assert_eq!(summary.global_clusters, 1);

        // Short-gap subset must NOT display legend
        let short_refs = vec![&e_g1, &e_g2, &e_sched_wk, &e_sched_5h, &e_shift];
        let short_lines = format_resets_lines(
            &short_refs,
            6,
            true,
            &clusters,
            &summary,
            TimeWindow::D7,
            Some("extremely-long-profile-identifier-for-header-width-test"),
            false,
            "tokyo-night",
        );
        let short_plain: Vec<String> = short_lines.iter().map(|l| strip_ansi(l)).collect();
        assert_eq!(short_plain[0].chars().count(), BOX_WIDTH);
        assert!(!short_plain.iter().any(|l| l.contains("Gap >15m")));
        assert!(short_plain.iter().any(|l| l.contains("Showing 5 of 6 matching events")));

        // Full set includes >15m gap, so amber + legend must appear; all rows strictly <= 93 cols
        let full_lines = format_resets_lines(
            &refs_all,
            6,
            true,
            &clusters,
            &summary,
            TimeWindow::D30,
            None,
            false,
            "tokyo-night",
        );
        let full_joined = full_lines.join("\n");
        let full_plain = strip_ansi(&full_joined);
        for line in full_lines.iter().map(|l| strip_ansi(l)) {
            assert!(
                line.chars().count() <= BOX_WIDTH,
                "row exceeded {BOX_WIDTH} chars ({}): {line}",
                line.chars().count()
            );
        }
        assert!(full_plain.contains("GLOBAL 2/3"));
        assert!(full_plain.contains("EARLY"));
        assert!(full_plain.contains("SCHED (wk)"));
        assert!(full_plain.contains("SCHED (5h)"));
        assert!(full_plain.contains("SHIFT"));
        assert!(full_plain.contains("3d04h early · ~99%"));
        assert!(full_plain.contains("+4d02h shift"));
        assert!(full_plain.contains("very-l…"));
        assert!(full_plain.contains("Gap >15m = offline/sleep window"));
        assert!(full_joined.contains(&format!("{BOLD}{}GLOBAL 2/3", pal.blue)));
        assert!(full_joined.contains(&format!("{BOLD}{}EARLY", pal.purple)));
        assert!(full_joined.contains(&format!("{}SCHED (wk)", pal.green)));
        assert!(full_joined.contains(&format!("{}SCHED (5h)", pal.muted)));
        assert!(full_joined.contains(&format!("{}SHIFT", pal.muted)));
        assert!(full_joined.contains(&format!("{}5h33m", pal.amber)));
        // Non-primed 100% early reset should not claim auto-prime pct
        assert!(!full_plain.contains("~100%"));

        // Verify GLOBAL 10/10 + 100%->100% + long note still fits strictly inside 93 cols
        let worst_ev = make_event(
            "w10",
            ResetKind::Early,
            "long-profile-name",
            "Gemini 4 Argon",
            "bw",
            "weekly",
            1.0,
            1.0,
            Some(now + 12.0 * 86_400.0 + 4.0 * 3600.0),
            Some(now + 20.0 * 86_400.0),
            now - 10.0 * 86_400.0 - 12.0 * 3600.0,
            now,
        );
        let mut worst_clusters = BTreeMap::new();
        worst_clusters.insert(
            "w10".to_string(),
            GlobalClusterInfo {
                distinct_profiles: 10,
                total_profiles: 10,
            },
        );
        let worst_refs = vec![&worst_ev];
        let worst_summary = compute_reset_kpis(&worst_refs, &worst_clusters);
        let worst_lines = format_resets_lines(
            &worst_refs,
            1,
            true,
            &worst_clusters,
            &worst_summary,
            TimeWindow::D30,
            None,
            false,
            "tokyo-night",
        );
        let worst_plain: Vec<String> = worst_lines.iter().map(|l| strip_ansi(l)).collect();
        assert!(worst_plain.iter().any(|l| l.contains("GLOBAL 10/10")));
        assert!(worst_plain.iter().any(|l| l.contains("100%→100%")));
        for line in &worst_plain {
            assert!(
                line.chars().count() <= BOX_WIDTH,
                "worst-case row exceeded {BOX_WIDTH} chars ({}): {line}",
                line.chars().count()
            );
        }
    }

    #[test]
    fn compute_reset_kpis_counts_separate_global_waves() {
        let now = 1_760_000_000.0;
        let events = vec![
            // Wave 1
            make_event("w1a", ResetKind::Early, "p1", "Gemini Models", "bw", "weekly", 0.2, 1.0, Some(now + 90_000.0), None, now - 60.0, now),
            make_event("w1b", ResetKind::Early, "p2", "Gemini Models", "bw", "weekly", 0.2, 1.0, Some(now + 90_000.0), None, now - 60.0, now + 120.0),
            // Wave 2 (3 hours later)
            make_event("w2a", ResetKind::Early, "p1", "Gemini Models", "bw", "weekly", 0.2, 1.0, Some(now + 90_000.0), None, now + 10_700.0, now + 10_800.0),
            make_event("w2b", ResetKind::Early, "p2", "Gemini Models", "bw", "weekly", 0.2, 1.0, Some(now + 90_000.0), None, now + 10_700.0, now + 10_900.0),
        ];
        let clusters = correlate_global_resets(&events, 3);
        let refs: Vec<&ResetEvent> = events.iter().collect();
        let summary = compute_reset_kpis(&refs, &clusters);
        assert_eq!(summary.global_clusters, 2);
    }

    #[test]
    fn utf8_truncation_is_char_safe() {
        assert_eq!(truncate_chars("18%→99% · ok", 7), "18%→99…");
        assert_eq!(fit_col("ab→cd", 8).chars().count(), 8);
        assert_eq!(fit_col("ab→cdefgh", 5).chars().count(), 5);
        assert_eq!(format_short_bucket("Gemini 4 Argon", "weekly"), "Gemini 4 Arg (wk)");
        assert_eq!(format_short_bucket("Claude & GPT", "weekly"), "Claude & GPT (wk)");
        assert_eq!(format_short_bucket("Gemini Models", "5h"), "Gemini (5h)");
    }
}

pub fn print_profiles_table(config: &AppConfig, profiles: &[ProfileSpec]) {
    let pal = AnsiPalette::for_theme(&config.theme);
    let blue = &pal.blue;
    let cyan = &pal.cyan;
    let green = &pal.green;
    let text = &pal.text;
    let purple = &pal.purple;
    let amber = &pal.amber;
    let muted = &pal.muted;

    println!(
        "{BOLD}{blue}╭─ Discovered / Configured Antigravity Profiles ────────────────────────────────────────────╮{RESET}"
    );
    println!(
        "{BOLD}{blue}│{RESET} {BOLD}{cyan}#   ID       Label                  Mode            Container      Isolated Home{RESET}"
    );
    println!(
        "{BOLD}{blue}├─── ──────── ────────────────────── ─────────────── ────────────── ────────────────────────┤{RESET}"
    );
    for (idx, p) in profiles.iter().enumerate() {
        let num = pad_right(&format!("{}", idx + 1), 3);
        let id = pad_right(&p.id, 8);
        let label = pad_right(&p.label, 22);
        let mode = pad_right(&p.mode, 15);
        let container = pad_right(p.container.as_deref().unwrap_or("—"), 14);
        let display_home = anonymize_home_path(&p.home_dir);
        println!(
            "{BOLD}{blue}│{RESET} {cyan}{num}{RESET} {BOLD}{green}{id}{RESET} {text}{label}{RESET} {purple}{mode}{RESET} {amber}{container}{RESET} {text}{display_home}{RESET}",
        );
    }
    println!(
        "{BOLD}{blue}╰───────────────────────────────────────────────────────────────────────────────────────────╯{RESET}"
    );
    println!(
        "{DIM}{muted}Poll interval: {}s | Filter: {} | Theme: {}{RESET}",
        config.poll_interval, config.filter_mode, config.theme
    );
}
