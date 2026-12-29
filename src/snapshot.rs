//! 24-bit TrueColor terminal snapshot renderer (`agy-top -s`, `agy-top resets`, & `agy-top --list-profiles`).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Local, Utc};

use crate::analytics::TimeWindow;
use crate::collector::compute_recommendations;
use crate::models::{now_epoch_secs, safe_epoch, safe_fraction, AccountSnapshot, BucketQuota, ProfileSpec};
use crate::profiles::AppConfig;
use crate::resets::{
    count_bonus_waves, count_global_clusters, format_detection_window, format_relative_ago,
    has_recent_early_reset, latest_bucket_reset, GlobalClusterInfo, ResetEvent,
};
use crate::security::anonymize_home_path;

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";

const BOX_WIDTH: usize = 93;
const EARLY_BADGE_MAX_AGE_SECS: f64 = 48.0 * 3600.0;
const EARLY_STRIP_7D_SECS: f64 = 7.0 * 86_400.0;
const EARLY_STRIP_MAX_ROWS: usize = 3;
const GAP_WARN_SECS: f64 = 900.0;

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
    has_recent_early_reset(events, profile_id, EARLY_BADGE_MAX_AGE_SECS, now_epoch)?;
    let is_global = events.iter().any(|e| {
        e.profile_id == profile_id
            && (now_epoch - e.detected_at_epoch) <= EARLY_BADGE_MAX_AGE_SECS
            && global_clusters.contains_key(&e.event_id)
    });
    Some(is_global)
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
    let Some(ev) = latest_bucket_reset(
        events,
        profile_id,
        group_name,
        bucket_id,
        EARLY_BADGE_MAX_AGE_SECS,
        now_epoch,
    ) else {
        return String::new();
    };
    let ago = format_relative_ago(ev.detected_at_epoch, now_epoch);
    if global_clusters.contains_key(&ev.event_id) {
        format!(" {BOLD}{}· Global {ago} ago{RESET}", pal.blue)
    } else {
        format!(" {BOLD}{}· Early {ago} ago{RESET}", pal.purple)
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

fn format_strip_when(ev: &ResetEvent, now_epoch: f64) -> String {
    let gap = (ev.detected_at_epoch - ev.prev_fetched_at_epoch).abs();
    if gap > GAP_WARN_SECS {
        return format_detection_window(ev.prev_fetched_at_epoch, ev.detected_at_epoch);
    }
    let Some(ep) = safe_epoch(Some(ev.detected_at_epoch)).filter(|&t| t > 0.0) else {
        return "—".to_string();
    };
    let Some(dt_utc) = DateTime::<Utc>::from_timestamp(ep.trunc() as i64, 0) else {
        return "—".to_string();
    };
    let det_local = dt_utc.with_timezone(&Local);
    let same_day = safe_epoch(Some(now_epoch))
        .and_then(|n| DateTime::<Utc>::from_timestamp(n.trunc() as i64, 0))
        .is_some_and(|n_utc| n_utc.with_timezone(&Local).date_naive() == det_local.date_naive());
    if same_day {
        det_local.format("%H:%M").to_string()
    } else {
        det_local.format("%d/%m %H:%M").to_string()
    }
}

fn format_gap_duration(prev_epoch: f64, detected_epoch: f64) -> (String, bool) {
    let gap = (detected_epoch - prev_epoch).max(0.0);
    (format_compact_span(gap), gap > GAP_WARN_SECS)
}

fn format_short_group(group_name: &str, max_chars: usize) -> String {
    let lower = group_name.trim().to_ascii_lowercase();
    let base = if lower.contains("argon") {
        if max_chars <= 12 {
            "Argon"
        } else {
            "Gemini 4 Argon"
        }
    } else if lower.contains("gemini") {
        "Gemini"
    } else if lower.contains("claude") || lower.contains("gpt") {
        "Claude & GPT"
    } else {
        group_name.trim()
    };
    truncate_chars(base, max_chars)
}

fn format_tag_label(
    global: Option<GlobalClusterInfo>,
    pal: &AnsiPalette,
) -> (String, String) {
    match global {
        Some(info) => (
            format!("GLOBAL {}/{}", info.distinct_profiles, info.total_profiles),
            format!("{BOLD}{}", pal.blue),
        ),
        None => ("EARLY".to_string(), format!("{BOLD}{}", pal.purple)),
    }
}

fn format_delta_pct(ev: &ResetEvent) -> String {
    let prev_pct = (safe_fraction(ev.prev_fraction) * 100.0).round() as i32;
    let new_pct = (safe_fraction(ev.new_fraction) * 100.0).round() as i32;
    let delta = new_pct - prev_pct;
    if delta >= 0 {
        format!("+{delta}%")
    } else {
        format!("{delta}%")
    }
}

fn format_early_note(ev: &ResetEvent) -> String {
    match ev.prev_reset_epoch {
        Some(prev_rep) if prev_rep > ev.detected_at_epoch => {
            format!("{} early", format_compact_span(prev_rep - ev.detected_at_epoch))
        }
        _ => "early".to_string(),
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

        let buckets_5h: Vec<(String, &BucketQuota)> = snap
            .groups
            .iter()
            .flat_map(|g| {
                let g_short = g.short_name();
                g.buckets
                    .iter()
                    .filter(|b| b.window == "5h")
                    .map(move |b| (g_short.clone(), b))
            })
            .collect();
        if !buckets_5h.is_empty() {
            lines.push(format!("{border_col}│{RESET} {BOLD}{blue}5-HOUR LIMIT{RESET}"));
            for (g_short, b) in &buckets_5h {
                let label_col = pad_right(g_short, 22);
                let bar = render_bar(b.remaining_fraction, 10, &pal);
                let pct_col = color_for_fraction(b.remaining_fraction, &pal);
                let pct = b.remaining_pct();
                let rst = format_bucket_reset_ansi(b, now_epoch, &pal, true);
                lines.push(format!(
                    "{border_col}│{RESET}   {text}{label_col}{RESET} {bar} {BOLD}{pct_col}{pct:3}%{RESET}  {rst}"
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

    // Optional compact EARLY RESETS (7d) strip (max 3 rows, 0 extra lines when empty).
    let cutoff_7d = (now_epoch - EARLY_STRIP_7D_SECS).max(0.0);
    let mut recent_7d: Vec<&ResetEvent> = reset_events
        .iter()
        .filter(|e| e.detected_at_epoch >= cutoff_7d)
        .collect();
    if !recent_7d.is_empty() {
        recent_7d.sort_by(|a, b| {
            b.detected_at_epoch
                .total_cmp(&a.detected_at_epoch)
                .then_with(|| b.event_id.cmp(&a.event_id))
        });
        let total = recent_7d.len();
        let shown = total.min(EARLY_STRIP_MAX_ROWS);
        let waves_7d = count_bonus_waves(&recent_7d);
        let strip_title = if waves_7d == total {
            format!("EARLY RESETS (7d: {waves_7d} bonus)")
        } else if total > shown {
            format!("EARLY RESETS (7d: {waves_7d} bonus · {shown}/{total} events)")
        } else {
            format!("EARLY RESETS (7d: {waves_7d} bonus · {total} events)")
        };
        let strip_col = if recent_7d
            .iter()
            .take(shown)
            .any(|e| global_clusters.contains_key(&e.event_id))
        {
            blue
        } else {
            purple
        };
        lines.push(format!("{BOLD}{strip_col}{}{RESET}", format_header_border(&strip_title)));
        for ev in recent_7d.into_iter().take(shown) {
            let ago = format!("{} ago", format_relative_ago(ev.detected_at_epoch, now_epoch));
            let global = global_clusters.get(&ev.event_id).copied();
            let (tag_raw, tag_ansi) = match global {
                Some(info) => (
                    format!("[GLOBAL {}/{}]", info.distinct_profiles, info.total_profiles),
                    format!("{BOLD}{blue}"),
                ),
                None => ("[EARLY]".to_string(), format!("{BOLD}{purple}")),
            };
            let prev_pct = (safe_fraction(ev.prev_fraction) * 100.0).round() as u8;
            let new_pct = (safe_fraction(ev.new_fraction) * 100.0).round() as u8;
            let pct_part = format!("{prev_pct}%→{new_pct}%");
            let delta_part = format!("({})", format_delta_pct(ev));
            let when_part = format_strip_when(ev, now_epoch);
            let prof_grp = format!(
                "{} · {}",
                truncate_chars(&ev.profile_id, 10),
                format_short_group(&ev.group_name, 12)
            );
            let body_plain = format!(
                "{}  {}  {}  {} {}  {}",
                fit_col(&ago, 7),
                tag_raw,
                prof_grp,
                pct_part,
                delta_part,
                when_part
            );
            let max_body = BOX_WIDTH.saturating_sub(4); // "│  " + body + end margin
            if body_plain.chars().count() <= max_body {
                lines.push(format!(
                    "{BOLD}{strip_col}│{RESET}  {muted}{}{RESET}  {tag_ansi}{tag_raw}{RESET}  {text}{prof_grp}{RESET}  {text}{pct_part} {delta_part}{RESET}  {muted}{when_part}{RESET}",
                    fit_col(&ago, 7)
                ));
            } else {
                lines.push(format!(
                    "{BOLD}{strip_col}│{RESET}  {text}{}{RESET}",
                    truncate_chars(&body_plain, max_body)
                ));
            }
        }
        lines.push(format!("{BOLD}{strip_col}{}{RESET}", format_footer_border()));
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

fn format_resets_lines(
    events: &[&ResetEvent],
    total_matching: usize,
    store_has_any: bool,
    global_clusters: &BTreeMap<String, GlobalClusterInfo>,
    window: TimeWindow,
    profile_filter: Option<&str>,
    theme: &str,
) -> Vec<String> {
    let pal = AnsiPalette::for_theme(theme);
    let blue = &pal.blue;
    let cyan = &pal.cyan;
    let amber = &pal.amber;
    let purple = &pal.purple;
    let text = &pal.text;
    let muted = &pal.muted;

    let cluster_count = count_global_clusters(events, global_clusters);
    let bonus_waves = count_bonus_waves(events);
    let filter_suffix = match profile_filter.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pf) => format!(" · profile: {pf}"),
        None => String::new(),
    };
    let count_label = if total_matching > events.len() {
        format!("{}/{} early", events.len(), total_matching)
    } else if total_matching == 1 {
        "1 early".to_string()
    } else {
        format!("{total_matching} early")
    };
    let title = format!(
        "AGY EARLY WEEKLY RESETS ({count_label} · window: {}{filter_suffix})",
        window.as_str()
    );

    let mut lines = Vec::new();
    lines.push(format!("{BOLD}{blue}{}{RESET}", format_header_border(&title)));
    lines.push(format!(
        "{BOLD}{blue}│{RESET} {muted}Bonus:{RESET} {BOLD}{purple}{bonus_waves}x{RESET}   {muted}Events:{RESET} {text}{total_matching}{RESET}   {muted}Global:{RESET} {BOLD}{blue}{cluster_count}{RESET}"
    ));

    if events.is_empty() {
        let msg = if store_has_any {
            "No early resets match current filter — widen -w or drop --profile."
        } else {
            "No early weekly resets recorded yet — tracking weekly baselines."
        };
        lines.push(format!("{BOLD}{blue}│{RESET}   {DIM}{muted}{msg}{RESET}"));
        lines.push(format!("{BOLD}{blue}{}{RESET}", format_footer_border()));
        return lines;
    }

    // Column widths sum with separators inside BOX_WIDTH (93):
    // 2 + 11 + 1 + 6 + 1 + 12 + 1 + 7 + 1 + 14 + 1 + 9 + 1 + 5 + 1 + 20 = 93
    lines.push(format!(
        "{BOLD}{blue}│{RESET} {BOLD}{cyan}{} {} {} {} {} {} {} Note{RESET}",
        pad_right("Detected", 11),
        pad_right("Gap", 6),
        pad_right("Tag", 12),
        pad_right("Prof", 7),
        pad_right("Group", 14),
        pad_right("Prev→New", 9),
        pad_right("Delta", 5),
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
        let (tag_raw, tag_ansi) =
            format_tag_label(global_clusters.get(&ev.event_id).copied(), &pal);
        let tag_col = fit_col(&tag_raw, 12);
        let prof_col = fit_col(&ev.profile_id, 7);
        let group_col = fit_col(&format_short_group(&ev.group_name, 14), 14);
        let prev_pct = (safe_fraction(ev.prev_fraction) * 100.0).round() as u8;
        let new_pct = (safe_fraction(ev.new_fraction) * 100.0).round() as u8;
        let change_col = fit_col(&format!("{prev_pct}%→{new_pct}%"), 9);
        let delta_col = fit_col(&format_delta_pct(ev), 5);
        let note_col = truncate_chars(&format_early_note(ev), 20);

        lines.push(format!(
            "{BOLD}{blue}│{RESET} {muted}{detected}{RESET} {gap_ansi}{gap_col}{RESET} {tag_ansi}{tag_col}{RESET} {text}{prof_col}{RESET} {text}{group_col}{RESET} {text}{change_col}{RESET} {purple}{delta_col}{RESET} {muted}{note_col}{RESET}"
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

pub fn render_resets_to_stdout(
    events: &[&ResetEvent],
    total_matching: usize,
    store_has_any: bool,
    global_clusters: &BTreeMap<String, GlobalClusterInfo>,
    window: TimeWindow,
    profile_filter: Option<&str>,
    theme: &str,
) {
    for line in format_resets_lines(
        events,
        total_matching,
        store_has_any,
        global_clusters,
        window,
        profile_filter,
        theme,
    ) {
        println!("{line}");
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::GroupQuota;
    use crate::resets::{correlate_global_resets, RESET_EVENTS_SCHEMA_VERSION};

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

    fn make_snapshot(profile_id: &str, ok: bool, now: f64) -> AccountSnapshot {
        AccountSnapshot {
            profile_id: profile_id.to_string(),
            label: profile_id.to_string(),
            command_hint: format!("agy-{profile_id}"),
            mode: "host".to_string(),
            ok,
            fetched_at_epoch: now,
            groups: vec![GroupQuota {
                name: "Gemini Models".to_string(),
                buckets: vec![
                    BucketQuota {
                        id: "b5".to_string(),
                        name: "5h".to_string(),
                        window: "5h".to_string(),
                        remaining_fraction: 1.0,
                        reset_time_iso: String::new(),
                        reset_epoch: Some(now + 18_000.0),
                    },
                    BucketQuota {
                        id: "bw".to_string(),
                        name: "weekly".to_string(),
                        window: "weekly".to_string(),
                        remaining_fraction: 0.99,
                        reset_time_iso: String::new(),
                        reset_epoch: Some(now + 6.0 * 86_400.0 + 23.0 * 3600.0 + 59.0 * 60.0 + 30.0),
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
        profile_id: &str,
        group_name: &str,
        bucket_id: &str,
        prev_frac: f64,
        new_frac: f64,
        prev_reset: Option<f64>,
        new_reset: Option<f64>,
        prev_fetched: f64,
        detected: f64,
    ) -> ResetEvent {
        ResetEvent {
            schema_version: RESET_EVENTS_SCHEMA_VERSION,
            event_id: id.to_string(),
            profile_id: profile_id.to_string(),
            label: profile_id.to_string(),
            group_name: group_name.to_string(),
            bucket_id: bucket_id.to_string(),
            prev_fraction: prev_frac,
            new_fraction: new_frac,
            prev_reset_epoch: prev_reset,
            new_reset_epoch: new_reset,
            prev_fetched_at_epoch: prev_fetched,
            detected_at_epoch: detected,
        }
    }

    #[test]
    fn snapshot_without_events_has_no_early_strip() {
        let now = 1_760_000_000.0;
        let snaps = vec![make_snapshot("p1", true, now)];
        let lines = format_snapshot_lines(&snaps, false, "tokyo-night", &[], &BTreeMap::new(), now, "12:00:00");
        let plain = strip_ansi(&lines.join("\n"));
        assert!(!plain.contains("EARLY RESETS"));
        assert!(!plain.contains("[EARLY]"));
        assert!(!plain.contains("[GLOBAL]"));
    }

    #[test]
    fn snapshot_badges_48h_inline_cue_and_7d_strip_cap() {
        let now = 1_760_000_000.0;
        let pal = AnsiPalette::for_theme("tokyo-night");
        let snaps = vec![
            make_snapshot("p1", true, now),
            make_snapshot("p2", true, now),
            make_snapshot("p3", true, now),
            make_snapshot("p4", false, now),
        ];
        let events = vec![
            // p1 & p2 GLOBAL 30h ago (within 48h!)
            make_event("e1", "p1", "Gemini Models", "bw", 0.20, 1.0, Some(now + 200_000.0), Some(now + 600_000.0), now - 30.0 * 3600.0 - 1800.0, now - 30.0 * 3600.0),
            make_event("e2", "p2", "Gemini Models", "bw", 0.30, 1.0, Some(now + 200_000.0), Some(now + 600_000.0), now - 30.0 * 3600.0 - 300.0, now - 30.0 * 3600.0 + 120.0),
            // p3 solo 50h ago (outside 48h badge/cue, inside 7d strip)
            make_event("e3", "p3", "Gemini Models", "bw", 0.87, 1.0, Some(now + 200_000.0), Some(now + 200_000.0), now - 50.0 * 3600.0 - 120.0, now - 50.0 * 3600.0),
            // p4 offline + old event (inside 7d strip, no card badge)
            make_event("e4", "p4", "Claude & GPT", "bw", 0.50, 0.70, Some(now + 200_000.0), Some(now + 200_000.0), now - 60.0 * 3600.0 - 120.0, now - 60.0 * 3600.0),
        ];
        let clusters = correlate_global_resets(&events, 3);
        let lines = format_snapshot_lines(&snaps, false, "tokyo-night", &events, &clusters, now, "12:00:00");
        let joined = lines.join("\n");
        let plain: Vec<String> = lines.iter().map(|l| strip_ansi(l)).collect();
        let all_plain = plain.join("\n");

        assert!(all_plain.contains("[GLOBAL]") && !all_plain.contains("[GLOBAL] [EARLY]"));
        assert!(!all_plain.contains("[3] p3 [OK] [EARLY]"));
        assert!(!all_plain.contains("[4] p4 [ERR] [EARLY]"));
        assert!(all_plain.contains("· Global 1d ago"));
        assert!(!all_plain.contains(") · Global"));
        assert!(joined.contains(&format!("{BOLD}{}· Global 1d ago{RESET}", pal.blue)));
        assert!(all_plain.contains("EARLY RESETS (7d: 3 bonus · 3/4 events)"));
        for line in &plain {
            if line.starts_with("│ BEST ACCOUNT") {
                continue;
            }
            assert!(line.chars().count() <= BOX_WIDTH, "line > {BOX_WIDTH} chars: {line}");
        }
    }

    #[test]
    fn resets_table_empty_populated_and_93_col_fit() {
        let clusters = BTreeMap::new();
        let empty = format_resets_lines(&[], 0, false, &clusters, TimeWindow::D30, None, "tokyo-night");
        let empty_plain: Vec<String> = empty.iter().map(|l| strip_ansi(l)).collect();
        assert_eq!(empty_plain[0].chars().count(), BOX_WIDTH);
        assert!(empty_plain.iter().any(|l| l.contains("No early weekly resets recorded yet — tracking weekly baselines.")));
        assert!(!empty_plain.iter().any(|l| l.contains("Scheduled") || l.contains("Shift")));

        let filt_empty = format_resets_lines(&[], 0, true, &clusters, TimeWindow::H24, Some("p1"), "tokyo-night");
        assert!(filt_empty.iter().any(|l| strip_ansi(l).contains("No early resets match current filter")));

        let now = 1_760_000_000.0;
        let worst = make_event(
            "w10",
            "long-profile-name",
            "Gemini 4 Argon",
            "bw",
            0.0,
            1.0,
            Some(now + 12.0 * 86_400.0 + 4.0 * 3600.0),
            Some(now + 20.0 * 86_400.0),
            now - 10.0 * 86_400.0 - 12.0 * 3600.0,
            now,
        );
        let solo = make_event(
            "s1",
            "p2",
            "Gemini Models",
            "bw",
            0.87,
            1.0,
            Some(now + 86_400.0),
            Some(now + 86_400.0),
            now - 180.0,
            now - 60.0,
        );
        let mut cmap = BTreeMap::new();
        cmap.insert(
            "w10".to_string(),
            GlobalClusterInfo {
                distinct_profiles: 10,
                total_profiles: 10,
            },
        );
        let refs = vec![&worst, &solo];
        let lines = format_resets_lines(&refs, 2, true, &cmap, TimeWindow::D30, None, "tokyo-night");
        let plain: Vec<String> = lines.iter().map(|l| strip_ansi(l)).collect();
        let all_plain = plain.join("\n");
        assert!(all_plain.contains("GLOBAL 10/10"));
        assert!(all_plain.contains("EARLY"));
        assert!(all_plain.contains("0%→100%"));
        assert!(all_plain.contains("+100%"));
        assert!(all_plain.contains("Bonus:") && all_plain.contains("1x"));
        assert!(all_plain.contains("Gap >15m = offline/sleep window"));
        for line in &plain {
            assert!(line.chars().count() <= BOX_WIDTH, "row > {BOX_WIDTH} chars ({}): {line}", line.chars().count());
        }
    }
}
