//! Persistent weekly quota reset detection, classification, global correlation, and history helpers.
//!
//! Tracks `weekly` quota buckets strictly (skipping noisy `5h` buckets) and stores
//! per-bucket baselines and detected reset events in
//! `~/.cache/agy-tui/reset-events.jsonl` (`0600`, atomic `O_NOFOLLOW` writes)
//! without altering `config.json` or `quota-cache.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};

use crate::analytics::TimeWindow;
use crate::models::{safe_epoch, safe_fraction, AccountSnapshot};
use crate::security::{
    atomic_write_jsonl, get_safe_persistent_cache_dir, safe_read_bytes, sanitize_terminal_text,
    SecurityError,
};

pub const RESET_EVENTS_FILENAME: &str = "reset-events.jsonl";
pub const RESET_EVENTS_SCHEMA_VERSION: u32 = 1;
pub const MAX_RESET_EVENTS: usize = 1000;
pub const MAX_RESET_BASELINES: usize = 256;
pub const RESET_RETENTION_SECS: f64 = 90.0 * 86_400.0;
pub const EARLY_GRACE_SECS: f64 = 300.0; // 5m
pub const SHIFT_MIN_SECS: f64 = 600.0; // 10m
pub const CYCLE_ROLLOVER_MIN_SECS: f64 = 3600.0; // 1h
pub const EARLY_CYCLE_SHIFT_SECS: f64 = 86_400.0; // 24h
pub const RECOVERY_DELTA_MIN: f64 = 0.15;
pub const RECOVERY_HIGH_PREV_MAX: f64 = 0.90;
pub const RECOVERY_HIGH_CURR_MIN: f64 = 0.95;
pub const GLOBAL_CORRELATION_SECS: f64 = 1800.0; // 30m
pub const MAX_RESET_FILE_BYTES: u64 = 4 * 1024 * 1024; // 4 MB

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResetKind {
    Early,
    Scheduled,
    Shift,
}

impl ResetKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Early => "early",
            Self::Scheduled => "scheduled",
            Self::Shift => "shift",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BucketBaseline {
    pub schema_version: u32,
    pub profile_id: String,
    pub group_name: String,
    pub bucket_id: String,
    pub window: String,
    pub remaining_fraction: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_epoch: Option<f64>,
    pub fetched_at_epoch: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResetEvent {
    pub schema_version: u32,
    pub event_id: String,
    pub kind: ResetKind,
    pub profile_id: String,
    pub label: String,
    pub group_name: String,
    pub bucket_id: String,
    pub window: String,
    pub prev_fraction: f64,
    pub new_fraction: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_reset_epoch: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_reset_epoch: Option<f64>,
    pub prev_fetched_at_epoch: f64,
    pub detected_at_epoch: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalClusterInfo {
    pub distinct_profiles: usize,
    pub total_profiles: usize,
}

pub type BaselineKey = (String, String, String);

/// Persistent store of per-bucket baselines and detected reset events.
///
/// Ordering invariant: `events` is always kept sorted newest-first
/// (`detected_at_epoch` descending, tie-broken by `event_id` descending),
/// pruned to `RESET_RETENTION_SECS` during detection, and capped at `MAX_RESET_EVENTS`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ResetStore {
    pub baselines: BTreeMap<BaselineKey, BucketBaseline>,
    pub events: Vec<ResetEvent>,
}

/// Wire representation for `ResetEvent` inside the tagged JSONL enum so the outer
/// `"kind": "e"` tag never collides with `ResetEvent::kind`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireResetEvent {
    schema_version: u32,
    event_id: String,
    reset_kind: ResetKind,
    profile_id: String,
    label: String,
    group_name: String,
    bucket_id: String,
    window: String,
    prev_fraction: f64,
    new_fraction: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev_reset_epoch: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    new_reset_epoch: Option<f64>,
    prev_fetched_at_epoch: f64,
    detected_at_epoch: f64,
}

impl From<&ResetEvent> for WireResetEvent {
    fn from(e: &ResetEvent) -> Self {
        Self {
            schema_version: e.schema_version,
            event_id: e.event_id.clone(),
            reset_kind: e.kind,
            profile_id: e.profile_id.clone(),
            label: e.label.clone(),
            group_name: e.group_name.clone(),
            bucket_id: e.bucket_id.clone(),
            window: e.window.clone(),
            prev_fraction: e.prev_fraction,
            new_fraction: e.new_fraction,
            prev_reset_epoch: e.prev_reset_epoch,
            new_reset_epoch: e.new_reset_epoch,
            prev_fetched_at_epoch: e.prev_fetched_at_epoch,
            detected_at_epoch: e.detected_at_epoch,
        }
    }
}

impl From<WireResetEvent> for ResetEvent {
    fn from(w: WireResetEvent) -> Self {
        Self {
            schema_version: w.schema_version,
            event_id: w.event_id,
            kind: w.reset_kind,
            profile_id: w.profile_id,
            label: w.label,
            group_name: w.group_name,
            bucket_id: w.bucket_id,
            window: w.window,
            prev_fraction: w.prev_fraction,
            new_fraction: w.new_fraction,
            prev_reset_epoch: w.prev_reset_epoch,
            new_reset_epoch: w.new_reset_epoch,
            prev_fetched_at_epoch: w.prev_fetched_at_epoch,
            detected_at_epoch: w.detected_at_epoch,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind")]
enum ResetRecord {
    #[serde(rename = "b")]
    Baseline(BucketBaseline),
    #[serde(rename = "e")]
    Event(WireResetEvent),
}

fn is_weekly_window(window: &str) -> bool {
    window.trim().eq_ignore_ascii_case("weekly")
}

fn sanitize_baseline(raw: BucketBaseline) -> Option<BucketBaseline> {
    if raw.schema_version != RESET_EVENTS_SCHEMA_VERSION {
        return None;
    }
    if !raw.remaining_fraction.is_finite() {
        return None;
    }
    let profile_id = sanitize_terminal_text(&raw.profile_id, 64);
    let group_name = sanitize_terminal_text(&raw.group_name, 80);
    let bucket_id = sanitize_terminal_text(&raw.bucket_id, 64);
    let window = sanitize_terminal_text(&raw.window, 32);
    if profile_id.is_empty()
        || group_name.is_empty()
        || bucket_id.is_empty()
        || !is_weekly_window(&window)
    {
        return None;
    }
    let fetched_at_epoch = safe_epoch(Some(raw.fetched_at_epoch)).filter(|&t| t > 0.0)?;
    let reset_epoch = safe_epoch(raw.reset_epoch);
    Some(BucketBaseline {
        schema_version: RESET_EVENTS_SCHEMA_VERSION,
        profile_id,
        group_name,
        bucket_id,
        window,
        remaining_fraction: safe_fraction(raw.remaining_fraction),
        reset_epoch,
        fetched_at_epoch,
    })
}

fn sanitize_event(raw: ResetEvent) -> Option<ResetEvent> {
    if raw.schema_version != RESET_EVENTS_SCHEMA_VERSION {
        return None;
    }
    if !raw.prev_fraction.is_finite() || !raw.new_fraction.is_finite() {
        return None;
    }
    let event_id = sanitize_terminal_text(&raw.event_id, 160);
    let profile_id = sanitize_terminal_text(&raw.profile_id, 64);
    let label_raw = sanitize_terminal_text(&raw.label, 64);
    let group_name = sanitize_terminal_text(&raw.group_name, 80);
    let bucket_id = sanitize_terminal_text(&raw.bucket_id, 64);
    let window = sanitize_terminal_text(&raw.window, 32);
    if event_id.is_empty()
        || profile_id.is_empty()
        || group_name.is_empty()
        || bucket_id.is_empty()
        || !is_weekly_window(&window)
    {
        return None;
    }
    let label = if label_raw.is_empty() {
        profile_id.clone()
    } else {
        label_raw
    };
    let prev_fetched_at_epoch = safe_epoch(Some(raw.prev_fetched_at_epoch)).filter(|&t| t > 0.0)?;
    let detected_at_epoch = safe_epoch(Some(raw.detected_at_epoch)).filter(|&t| t > 0.0)?;
    Some(ResetEvent {
        schema_version: RESET_EVENTS_SCHEMA_VERSION,
        event_id,
        kind: raw.kind,
        profile_id,
        label,
        group_name,
        bucket_id,
        window,
        prev_fraction: safe_fraction(raw.prev_fraction),
        new_fraction: safe_fraction(raw.new_fraction),
        prev_reset_epoch: safe_epoch(raw.prev_reset_epoch),
        new_reset_epoch: safe_epoch(raw.new_reset_epoch),
        prev_fetched_at_epoch,
        detected_at_epoch,
    })
}

fn fnv1a_feed(hash: &mut u64, prime: u64, bytes: &[u8]) {
    let len_bytes = (bytes.len() as u64).to_le_bytes();
    for b in len_bytes.iter().chain(bytes.iter()) {
        *hash ^= u64::from(*b);
        *hash = hash.wrapping_mul(prime);
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_event_id(
    profile_id: &str,
    group_name: &str,
    bucket_id: &str,
    kind: ResetKind,
    prev_reset_epoch: Option<f64>,
    new_reset_epoch: Option<f64>,
    prev_fraction: f64,
    new_fraction: f64,
    prev_fetched_at_epoch: f64,
) -> String {
    let prev_reset_str = prev_reset_epoch.map_or_else(
        || "none".to_string(),
        |ep| (ep.round() as i64).to_string(),
    );
    let new_reset_str = new_reset_epoch.map_or_else(
        || "none".to_string(),
        |ep| (ep.round() as i64).to_string(),
    );
    let prev_pct = (safe_fraction(prev_fraction) * 100.0).round() as u8;
    let new_pct = (safe_fraction(new_fraction) * 100.0).round() as u8;
    let prev_pct_str = prev_pct.to_string();
    let new_pct_str = new_pct.to_string();
    let prev_fetched_str = (prev_fetched_at_epoch.round() as i64).to_string();

    let fields = [
        profile_id.as_bytes(),
        group_name.as_bytes(),
        bucket_id.as_bytes(),
        kind.as_str().as_bytes(),
        prev_reset_str.as_bytes(),
        new_reset_str.as_bytes(),
        prev_pct_str.as_bytes(),
        new_pct_str.as_bytes(),
        prev_fetched_str.as_bytes(),
    ];

    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0xaf63_dc4c_8601_ec8c;
    for f in &fields {
        fnv1a_feed(&mut h1, 0x0100_0000_01b3, f);
        fnv1a_feed(&mut h2, 0x0000_0100_0000_01b7, f);
    }
    format!("rst-{h1:016x}{h2:016x}")
}

fn sort_and_cap_events(events: &mut Vec<ResetEvent>, now_epoch: Option<f64>) {
    if let Some(now) = now_epoch.and_then(|n| safe_epoch(Some(n))).filter(|&n| n > 0.0) {
        let cutoff = (now - RESET_RETENTION_SECS).max(0.0);
        events.retain(|e| e.detected_at_epoch >= cutoff);
    }
    events.sort_by(|a, b| {
        b.detected_at_epoch
            .total_cmp(&a.detected_at_epoch)
            .then_with(|| b.event_id.cmp(&a.event_id))
    });
    events.truncate(MAX_RESET_EVENTS);
}

fn cap_baselines(baselines: &mut BTreeMap<BaselineKey, BucketBaseline>) {
    if baselines.len() <= MAX_RESET_BASELINES {
        return;
    }
    let mut entries: Vec<(f64, BaselineKey)> = baselines
        .iter()
        .map(|(k, v)| (v.fetched_at_epoch, k.clone()))
        .collect();
    entries.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let excess = entries.len().saturating_sub(MAX_RESET_BASELINES);
    for (_, key) in entries.into_iter().take(excess) {
        baselines.remove(&key);
    }
}

/// Normalize a quota group name into a canonical cross-account correlation key.
pub fn normalize_group_key(group_name: &str) -> String {
    let lower = group_name.trim().to_ascii_lowercase();
    if lower.contains("argon") {
        "argon".to_string()
    } else if lower.contains("gemini") {
        "gemini".to_string()
    } else if lower.contains("claude") || lower.contains("gpt") {
        "claude".to_string()
    } else {
        lower
    }
}

/// Compare healthy quota snapshots against stored `weekly` baselines, record any newly
/// detected weekly reset/shift events into `store`, update baselines, prune legacy non-weekly
/// and expired entries, and return the newly emitted events (newest-first).
///
/// Non-weekly buckets (e.g. `5h`) are ignored and pruned. Offline/failed snapshots
/// (`!snap.ok`) are ignored and preserve existing `weekly` baselines.
pub fn detect_and_record_resets(
    store: &mut ResetStore,
    snapshots: &[AccountSnapshot],
    now_epoch: f64,
) -> Vec<ResetEvent> {
    // Prune any legacy non-weekly baselines or events (e.g., 5h buckets).
    store.baselines.retain(|_, b| is_weekly_window(&b.window));
    store.events.retain(|e| is_weekly_window(&e.window));

    let effective_now = safe_epoch(Some(now_epoch)).unwrap_or(0.0);
    let mut seen_ids: BTreeSet<String> = store.events.iter().map(|e| e.event_id.clone()).collect();
    let mut new_events: Vec<ResetEvent> = Vec::new();

    for snap in snapshots {
        if !snap.ok {
            continue;
        }
        let profile_id = sanitize_terminal_text(&snap.profile_id, 64);
        if profile_id.is_empty() {
            continue;
        }
        let raw_label = sanitize_terminal_text(&snap.label, 64);
        let label = if raw_label.is_empty() {
            profile_id.clone()
        } else {
            raw_label
        };
        let detected_at_raw = if snap.fetched_at_epoch > 0.0 {
            snap.fetched_at_epoch
        } else {
            effective_now
        };
        let Some(detected_at) = safe_epoch(Some(detected_at_raw)).filter(|&t| t > 0.0) else {
            continue;
        };

        for group in &snap.groups {
            let group_name = sanitize_terminal_text(&group.name, 80);
            if group_name.is_empty() {
                continue;
            }
            for bucket in &group.buckets {
                let bucket_id = sanitize_terminal_text(&bucket.id, 64);
                if bucket_id.is_empty() {
                    continue;
                }
                let window = sanitize_terminal_text(&bucket.window, 32);
                if !is_weekly_window(&window) {
                    continue;
                }
                let curr_frac = safe_fraction(bucket.remaining_fraction);
                let curr_reset = safe_epoch(bucket.reset_epoch);
                let key = (profile_id.clone(), group_name.clone(), bucket_id.clone());

                let next_baseline = BucketBaseline {
                    schema_version: RESET_EVENTS_SCHEMA_VERSION,
                    profile_id: profile_id.clone(),
                    group_name: group_name.clone(),
                    bucket_id: bucket_id.clone(),
                    window: window.clone(),
                    remaining_fraction: curr_frac,
                    reset_epoch: curr_reset,
                    fetched_at_epoch: detected_at,
                };

                let Some(prev) = store.baselines.get(&key).cloned() else {
                    // First-ever observation for this weekly bucket: seed baseline silently.
                    store.baselines.insert(key, next_baseline);
                    continue;
                };

                // Ignore stale out-of-order snapshots without overwriting newer baselines.
                if detected_at < prev.fetched_at_epoch {
                    continue;
                }

                // Auto-priming / unprimed protection: 100% baselines only advance silently
                // (never emit on 1.0 -> 0.9998 priming).
                if prev.remaining_fraction >= 1.0 {
                    store.baselines.insert(key, next_baseline);
                    continue;
                }

                let prev_frac = prev.remaining_fraction;
                let delta = curr_frac - prev_frac;
                let is_recovery = delta + 1e-9 >= RECOVERY_DELTA_MIN
                    || (prev_frac < RECOVERY_HIGH_PREV_MAX && curr_frac >= RECOVERY_HIGH_CURR_MIN);
                let is_early_time =
                    matches!(prev.reset_epoch, Some(rep) if detected_at < rep - EARLY_GRACE_SECS);

                let maybe_kind = if is_recovery {
                    if is_early_time {
                        Some(ResetKind::Early)
                    } else {
                        Some(ResetKind::Scheduled)
                    }
                } else if let (Some(prev_rep), Some(new_rep)) = (prev.reset_epoch, curr_reset) {
                    if detected_at >= prev_rep - EARLY_GRACE_SECS
                        && new_rep > prev_rep + CYCLE_ROLLOVER_MIN_SECS
                    {
                        // Idle week rollover even when quota stays near 100% (e.g. 0.9998 -> 0.9997).
                        Some(ResetKind::Scheduled)
                    } else if detected_at < prev_rep - EARLY_GRACE_SECS
                        && (new_rep - prev_rep).abs() >= EARLY_CYCLE_SHIFT_SECS
                        && (curr_frac >= RECOVERY_HIGH_CURR_MIN || delta >= 0.0)
                    {
                        // Mid-week cycle reset while idle near 100% or after spending new quota.
                        Some(ResetKind::Early)
                    } else if delta >= 0.0 && (new_rep - prev_rep).abs() > SHIFT_MIN_SECS {
                        Some(ResetKind::Shift)
                    } else {
                        None
                    }
                } else {
                    None
                };

                if let Some(kind) = maybe_kind {
                    let event_id = compute_event_id(
                        &profile_id,
                        &group_name,
                        &bucket_id,
                        kind,
                        prev.reset_epoch,
                        curr_reset,
                        prev.remaining_fraction,
                        curr_frac,
                        prev.fetched_at_epoch,
                    );
                    if seen_ids.insert(event_id.clone()) {
                        let ev = ResetEvent {
                            schema_version: RESET_EVENTS_SCHEMA_VERSION,
                            event_id,
                            kind,
                            profile_id: profile_id.clone(),
                            label: label.clone(),
                            group_name: group_name.clone(),
                            bucket_id: bucket_id.clone(),
                            window: window.clone(),
                            prev_fraction: prev.remaining_fraction,
                            new_fraction: curr_frac,
                            prev_reset_epoch: prev.reset_epoch,
                            new_reset_epoch: curr_reset,
                            prev_fetched_at_epoch: prev.fetched_at_epoch,
                            detected_at_epoch: detected_at,
                        };
                        store.events.push(ev.clone());
                        new_events.push(ev);
                    }
                }

                store.baselines.insert(key, next_baseline);
            }
        }
    }

    sort_and_cap_events(&mut store.events, Some(effective_now));
    sort_and_cap_events(&mut new_events, Some(effective_now));
    cap_baselines(&mut store.baselines);
    new_events
}

/// Return true only for weekly `Early` or `Scheduled` reset events that should trigger
/// an in-TUI alert toast and terminal bell.
pub fn should_alert_on_reset(event: &ResetEvent) -> bool {
    is_weekly_window(&event.window) && matches!(event.kind, ResetKind::Early | ResetKind::Scheduled)
}

/// Correlate `Early` resets across distinct profiles within `GLOBAL_CORRELATION_SECS` (30m)
/// for the same normalized group key and window. Uses a bounded-diameter sliding window
/// so events cannot transitively chain across hours or days.
pub fn correlate_global_resets(
    events: &[ResetEvent],
    total_profiles: usize,
) -> BTreeMap<String, GlobalClusterInfo> {
    let mut grouped: BTreeMap<(String, String), Vec<&ResetEvent>> = BTreeMap::new();
    for ev in events {
        if ev.kind != ResetKind::Early {
            continue;
        }
        let gkey = normalize_group_key(&ev.group_name);
        let wkey = ev.window.trim().to_ascii_lowercase();
        grouped.entry((gkey, wkey)).or_default().push(ev);
    }

    let mut out: BTreeMap<String, GlobalClusterInfo> = BTreeMap::new();
    for mut bucket in grouped.into_values() {
        if bucket.len() < 2 {
            continue;
        }
        bucket.sort_by(|a, b| {
            a.detected_at_epoch
                .total_cmp(&b.detected_at_epoch)
                .then_with(|| a.event_id.cmp(&b.event_id))
        });

        let mut left = 0usize;
        for right in 0..bucket.len() {
            while left < right
                && bucket[right].detected_at_epoch - bucket[left].detected_at_epoch
                    > GLOBAL_CORRELATION_SECS
            {
                left += 1;
            }
            if right == left {
                continue;
            }
            let window_slice = &bucket[left..=right];
            let mut profiles: BTreeSet<&str> = BTreeSet::new();
            for ev in window_slice {
                profiles.insert(ev.profile_id.as_str());
            }
            let distinct = profiles.len();
            if distinct >= 2 {
                let eff_total = total_profiles.max(distinct);
                for ev in window_slice {
                    out.entry(ev.event_id.clone())
                        .and_modify(|info| {
                            if distinct > info.distinct_profiles {
                                info.distinct_profiles = distinct;
                                info.total_profiles = eff_total;
                            }
                        })
                        .or_insert(GlobalClusterInfo {
                            distinct_profiles: distinct,
                            total_profiles: eff_total,
                        });
                }
            }
        }
    }

    out
}

/// Return true when a recovery event likely reflects an auto-primed full bucket
/// (landed in `95%..100%` with an active reset countdown).
pub fn is_likely_auto_prime(event: &ResetEvent) -> bool {
    event.kind != ResetKind::Shift
        && (0.95..1.0).contains(&safe_fraction(event.new_fraction))
        && event.new_reset_epoch.is_some()
}

/// Count distinct global reset clusters represented among `events`, grouping `Early`
/// events present in `clusters` by normalized `(group_key, window)` within a
/// bounded-diameter `GLOBAL_CORRELATION_SECS` window.
pub fn count_global_clusters(
    events: &[&ResetEvent],
    clusters: &BTreeMap<String, GlobalClusterInfo>,
) -> usize {
    let mut grouped: BTreeMap<(String, String), Vec<f64>> = BTreeMap::new();
    for ev in events {
        if ev.kind != ResetKind::Early || !clusters.contains_key(&ev.event_id) {
            continue;
        }
        let gkey = normalize_group_key(&ev.group_name);
        let wkey = ev.window.trim().to_ascii_lowercase();
        grouped
            .entry((gkey, wkey))
            .or_default()
            .push(ev.detected_at_epoch);
    }

    let mut count = 0usize;
    for mut times in grouped.into_values() {
        times.sort_by(f64::total_cmp);
        let mut cluster_start: Option<f64> = None;
        for ts in times {
            match cluster_start {
                Some(start) if ts - start <= GLOBAL_CORRELATION_SECS => {}
                _ => {
                    count += 1;
                    cluster_start = Some(ts);
                }
            }
        }
    }
    count
}

/// Format an elapsed time since `event_epoch` as `<1m`, `5m`, `2h`, or `3d`.
pub fn format_relative_ago(event_epoch: f64, now_epoch: f64) -> String {
    let (Some(ev_ep), Some(now_ep)) = (
        safe_epoch(Some(event_epoch)).filter(|&t| t > 0.0),
        safe_epoch(Some(now_epoch)),
    ) else {
        return "—".to_string();
    };
    let diff = (now_ep - ev_ep).max(0.0) as i64;
    if diff < 60 {
        "<1m".to_string()
    } else if diff < 3_600 {
        format!("{}m", diff / 60)
    } else if diff < 86_400 {
        format!("{}h", diff / 3_600)
    } else {
        format!("{}d", diff / 86_400)
    }
}

/// Format a reset detection window as `[HH:MM → HH:MM]` or `[dd/mm HH:MM → dd/mm HH:MM]`
/// when the gap exceeds 15 minutes or spans a day boundary.
pub fn format_detection_window(prev_epoch: f64, detected_epoch: f64) -> String {
    let (Some(prev_ep), Some(det_ep)) = (
        safe_epoch(Some(prev_epoch)).filter(|&t| t > 0.0),
        safe_epoch(Some(detected_epoch)).filter(|&t| t > 0.0),
    ) else {
        return "—".to_string();
    };
    let (Some(prev_utc), Some(det_utc)) = (
        DateTime::<Utc>::from_timestamp(prev_ep.trunc() as i64, 0),
        DateTime::<Utc>::from_timestamp(det_ep.trunc() as i64, 0),
    ) else {
        return "—".to_string();
    };
    let prev_local = prev_utc.with_timezone(&Local);
    let det_local = det_utc.with_timezone(&Local);
    let gap_secs = (det_ep - prev_ep).abs();
    let same_day = prev_local.date_naive() == det_local.date_naive();
    if gap_secs > 900.0 || !same_day {
        format!(
            "[{} → {}]",
            prev_local.format("%d/%m %H:%M"),
            det_local.format("%d/%m %H:%M")
        )
    } else {
        format!(
            "[{} → {}]",
            prev_local.format("%H:%M"),
            det_local.format("%H:%M")
        )
    }
}

/// Return the most recent event for a specific `(profile_id, group_name, bucket_id)` within `max_age_secs`.
/// Callers displaying only full recoveries should inspect `event.kind`.
pub fn latest_bucket_reset<'a>(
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
            e.profile_id == profile_id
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

/// Return the most recent `Early` reset event for `profile_id` within `max_age_secs`.
pub fn has_recent_early_reset<'a>(
    events: &'a [ResetEvent],
    profile_id: &str,
    max_age_secs: f64,
    now_epoch: f64,
) -> Option<&'a ResetEvent> {
    events
        .iter()
        .filter(|e| {
            e.kind == ResetKind::Early
                && e.profile_id == profile_id
                && (now_epoch - e.detected_at_epoch) <= max_age_secs
        })
        .max_by(|a, b| {
            a.detected_at_epoch
                .total_cmp(&b.detected_at_epoch)
                .then_with(|| a.event_id.cmp(&b.event_id))
        })
}

/// Filter reset events by time window, optional profile ID (case-insensitive), and `early_only`.
/// Returns references sorted newest-first.
pub fn filter_resets<'a>(
    events: &'a [ResetEvent],
    window: TimeWindow,
    profile_filter: Option<&str>,
    early_only: bool,
    now_epoch: f64,
) -> Vec<&'a ResetEvent> {
    let cutoff = window.cutoff_epoch(now_epoch);
    let pf = profile_filter.map(str::trim).filter(|s| !s.is_empty());
    let mut out: Vec<&'a ResetEvent> = events
        .iter()
        .filter(|e| e.detected_at_epoch >= cutoff)
        .filter(|e| match pf {
            Some(p) => e.profile_id.eq_ignore_ascii_case(p),
            None => true,
        })
        .filter(|e| !early_only || e.kind == ResetKind::Early)
        .collect();
    out.sort_by(|a, b| {
        b.detected_at_epoch
            .total_cmp(&a.detected_at_epoch)
            .then_with(|| b.event_id.cmp(&a.event_id))
    });
    out
}

/// Load the persistent reset store from `~/.cache/agy-tui/reset-events.jsonl`.
/// Missing files return an empty store; malformed, invalid, or legacy non-weekly lines
/// are skipped safely.
pub fn load_reset_store(real_home: Option<&Path>) -> ResetStore {
    let Ok(cache_dir) = get_safe_persistent_cache_dir(real_home) else {
        return ResetStore::default();
    };
    let Ok(Some(bytes)) = safe_read_bytes(&cache_dir, RESET_EVENTS_FILENAME, MAX_RESET_FILE_BYTES)
    else {
        return ResetStore::default();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut store = ResetStore::default();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(record) = serde_json::from_str::<ResetRecord>(trimmed) else {
            continue;
        };
        match record {
            ResetRecord::Baseline(raw_b) => {
                if let Some(b) = sanitize_baseline(raw_b) {
                    let key = (b.profile_id.clone(), b.group_name.clone(), b.bucket_id.clone());
                    let replace = match store.baselines.get(&key) {
                        Some(existing) => b.fetched_at_epoch >= existing.fetched_at_epoch,
                        None => true,
                    };
                    if replace {
                        store.baselines.insert(key, b);
                    }
                }
            }
            ResetRecord::Event(raw_e) => {
                if let Some(e) = sanitize_event(raw_e.into()) {
                    if seen_ids.insert(e.event_id.clone()) {
                        store.events.push(e);
                    }
                }
            }
        }
    }

    sort_and_cap_events(&mut store.events, None);
    cap_baselines(&mut store.baselines);
    store
}

/// Atomically persist the reset store to `~/.cache/agy-tui/reset-events.jsonl` (`0600`).
pub fn save_reset_store(store: &ResetStore, real_home: Option<&Path>) -> Result<(), SecurityError> {
    let cache_dir = get_safe_persistent_cache_dir(real_home)?;
    let mut baselines = store.baselines.clone();
    cap_baselines(&mut baselines);
    let mut events = store.events.clone();
    sort_and_cap_events(&mut events, None);

    let mut out = String::new();
    for baseline in baselines.values() {
        let rec = ResetRecord::Baseline(baseline.clone());
        let line = serde_json::to_string(&rec)
            .map_err(|e| SecurityError(format!("Failed serializing reset baseline: {e}")))?;
        out.push_str(&line);
        out.push('\n');
    }
    for event in &events {
        let rec = ResetRecord::Event(WireResetEvent::from(event));
        let line = serde_json::to_string(&rec)
            .map_err(|e| SecurityError(format!("Failed serializing reset event: {e}")))?;
        if (out.len() + line.len() + 1) as u64 > MAX_RESET_FILE_BYTES {
            break;
        }
        out.push_str(&line);
        out.push('\n');
    }

    atomic_write_jsonl(&cache_dir, RESET_EVENTS_FILENAME, out.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{BucketQuota, GroupQuota};
    use std::fs::{self, DirBuilder};
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_HOME_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempHome(std::path::PathBuf);

    impl TempHome {
        fn new(tag: &str) -> Self {
            let seq = TEST_HOME_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "agy-top-resets-test-{tag}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)
                .expect("create temp home");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempHome {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_snap(
        profile_id: &str,
        label: &str,
        ok: bool,
        fetched_at: f64,
        group_name: &str,
        bucket_id: &str,
        window: &str,
        remaining_fraction: f64,
        reset_epoch: Option<f64>,
    ) -> AccountSnapshot {
        AccountSnapshot {
            profile_id: profile_id.to_string(),
            label: label.to_string(),
            command_hint: format!("agy-{profile_id}"),
            mode: "isolated_home".to_string(),
            ok,
            fetched_at_epoch: fetched_at,
            groups: if ok {
                vec![GroupQuota {
                    name: group_name.to_string(),
                    buckets: vec![BucketQuota {
                        id: bucket_id.to_string(),
                        name: format!("{window} Limit"),
                        window: window.to_string(),
                        remaining_fraction,
                        reset_time_iso: String::new(),
                        reset_epoch,
                    }],
                }]
            } else {
                Vec::new()
            },
            error: if ok {
                String::new()
            } else {
                "offline".to_string()
            },
            recent_sessions: Vec::new(),
        }
    }

    const T0: f64 = 1_790_000_000.0;

    #[test]
    fn first_seed_emits_no_event() {
        let mut store = ResetStore::default();
        let snap = make_snap(
            "p1",
            "Main",
            true,
            T0,
            "Gemini Models",
            "gw",
            "weekly",
            0.40,
            Some(T0 + 86_400.0),
        );
        let emitted = detect_and_record_resets(&mut store, &[snap], T0);
        assert!(emitted.is_empty());
        assert!(store.events.is_empty());
        assert_eq!(store.baselines.len(), 1);
    }

    #[test]
    fn non_weekly_5h_bucket_is_ignored() {
        let mut store = ResetStore::default();
        let s1 = make_snap("p1", "Main", true, T0, "Gemini Models", "g5", "5h", 0.20, Some(T0 + 7200.0));
        assert!(detect_and_record_resets(&mut store, &[s1], T0).is_empty());
        assert!(store.baselines.is_empty());

        let s2 = make_snap("p1", "Main", true, T0 + 300.0, "Gemini Models", "g5", "5h", 1.0, Some(T0 + 18_300.0));
        assert!(detect_and_record_resets(&mut store, &[s2], T0 + 300.0).is_empty());
        assert!(store.baselines.is_empty());
        assert!(store.events.is_empty());
    }

    #[test]
    fn legacy_5h_baselines_and_events_are_pruned_on_load_and_detect() {
        let home = TempHome::new("prune-5h");
        let cache_dir = home.path().join(".cache").join("agy-tui");
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&cache_dir)
            .expect("create cache dir");
        let file_path = cache_dir.join(RESET_EVENTS_FILENAME);
        let raw = [
            "{\"kind\":\"b\",\"schema_version\":1,\"profile_id\":\"p1\",\"group_name\":\"Gemini Models\",\"bucket_id\":\"g5\",\"window\":\"5h\",\"remaining_fraction\":0.4,\"reset_epoch\":1790007200.0,\"fetched_at_epoch\":1790000000.0}",
            "{\"kind\":\"b\",\"schema_version\":1,\"profile_id\":\"p1\",\"group_name\":\"Gemini Models\",\"bucket_id\":\"gw\",\"window\":\"weekly\",\"remaining_fraction\":0.8,\"reset_epoch\":1790500000.0,\"fetched_at_epoch\":1790000000.0}",
            "{\"kind\":\"e\",\"schema_version\":1,\"event_id\":\"old-5h\",\"reset_kind\":\"scheduled\",\"profile_id\":\"p1\",\"label\":\"Main\",\"group_name\":\"Gemini Models\",\"bucket_id\":\"g5\",\"window\":\"5h\",\"prev_fraction\":0.2,\"new_fraction\":1.0,\"prev_reset_epoch\":1790003600.0,\"new_reset_epoch\":1790021600.0,\"prev_fetched_at_epoch\":1790000000.0,\"detected_at_epoch\":1790003700.0}",
            "{\"kind\":\"e\",\"schema_version\":1,\"event_id\":\"keep-wk\",\"reset_kind\":\"early\",\"profile_id\":\"p1\",\"label\":\"Main\",\"group_name\":\"Gemini Models\",\"bucket_id\":\"gw\",\"window\":\"weekly\",\"prev_fraction\":0.2,\"new_fraction\":0.99,\"prev_reset_epoch\":1790500000.0,\"new_reset_epoch\":1790600000.0,\"prev_fetched_at_epoch\":1790000000.0,\"detected_at_epoch\":1790000300.0}",
        ]
        .join("\n");
        fs::write(&file_path, format!("{raw}\n")).expect("write legacy jsonl");

        let loaded = load_reset_store(Some(home.path()));
        assert_eq!(loaded.baselines.len(), 1);
        assert!(loaded
            .baselines
            .contains_key(&("p1".to_string(), "Gemini Models".to_string(), "gw".to_string())));
        assert_eq!(loaded.events.len(), 1);
        assert_eq!(loaded.events[0].event_id, "keep-wk");

        // Also prune if legacy 5h entries exist directly in an in-memory ResetStore.
        let mut mem = ResetStore::default();
        mem.baselines.insert(
            ("p1".to_string(), "Gemini Models".to_string(), "g5".to_string()),
            BucketBaseline {
                schema_version: RESET_EVENTS_SCHEMA_VERSION,
                profile_id: "p1".to_string(),
                group_name: "Gemini Models".to_string(),
                bucket_id: "g5".to_string(),
                window: "5h".to_string(),
                remaining_fraction: 0.4,
                reset_epoch: Some(T0 + 7200.0),
                fetched_at_epoch: T0,
            },
        );
        mem.events.push(ResetEvent {
            schema_version: RESET_EVENTS_SCHEMA_VERSION,
            event_id: "mem-5h".to_string(),
            kind: ResetKind::Early,
            profile_id: "p1".to_string(),
            label: "Main".to_string(),
            group_name: "Gemini Models".to_string(),
            bucket_id: "g5".to_string(),
            window: "5h".to_string(),
            prev_fraction: 0.2,
            new_fraction: 1.0,
            prev_reset_epoch: Some(T0 + 7200.0),
            new_reset_epoch: Some(T0 + 18_000.0),
            prev_fetched_at_epoch: T0,
            detected_at_epoch: T0 + 300.0,
        });
        assert!(!should_alert_on_reset(&mem.events[0]));
        let _ = detect_and_record_resets(&mut mem, &[], T0 + 600.0);
        assert!(mem.baselines.is_empty());
        assert!(mem.events.is_empty());
    }

    #[test]
    fn offline_snapshot_is_ignored_and_preserves_baseline() {
        let mut store = ResetStore::default();
        let s1 = make_snap("p1", "Main", true, T0, "Gemini Models", "gw", "weekly", 0.30, Some(T0 + 86_400.0));
        let _ = detect_and_record_resets(&mut store, &[s1], T0);

        let offline = make_snap("p1", "Main", false, T0 + 300.0, "Gemini Models", "gw", "weekly", 0.0, None);
        let emitted = detect_and_record_resets(&mut store, &[offline], T0 + 300.0);
        assert!(emitted.is_empty());
        let key = ("p1".to_string(), "Gemini Models".to_string(), "gw".to_string());
        let b = store.baselines.get(&key).expect("baseline preserved");
        assert!((b.remaining_fraction - 0.30).abs() < f64::EPSILON);
        assert!((b.fetched_at_epoch - T0).abs() < f64::EPSILON);
    }

    #[test]
    fn auto_prime_from_full_to_9998_emits_no_event() {
        let mut store = ResetStore::default();
        let s1 = make_snap("p1", "Main", true, T0, "Gemini Models", "gw", "weekly", 1.0, None);
        let _ = detect_and_record_resets(&mut store, &[s1], T0);

        let s2 = make_snap("p1", "Main", true, T0 + 300.0, "Gemini Models", "gw", "weekly", 0.9998, Some(T0 + 604_800.0));
        let emitted = detect_and_record_resets(&mut store, &[s2], T0 + 300.0);
        assert!(emitted.is_empty());
        assert!(store.events.is_empty());
        let key = ("p1".to_string(), "Gemini Models".to_string(), "gw".to_string());
        assert!((store.baselines[&key].remaining_fraction - 0.9998).abs() < f64::EPSILON);
    }

    #[test]
    fn early_reset_before_prev_reset_epoch() {
        let mut store = ResetStore::default();
        let rep = T0 + 86_400.0;
        let s1 = make_snap("p1", "Main", true, T0, "Gemini Models", "gw", "weekly", 0.20, Some(rep));
        let _ = detect_and_record_resets(&mut store, &[s1], T0);

        let s2 = make_snap("p1", "Main", true, T0 + 600.0, "Gemini Models", "gw", "weekly", 0.99, Some(rep + 604_800.0));
        let emitted = detect_and_record_resets(&mut store, &[s2], T0 + 600.0);
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].kind, ResetKind::Early);
        assert!(should_alert_on_reset(&emitted[0]));
    }

    #[test]
    fn weekly_idle_rollover_and_distinct_event_ids() {
        let mut store = ResetStore::default();
        let rep1 = T0 + 3600.0;
        let rep2 = rep1 + 604_800.0;
        let rep3 = rep2 + 604_800.0;

        let s1 = make_snap("p1", "Main", true, T0, "Claude & GPT", "cw", "weekly", 0.9998, Some(rep1));
        assert!(detect_and_record_resets(&mut store, &[s1], T0).is_empty());

        let t_roll1 = rep1 + 60.0;
        let s2 = make_snap("p1", "Main", true, t_roll1, "Claude & GPT", "cw", "weekly", 0.9997, Some(rep2));
        let e1 = detect_and_record_resets(&mut store, &[s2], t_roll1);
        assert_eq!(e1.len(), 1);
        assert_eq!(e1[0].kind, ResetKind::Scheduled);
        assert!(should_alert_on_reset(&e1[0]));

        let t_roll2 = rep2 + 60.0;
        let s3 = make_snap("p1", "Main", true, t_roll2, "Claude & GPT", "cw", "weekly", 0.9997, Some(rep3));
        let e2 = detect_and_record_resets(&mut store, &[s3], t_roll2);
        assert_eq!(e2.len(), 1);
        assert_eq!(e2[0].kind, ResetKind::Scheduled);
        assert_ne!(e1[0].event_id, e2[0].event_id);
        assert_eq!(store.events.len(), 2);
    }

    #[test]
    fn weekly_mid_week_cycle_reset_while_idle_emits_early() {
        let mut store = ResetStore::default();
        let rep = T0 + 4.0 * 86_400.0;
        let s1 = make_snap("p1", "Main", true, T0, "Gemini 4 Argon", "aw", "weekly", 0.9998, Some(rep));
        assert!(detect_and_record_resets(&mut store, &[s1], T0).is_empty());

        let s2 = make_snap("p1", "Main", true, T0 + 600.0, "Gemini 4 Argon", "aw", "weekly", 0.9995, Some(rep + 3.0 * 86_400.0));
        let emitted = detect_and_record_resets(&mut store, &[s2], T0 + 600.0);
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].kind, ResetKind::Early);
        assert!(should_alert_on_reset(&emitted[0]));
    }

    #[test]
    fn weekly_mid_week_reset_with_spend_before_poll_emits_early() {
        let mut store = ResetStore::default();
        let rep = T0 + 2.0 * 86_400.0;
        let s1 = make_snap("p1", "Main", true, T0, "Claude & GPT", "cw", "weekly", 0.10, Some(rep));
        assert!(detect_and_record_resets(&mut store, &[s1], T0).is_empty());

        let s2 = make_snap("p1", "Main", true, T0 + 600.0, "Claude & GPT", "cw", "weekly", 0.15, Some(rep + 5.0 * 86_400.0));
        let emitted = detect_and_record_resets(&mut store, &[s2], T0 + 600.0);
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].kind, ResetKind::Early);
        assert!(should_alert_on_reset(&emitted[0]));
    }

    #[test]
    fn scheduled_reset_after_prev_reset_epoch_and_notify_rules() {
        let mut store = ResetStore::default();
        let rep_5h = T0 + 3600.0;
        let rep_wk = T0 + 3600.0;
        let s1_5h = make_snap("p1", "Main", true, T0, "Gemini Models", "g5", "5h", 0.20, Some(rep_5h));
        let s1_wk = make_snap("p1", "Main", true, T0, "Claude & GPT", "cw", "weekly", 0.20, Some(rep_wk));
        let _ = detect_and_record_resets(&mut store, &[s1_5h, s1_wk], T0);

        let t_after = rep_5h + 60.0;
        let s2_5h = make_snap("p1", "Main", true, t_after, "Gemini Models", "g5", "5h", 0.99, Some(t_after + 18_000.0));
        let s2_wk = make_snap("p1", "Main", true, t_after, "Claude & GPT", "cw", "weekly", 0.99, Some(t_after + 604_800.0));
        let emitted = detect_and_record_resets(&mut store, &[s2_5h, s2_wk], t_after);
        assert_eq!(emitted.len(), 1);

        let ev_wk = &emitted[0];
        assert_eq!(ev_wk.bucket_id, "cw");
        assert_eq!(ev_wk.kind, ResetKind::Scheduled);
        assert!(should_alert_on_reset(ev_wk));
    }

    #[test]
    fn shift_detection_and_no_notify() {
        let mut store = ResetStore::default();
        let s1 = make_snap("p1", "Main", true, T0, "Gemini Models", "gw", "weekly", 0.80, Some(T0 + 86_400.0));
        let _ = detect_and_record_resets(&mut store, &[s1], T0);

        let s2 = make_snap("p1", "Main", true, T0 + 300.0, "Gemini Models", "gw", "weekly", 0.80, Some(T0 + 86_400.0 + 7200.0));
        let emitted = detect_and_record_resets(&mut store, &[s2], T0 + 300.0);
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].kind, ResetKind::Shift);
        assert!(!should_alert_on_reset(&emitted[0]));
    }

    #[test]
    fn high_recovery_rule_detects_871_to_9998_early() {
        let mut store = ResetStore::default();
        let s1 = make_snap("p1", "Main", true, T0, "Gemini Models", "gw", "weekly", 0.871, Some(T0 + 86_400.0));
        let _ = detect_and_record_resets(&mut store, &[s1], T0);

        let s2 = make_snap("p1", "Main", true, T0 + 300.0, "Gemini Models", "gw", "weekly", 0.9998, Some(T0 + 604_800.0));
        let emitted = detect_and_record_resets(&mut store, &[s2], T0 + 300.0);
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].kind, ResetKind::Early);
    }

    #[test]
    fn delta_20_triggers_but_delta_10_does_not() {
        let mut store = ResetStore::default();
        let s1 = make_snap("p1", "Main", true, T0, "Gemini Models", "gw", "weekly", 0.40, Some(T0 + 86_400.0));
        let _ = detect_and_record_resets(&mut store, &[s1], T0);

        let s2_small = make_snap("p1", "Main", true, T0 + 300.0, "Gemini Models", "gw", "weekly", 0.50, Some(T0 + 86_400.0));
        assert!(detect_and_record_resets(&mut store, &[s2_small], T0 + 300.0).is_empty());

        let s3 = make_snap("p1", "Main", true, T0 + 600.0, "Gemini Models", "gw", "weekly", 0.40, Some(T0 + 86_400.0));
        assert!(detect_and_record_resets(&mut store, &[s3], T0 + 600.0).is_empty());

        let s4_big = make_snap("p1", "Main", true, T0 + 900.0, "Gemini Models", "gw", "weekly", 0.60, Some(T0 + 86_400.0));
        let emitted = detect_and_record_resets(&mut store, &[s4_big], T0 + 900.0);
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].kind, ResetKind::Early);
    }

    #[test]
    fn stale_out_of_order_snapshot_is_ignored() {
        let mut store = ResetStore::default();
        let s1 = make_snap("p1", "Main", true, T0 + 1000.0, "Gemini Models", "gw", "weekly", 0.30, Some(T0 + 86_400.0));
        let _ = detect_and_record_resets(&mut store, &[s1], T0 + 1000.0);

        let stale = make_snap("p1", "Main", true, T0 + 500.0, "Gemini Models", "gw", "weekly", 0.99, Some(T0 + 604_800.0));
        let emitted = detect_and_record_resets(&mut store, &[stale], T0 + 1200.0);
        assert!(emitted.is_empty());
        assert!(store.events.is_empty());
        let key = ("p1".to_string(), "Gemini Models".to_string(), "gw".to_string());
        assert!((store.baselines[&key].fetched_at_epoch - (T0 + 1000.0)).abs() < f64::EPSILON);
    }

    #[test]
    fn deduplicates_identical_reevaluation() {
        let mut store = ResetStore::default();
        let s1 = make_snap("p1", "Main", true, T0, "Gemini Models", "gw", "weekly", 0.20, Some(T0 + 86_400.0));
        let _ = detect_and_record_resets(&mut store, &[s1.clone()], T0);

        let s2 = make_snap("p1", "Main", true, T0 + 300.0, "Gemini Models", "gw", "weekly", 0.99, Some(T0 + 604_800.0));
        let emitted1 = detect_and_record_resets(&mut store, &[s2.clone()], T0 + 300.0);
        assert_eq!(emitted1.len(), 1);

        // Simulate re-evaluating from the original baseline while event already exists in store.
        let key = ("p1".to_string(), "Gemini Models".to_string(), "gw".to_string());
        store.baselines.insert(
            key,
            BucketBaseline {
                schema_version: RESET_EVENTS_SCHEMA_VERSION,
                profile_id: "p1".to_string(),
                group_name: "Gemini Models".to_string(),
                bucket_id: "gw".to_string(),
                window: "weekly".to_string(),
                remaining_fraction: 0.20,
                reset_epoch: Some(T0 + 86_400.0),
                fetched_at_epoch: T0,
            },
        );
        let emitted2 = detect_and_record_resets(&mut store, &[s2], T0 + 300.0);
        assert!(emitted2.is_empty());
        assert_eq!(store.events.len(), 1);
    }

    #[test]
    fn global_correlation_clusters_and_prevents_chaining() {
        let mk_ev = |id: &str, pid: &str, group: &str, window: &str, ts: f64, kind: ResetKind| ResetEvent {
            schema_version: RESET_EVENTS_SCHEMA_VERSION,
            event_id: id.to_string(),
            kind,
            profile_id: pid.to_string(),
            label: pid.to_string(),
            group_name: group.to_string(),
            bucket_id: "b1".to_string(),
            window: window.to_string(),
            prev_fraction: 0.2,
            new_fraction: 0.99,
            prev_reset_epoch: Some(ts + 5000.0),
            new_reset_epoch: Some(ts + 18_000.0),
            prev_fetched_at_epoch: ts - 300.0,
            detected_at_epoch: ts,
        };

        // 2 profiles within 30m => clustered
        let clustered = vec![
            mk_ev("e1", "p1", "Gemini Models", "5h", T0, ResetKind::Early),
            mk_ev("e2", "p2", "Gemini", "5h", T0 + 1800.0, ResetKind::Early),
        ];
        let cmap = correlate_global_resets(&clustered, 3);
        assert_eq!(
            cmap.get("e1"),
            Some(&GlobalClusterInfo {
                distinct_profiles: 2,
                total_profiles: 3
            })
        );
        assert_eq!(
            cmap.get("e2"),
            Some(&GlobalClusterInfo {
                distinct_profiles: 2,
                total_profiles: 3
            })
        );

        // 2 profiles 40m apart => NOT clustered
        let far = vec![
            mk_ev("e1", "p1", "Gemini Models", "5h", T0, ResetKind::Early),
            mk_ev("e2", "p2", "Gemini Models", "5h", T0 + 2400.0, ResetKind::Early),
        ];
        assert!(correlate_global_resets(&far, 2).is_empty());

        // Chain of 4 profiles each 20m apart => diameter capped at 30m (never 4!)
        let chain = vec![
            mk_ev("c1", "p1", "Gemini Models", "weekly", T0, ResetKind::Early),
            mk_ev("c2", "p2", "Gemini Models", "weekly", T0 + 1200.0, ResetKind::Early),
            mk_ev("c3", "p3", "Gemini Models", "weekly", T0 + 2400.0, ResetKind::Early),
            mk_ev("c4", "p4", "Gemini Models", "weekly", T0 + 3600.0, ResetKind::Early),
        ];
        let chain_map = correlate_global_resets(&chain, 4);
        for id in ["c1", "c2", "c3", "c4"] {
            assert_eq!(chain_map[id].distinct_profiles, 2);
        }

        // Argon vs Gemini do not merge; Scheduled does not cluster
        let mixed = vec![
            mk_ev("m1", "p1", "Gemini 4 Argon", "5h", T0, ResetKind::Early),
            mk_ev("m2", "p2", "Gemini Models", "5h", T0 + 60.0, ResetKind::Early),
            mk_ev("m3", "p3", "Gemini 4 Argon", "5h", T0 + 60.0, ResetKind::Scheduled),
        ];
        assert!(correlate_global_resets(&mixed, 3).is_empty());
    }

    #[test]
    fn retention_90d_and_max_1000_cap() {
        let mut store = ResetStore::default();
        let old_ts = T0 - (91.0 * 86_400.0);
        store.events.push(ResetEvent {
            schema_version: RESET_EVENTS_SCHEMA_VERSION,
            event_id: "old".to_string(),
            kind: ResetKind::Early,
            profile_id: "p1".to_string(),
            label: "Main".to_string(),
            group_name: "Gemini Models".to_string(),
            bucket_id: "gw".to_string(),
            window: "weekly".to_string(),
            prev_fraction: 0.2,
            new_fraction: 0.99,
            prev_reset_epoch: Some(old_ts + 5000.0),
            new_reset_epoch: Some(old_ts + 604_800.0),
            prev_fetched_at_epoch: old_ts - 300.0,
            detected_at_epoch: old_ts,
        });
        for i in 0..1050usize {
            let ts = T0 - (i as f64) * 60.0;
            store.events.push(ResetEvent {
                schema_version: RESET_EVENTS_SCHEMA_VERSION,
                event_id: format!("ev-{i:04}"),
                kind: ResetKind::Scheduled,
                profile_id: "p1".to_string(),
                label: "Main".to_string(),
                group_name: "Gemini Models".to_string(),
                bucket_id: "gw".to_string(),
                window: "weekly".to_string(),
                prev_fraction: 0.2,
                new_fraction: 0.99,
                prev_reset_epoch: Some(ts - 10.0),
                new_reset_epoch: Some(ts + 604_800.0),
                prev_fetched_at_epoch: ts - 300.0,
                detected_at_epoch: ts,
            });
        }

        let snap = make_snap("p9", "Other", true, T0, "Gemini Models", "gw", "weekly", 0.5, Some(T0 + 86_400.0));
        let _ = detect_and_record_resets(&mut store, &[snap], T0);
        assert_eq!(store.events.len(), MAX_RESET_EVENTS);
        assert!(!store.events.iter().any(|e| e.event_id == "old"));
        assert!(store.events[0].detected_at_epoch >= store.events[MAX_RESET_EVENTS - 1].detected_at_epoch);
    }

    #[test]
    fn persistence_roundtrip_and_malformed_jsonl_resilience() {
        let home = TempHome::new("roundtrip");
        let mut store = ResetStore::default();
        let rep = T0 + 86_400.0;
        let s1 = make_snap("p1", "Main", true, T0, "Gemini Models", "gw", "weekly", 0.20, Some(rep));
        let _ = detect_and_record_resets(&mut store, &[s1], T0);
        let s2 = make_snap("p1", "Main", true, T0 + 300.0, "Gemini Models", "gw", "weekly", 0.99, Some(rep + 604_800.0));
        let emitted = detect_and_record_resets(&mut store, &[s2], T0 + 300.0);
        assert_eq!(emitted.len(), 1);

        save_reset_store(&store, Some(home.path())).expect("save store");
        let loaded = load_reset_store(Some(home.path()));
        assert_eq!(loaded, store);

        // Append corrupted, wrong-schema, and legacy 5h lines; valid weekly records must still load cleanly.
        let file_path = home
            .path()
            .join(".cache")
            .join("agy-tui")
            .join(RESET_EVENTS_FILENAME);
        let mut raw = fs::read_to_string(&file_path).expect("read jsonl");
        raw.push_str("{not valid json\n");
        raw.push_str("{\"kind\":\"e\",\"schema_version\":999,\"event_id\":\"bad\"}\n");
        raw.push_str("{\"kind\":\"b\",\"schema_version\":1,\"profile_id\":\"\",\"group_name\":\"G\",\"bucket_id\":\"b\",\"window\":\"weekly\",\"remaining_fraction\":0.5,\"fetched_at_epoch\":1790000000.0}\n");
        raw.push_str("{\"kind\":\"b\",\"schema_version\":1,\"profile_id\":\"p1\",\"group_name\":\"Gemini Models\",\"bucket_id\":\"g5\",\"window\":\"5h\",\"remaining_fraction\":0.5,\"fetched_at_epoch\":1790000000.0}\n");
        fs::write(&file_path, raw).expect("rewrite jsonl");

        let reloaded = load_reset_store(Some(home.path()));
        assert_eq!(reloaded, store);

        // Simulate reboot + next poll detecting a second event from persisted baseline.
        let mut after_reboot = reloaded;
        let s3 = make_snap("p1", "Main", true, T0 + 600.0, "Gemini Models", "gw", "weekly", 0.15, Some(rep + 604_800.0));
        assert!(detect_and_record_resets(&mut after_reboot, &[s3], T0 + 600.0).is_empty());
        let s4 = make_snap("p1", "Main", true, T0 + 900.0, "Gemini Models", "gw", "weekly", 0.99, Some(rep + 1_209_600.0));
        let emitted2 = detect_and_record_resets(&mut after_reboot, &[s4], T0 + 900.0);
        assert_eq!(emitted2.len(), 1);
        assert_eq!(emitted2[0].kind, ResetKind::Early);
    }

    #[test]
    fn query_and_format_helpers() {
        let mut store = ResetStore::default();
        let s1 = make_snap("p1", "Main", true, T0, "Gemini Models", "gw", "weekly", 0.20, Some(T0 + 86_400.0));
        let _ = detect_and_record_resets(&mut store, &[s1], T0);
        let s2 = make_snap("p1", "Main", true, T0 + 300.0, "Gemini Models", "gw", "weekly", 0.99, Some(T0 + 604_800.0));
        let _ = detect_and_record_resets(&mut store, &[s2], T0 + 300.0);

        assert!(latest_bucket_reset(&store.events, "p1", "Gemini Models", "gw", 600.0, T0 + 500.0).is_some());
        assert!(latest_bucket_reset(&store.events, "p1", "Gemini Models", "gw", 100.0, T0 + 500.0).is_none());
        assert!(has_recent_early_reset(&store.events, "p1", 600.0, T0 + 500.0).is_some());
        assert!(has_recent_early_reset(&store.events, "p2", 600.0, T0 + 500.0).is_none());

        assert_eq!(filter_resets(&store.events, TimeWindow::H24, Some("P1"), true, T0 + 500.0).len(), 1);
        assert!(filter_resets(&store.events, TimeWindow::H24, Some("p2"), true, T0 + 500.0).is_empty());

        assert_eq!(format_relative_ago(T0, T0 + 30.0), "<1m");
        assert_eq!(format_relative_ago(T0, T0 + 300.0), "5m");
        assert_eq!(format_relative_ago(T0, T0 + 7200.0), "2h");
        assert_eq!(format_relative_ago(T0, T0 + 3.0 * 86_400.0), "3d");
        assert_eq!(format_relative_ago(T0, f64::NAN), "—");
        assert_eq!(format_relative_ago(T0, f64::INFINITY), "—");
        assert_eq!(format_relative_ago(T0, f64::NEG_INFINITY), "—");
        assert_eq!(format_relative_ago(f64::NAN, T0), "—");

        let short_win = format_detection_window(T0, T0 + 300.0);
        assert!(short_win.starts_with('[') && short_win.contains(" → ") && short_win.ends_with(']'));
        assert!(!short_win.contains("->"));
        let long_win = format_detection_window(T0, T0 + 1800.0);
        assert!(long_win.contains('/') && long_win.contains(" → "));
    }

    #[test]
    fn exact_15_percent_ieee754_threshold_triggers() {
        // In IEEE-754 f64, 0.35 - 0.20 == 0.14999999999999997.
        let mut store = ResetStore::default();
        let s1 = make_snap("p1", "Main", true, T0, "Gemini Models", "gw", "weekly", 0.20, Some(T0 + 86_400.0));
        let _ = detect_and_record_resets(&mut store, &[s1], T0);
        let s2 = make_snap("p1", "Main", true, T0 + 300.0, "Gemini Models", "gw", "weekly", 0.35, Some(T0 + 86_400.0));
        let emitted = detect_and_record_resets(&mut store, &[s2], T0 + 300.0);
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].kind, ResetKind::Early);
    }

    #[test]
    fn auto_prime_helper_and_count_global_clusters() {
        let mk_ev = |id: &str, pid: &str, group: &str, window: &str, ts: f64, kind: ResetKind, new_frac: f64, new_reset: Option<f64>| ResetEvent {
            schema_version: RESET_EVENTS_SCHEMA_VERSION,
            event_id: id.to_string(),
            kind,
            profile_id: pid.to_string(),
            label: pid.to_string(),
            group_name: group.to_string(),
            bucket_id: "b1".to_string(),
            window: window.to_string(),
            prev_fraction: 0.2,
            new_fraction: new_frac,
            prev_reset_epoch: Some(ts + 5000.0),
            new_reset_epoch: new_reset,
            prev_fetched_at_epoch: ts - 300.0,
            detected_at_epoch: ts,
        };

        assert!(is_likely_auto_prime(&mk_ev("a1", "p1", "G", "wk", T0, ResetKind::Early, 0.99, Some(T0 + 1000.0))));
        assert!(is_likely_auto_prime(&mk_ev("a2", "p1", "G", "wk", T0, ResetKind::Scheduled, 0.95, Some(T0 + 1000.0))));
        assert!(!is_likely_auto_prime(&mk_ev("a3", "p1", "G", "wk", T0, ResetKind::Early, 0.94, Some(T0 + 1000.0))));
        assert!(!is_likely_auto_prime(&mk_ev("a4", "p1", "G", "wk", T0, ResetKind::Early, 1.0, Some(T0 + 1000.0))));
        assert!(!is_likely_auto_prime(&mk_ev("a5", "p1", "G", "wk", T0, ResetKind::Early, 0.99, None)));
        assert!(!is_likely_auto_prime(&mk_ev("a6", "p1", "G", "wk", T0, ResetKind::Shift, 0.99, Some(T0 + 1000.0))));

        let events = vec![
            mk_ev("d1a", "p1", "Gemini Models", "weekly", T0, ResetKind::Early, 0.99, Some(T0 + 10_000.0)),
            mk_ev("d1b", "p2", "Gemini", "weekly", T0 + 1200.0, ResetKind::Early, 0.99, Some(T0 + 10_000.0)),
            mk_ev("d1c", "p3", "Gemini Models", "weekly", T0 + 2400.0, ResetKind::Early, 0.99, Some(T0 + 10_000.0)),
            mk_ev("d1d", "p4", "Gemini Models", "weekly", T0 + 3600.0, ResetKind::Early, 0.99, Some(T0 + 10_000.0)),
            mk_ev("d2a", "p1", "Gemini Models", "weekly", T0 + 86_400.0, ResetKind::Early, 0.99, Some(T0 + 96_400.0)),
            mk_ev("d2b", "p2", "Gemini Models", "weekly", T0 + 86_700.0, ResetKind::Early, 0.99, Some(T0 + 96_400.0)),
            mk_ev("solo", "p1", "Claude & GPT", "5h", T0, ResetKind::Early, 0.99, Some(T0 + 10_000.0)),
            mk_ev("sched", "p2", "Claude & GPT", "5h", T0 + 60.0, ResetKind::Scheduled, 0.99, Some(T0 + 10_000.0)),
        ];
        let clusters = correlate_global_resets(&events, 4);
        let refs: Vec<&ResetEvent> = events.iter().collect();
        // d1: [0, 1200] + [2400, 3600] => 2 clusters; d2: [86400, 86700] => 1 cluster.
        assert_eq!(count_global_clusters(&refs, &clusters), 3);
        let only_d2: Vec<&ResetEvent> = events.iter().filter(|e| e.event_id.starts_with("d2")).collect();
        assert_eq!(count_global_clusters(&only_d2, &clusters), 1);
        assert_eq!(count_global_clusters(&[], &clusters), 0);
    }
}
