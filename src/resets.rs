//! Persistent early weekly quota reset detection, global correlation, and history helpers.
//!
//! Tracks `weekly` quota buckets strictly (skipping noisy `5h` buckets and unprimed
//! `100%` baselines) and stores per-bucket baselines and detected early reset events in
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
pub const EARLY_GRACE_SECS: f64 = 300.0; // 5m before scheduled reset_epoch
pub const FULL_REFILL_PREV_MAX: f64 = 0.90; // baseline must have meaningful burn (<90%)
pub const FULL_REFILL_CURR_MIN: f64 = 0.95; // full-bar bonus refill lands near 100% (>=95%)
pub const HUGE_REFILL_DELTA_MIN: f64 = 0.25; // catch huge refills burned down before next poll
pub const EARLY_CYCLE_SHIFT_SECS: f64 = 86_400.0; // 24h cycle shift
pub const GLOBAL_CORRELATION_SECS: f64 = 1800.0; // 30m bounded diameter
pub const MAX_RESET_FILE_BYTES: u64 = 4 * 1024 * 1024; // 4 MB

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

/// Every persisted `ResetEvent` is strictly an early weekly quota reset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResetEvent {
    pub schema_version: u32,
    pub event_id: String,
    pub profile_id: String,
    pub label: String,
    pub group_name: String,
    pub bucket_id: String,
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

/// Persistent store of weekly baselines and detected early reset events.
///
/// Ordering invariant: `events` is always kept sorted newest-first
/// (`detected_at_epoch` descending, tie-broken by `event_id` descending),
/// pruned to `RESET_RETENTION_SECS` during detection, and capped at `MAX_RESET_EVENTS`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ResetStore {
    pub baselines: BTreeMap<BaselineKey, BucketBaseline>,
    pub events: Vec<ResetEvent>,
}

/// Tolerant wire representation for JSONL event lines: accepts new minimalist early
/// weekly records and legacy `reset_kind:"early"` + `window:"weekly"` records, while
/// skipping legacy `scheduled`, `shift`, and `5h` lines cleanly.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireResetEvent {
    schema_version: u32,
    event_id: String,
    #[serde(default, skip_serializing)]
    reset_kind: Option<String>,
    profile_id: String,
    #[serde(default)]
    label: String,
    group_name: String,
    bucket_id: String,
    #[serde(default, skip_serializing)]
    window: Option<String>,
    prev_fraction: f64,
    new_fraction: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev_reset_epoch: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    new_reset_epoch: Option<f64>,
    prev_fetched_at_epoch: f64,
    detected_at_epoch: f64,
}

#[derive(Serialize)]
struct WireResetEventRef<'a> {
    schema_version: u32,
    event_id: &'a str,
    profile_id: &'a str,
    label: &'a str,
    group_name: &'a str,
    bucket_id: &'a str,
    prev_fraction: f64,
    new_fraction: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    prev_reset_epoch: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_reset_epoch: Option<f64>,
    prev_fetched_at_epoch: f64,
    detected_at_epoch: f64,
}

impl<'a> From<&'a ResetEvent> for WireResetEventRef<'a> {
    fn from(e: &'a ResetEvent) -> Self {
        Self {
            schema_version: e.schema_version,
            event_id: &e.event_id,
            profile_id: &e.profile_id,
            label: &e.label,
            group_name: &e.group_name,
            bucket_id: &e.bucket_id,
            prev_fraction: e.prev_fraction,
            new_fraction: e.new_fraction,
            prev_reset_epoch: e.prev_reset_epoch,
            new_reset_epoch: e.new_reset_epoch,
            prev_fetched_at_epoch: e.prev_fetched_at_epoch,
            detected_at_epoch: e.detected_at_epoch,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind")]
enum ResetRecord {
    #[serde(rename = "b")]
    Baseline(BucketBaseline),
    #[serde(rename = "e")]
    Event(WireResetEvent),
}

#[derive(Serialize)]
#[serde(tag = "kind")]
enum ResetRecordRef<'a> {
    #[serde(rename = "b")]
    Baseline(&'a BucketBaseline),
    #[serde(rename = "e")]
    Event(WireResetEventRef<'a>),
}

fn is_weekly_window(window: &str) -> bool {
    window.trim().eq_ignore_ascii_case("weekly")
}

fn sanitize_baseline(raw: BucketBaseline) -> Option<BucketBaseline> {
    if raw.schema_version != RESET_EVENTS_SCHEMA_VERSION || !raw.remaining_fraction.is_finite() {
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
    Some(BucketBaseline {
        schema_version: RESET_EVENTS_SCHEMA_VERSION,
        profile_id,
        group_name,
        bucket_id,
        window,
        remaining_fraction: safe_fraction(raw.remaining_fraction),
        reset_epoch: safe_epoch(raw.reset_epoch),
        fetched_at_epoch,
    })
}

fn sanitize_wire_event(raw: WireResetEvent) -> Option<ResetEvent> {
    if raw.schema_version != RESET_EVENTS_SCHEMA_VERSION {
        return None;
    }
    if let Some(ref k) = raw.reset_kind {
        if !k.trim().eq_ignore_ascii_case("early") {
            return None;
        }
    }
    if let Some(ref w) = raw.window {
        if !is_weekly_window(w) {
            return None;
        }
    }
    if !raw.prev_fraction.is_finite() || !raw.new_fraction.is_finite() {
        return None;
    }
    let event_id = sanitize_terminal_text(&raw.event_id, 160);
    let profile_id = sanitize_terminal_text(&raw.profile_id, 64);
    let label_raw = sanitize_terminal_text(&raw.label, 64);
    let group_name = sanitize_terminal_text(&raw.group_name, 80);
    let bucket_id = sanitize_terminal_text(&raw.bucket_id, 64);
    if event_id.is_empty() || profile_id.is_empty() || group_name.is_empty() || bucket_id.is_empty()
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
        profile_id,
        label,
        group_name,
        bucket_id,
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
    let prev_pct_str = ((safe_fraction(prev_fraction) * 100.0).round() as u8).to_string();
    let new_pct_str = ((safe_fraction(new_fraction) * 100.0).round() as u8).to_string();
    let prev_fetched_str = (prev_fetched_at_epoch.round() as i64).to_string();

    let fields = [
        profile_id.as_bytes(),
        group_name.as_bytes(),
        bucket_id.as_bytes(),
        b"early",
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

/// Compare healthy quota snapshots against stored `weekly` baselines, record newly
/// detected early weekly resets into `store`, update baselines (including normal
/// end-of-week rollovers), prune legacy non-weekly baselines and expired events, and
/// return `(new_events, changed)` so callers can skip persistence when `store` was untouched.
pub fn detect_and_record_resets_dirty(
    store: &mut ResetStore,
    snapshots: &[AccountSnapshot],
    now_epoch: f64,
) -> (Vec<ResetEvent>, bool) {
    let mut changed = false;
    let before_retain = store.baselines.len();
    store.baselines.retain(|_, b| is_weekly_window(&b.window));
    if store.baselines.len() != before_retain {
        changed = true;
    }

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
                let curr_reset_epoch = safe_epoch(bucket.reset_epoch);
                let key = (profile_id.clone(), group_name.clone(), bucket_id.clone());

                let next_baseline = BucketBaseline {
                    schema_version: RESET_EVENTS_SCHEMA_VERSION,
                    profile_id: profile_id.clone(),
                    group_name: group_name.clone(),
                    bucket_id: bucket_id.clone(),
                    window,
                    remaining_fraction: curr_frac,
                    reset_epoch: curr_reset_epoch,
                    fetched_at_epoch: detected_at,
                };

                let Some(prev) = store.baselines.get(&key) else {
                    store.baselines.insert(key, next_baseline);
                    changed = true;
                    continue;
                };

                // Ignore stale out-of-order snapshots without overwriting newer baselines.
                if detected_at < prev.fetched_at_epoch {
                    continue;
                }

                // Never emit on unprimed 100% -> 99.98% priming; advance baseline silently.
                if prev.remaining_fraction < 1.0 {
                    let prev_frac = prev.remaining_fraction;
                    let is_before_reset = prev
                        .reset_epoch
                        .is_some_and(|rep| detected_at < rep - EARLY_GRACE_SECS);
                    let delta = curr_frac - prev_frac;
                    let is_full_refill =
                        prev_frac < FULL_REFILL_PREV_MAX && curr_frac >= FULL_REFILL_CURR_MIN;
                    let is_huge_jump = delta >= HUGE_REFILL_DELTA_MIN - 1e-6;
                    let is_early_cycle_shift = match (prev.reset_epoch, curr_reset_epoch) {
                        (Some(p), Some(n)) => {
                            n - p >= EARLY_CYCLE_SHIFT_SECS
                                && (curr_frac >= FULL_REFILL_CURR_MIN || delta > 0.0)
                        }
                        _ => false,
                    };

                    if is_before_reset && (is_full_refill || is_huge_jump || is_early_cycle_shift) {
                        let event_id = compute_event_id(
                            &profile_id,
                            &group_name,
                            &bucket_id,
                            prev.reset_epoch,
                            curr_reset_epoch,
                            prev.remaining_fraction,
                            curr_frac,
                            prev.fetched_at_epoch,
                        );
                        if seen_ids.insert(event_id.clone()) {
                            let ev = ResetEvent {
                                schema_version: RESET_EVENTS_SCHEMA_VERSION,
                                event_id,
                                profile_id: profile_id.clone(),
                                label: label.clone(),
                                group_name: group_name.clone(),
                                bucket_id: bucket_id.clone(),
                                prev_fraction: prev.remaining_fraction,
                                new_fraction: curr_frac,
                                prev_reset_epoch: prev.reset_epoch,
                                new_reset_epoch: curr_reset_epoch,
                                prev_fetched_at_epoch: prev.fetched_at_epoch,
                                detected_at_epoch: detected_at,
                            };
                            store.events.push(ev.clone());
                            new_events.push(ev);
                            changed = true;
                        }
                    }
                }

                if *prev != next_baseline {
                    store.baselines.insert(key, next_baseline);
                    changed = true;
                }
            }
        }
    }

    let before_ev_len = store.events.len();
    sort_and_cap_events(&mut store.events, Some(effective_now));
    if store.events.len() != before_ev_len {
        changed = true;
    }
    sort_and_cap_events(&mut new_events, Some(effective_now));
    let before_b_len = store.baselines.len();
    cap_baselines(&mut store.baselines);
    if store.baselines.len() != before_b_len {
        changed = true;
    }
    (new_events, changed)
}

/// Compare healthy quota snapshots against stored `weekly` baselines, record newly
/// detected early weekly resets into `store`, update baselines (including normal
/// end-of-week rollovers), prune legacy non-weekly baselines and expired events, and
/// return the newly emitted early resets (newest-first).
pub fn detect_and_record_resets(
    store: &mut ResetStore,
    snapshots: &[AccountSnapshot],
    now_epoch: f64,
) -> Vec<ResetEvent> {
    detect_and_record_resets_dirty(store, snapshots, now_epoch).0
}

/// Correlate early weekly resets across distinct profiles within `GLOBAL_CORRELATION_SECS`
/// (30m) for the same normalized group key. Uses a bounded-diameter sliding window so
/// events cannot transitively chain across hours or days.
pub fn correlate_global_resets(
    events: &[ResetEvent],
    total_profiles: usize,
) -> BTreeMap<String, GlobalClusterInfo> {
    let mut grouped: BTreeMap<String, Vec<&ResetEvent>> = BTreeMap::new();
    for ev in events {
        grouped
            .entry(normalize_group_key(&ev.group_name))
            .or_default()
            .push(ev);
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
            let profiles: BTreeSet<&str> = window_slice
                .iter()
                .map(|ev| ev.profile_id.as_str())
                .collect();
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

/// Count distinct global reset clusters represented among `events`, grouping clustered
/// events by normalized group key within a bounded-diameter `GLOBAL_CORRELATION_SECS` window.
pub fn count_global_clusters(
    events: &[&ResetEvent],
    clusters: &BTreeMap<String, GlobalClusterInfo>,
) -> usize {
    let mut grouped: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    for ev in events {
        if !clusters.contains_key(&ev.event_id) {
            continue;
        }
        grouped
            .entry(normalize_group_key(&ev.group_name))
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

struct BonusWave {
    anchor_t: f64,
    keys: BTreeSet<BaselineKey>,
}

/// Count distinct bonus reset waves represented among `events` using earliest-compatible
/// hybrid wave assignment: an event joins the oldest wave whose anchor either falls after
/// the event's `prev_fetched_at_epoch` (offline recovery spanning that wave) or lies within
/// `GLOBAL_CORRELATION_SECS` (30m), provided the same `(profile_id, group_name, bucket_id)`
/// is not already in that wave.
pub fn count_bonus_waves(events: &[&ResetEvent]) -> usize {
    let mut ordered: Vec<&ResetEvent> = events.to_vec();
    ordered.sort_by(|a, b| {
        a.detected_at_epoch
            .total_cmp(&b.detected_at_epoch)
            .then_with(|| a.event_id.cmp(&b.event_id))
    });

    let mut waves: Vec<BonusWave> = Vec::new();
    for ev in ordered {
        let key = (
            ev.profile_id.clone(),
            ev.group_name.clone(),
            ev.bucket_id.clone(),
        );
        let matched = waves.iter_mut().find(|w| {
            !w.keys.contains(&key)
                && (ev.prev_fetched_at_epoch < w.anchor_t
                    || ev.detected_at_epoch - w.anchor_t <= GLOBAL_CORRELATION_SECS)
        });
        if let Some(wave) = matched {
            wave.keys.insert(key);
        } else {
            let mut keys = BTreeSet::new();
            keys.insert(key);
            waves.push(BonusWave {
                anchor_t: ev.detected_at_epoch,
                keys,
            });
        }
    }
    waves.len()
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

/// Return the most recent early weekly reset for `(profile_id, group_name, bucket_id)`
/// within `max_age_secs`.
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

/// Return the most recent early weekly reset for `profile_id` within `max_age_secs`.
pub fn has_recent_early_reset<'a>(
    events: &'a [ResetEvent],
    profile_id: &str,
    max_age_secs: f64,
    now_epoch: f64,
) -> Option<&'a ResetEvent> {
    events
        .iter()
        .filter(|e| {
            e.profile_id == profile_id && (now_epoch - e.detected_at_epoch) <= max_age_secs
        })
        .max_by(|a, b| {
            a.detected_at_epoch
                .total_cmp(&b.detected_at_epoch)
                .then_with(|| a.event_id.cmp(&b.event_id))
        })
}

/// Filter early reset events by time window and optional profile ID (case-insensitive).
/// Returns references sorted newest-first.
pub fn filter_resets<'a>(
    events: &'a [ResetEvent],
    window: TimeWindow,
    profile_filter: Option<&str>,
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
        .collect();
    out.sort_by(|a, b| {
        b.detected_at_epoch
            .total_cmp(&a.detected_at_epoch)
            .then_with(|| b.event_id.cmp(&a.event_id))
    });
    out
}

/// Load the persistent reset store from `~/.cache/agy-tui/reset-events.jsonl`, returning
/// `Ok(ResetStore::default())` only when the file does not exist yet and `Err` on real
/// read/security/oversize errors so callers never overwrite persisted history after a read failure.
pub fn try_load_reset_store(real_home: Option<&Path>) -> Result<ResetStore, SecurityError> {
    let cache_dir = get_safe_persistent_cache_dir(real_home)?;
    let Some(bytes) = safe_read_bytes(&cache_dir, RESET_EVENTS_FILENAME, MAX_RESET_FILE_BYTES)?
    else {
        return Ok(ResetStore::default());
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
                if let Some(e) = sanitize_wire_event(raw_e) {
                    if seen_ids.insert(e.event_id.clone()) {
                        store.events.push(e);
                    }
                }
            }
        }
    }

    sort_and_cap_events(&mut store.events, None);
    cap_baselines(&mut store.baselines);
    Ok(store)
}

/// Load the persistent reset store from `~/.cache/agy-tui/reset-events.jsonl` for read-only
/// callers, falling back to an empty store on missing files or errors.
pub fn load_reset_store(real_home: Option<&Path>) -> ResetStore {
    try_load_reset_store(real_home).unwrap_or_default()
}

/// Atomically persist the reset store to `~/.cache/agy-tui/reset-events.jsonl` (`0600`).
pub fn save_reset_store(store: &ResetStore, real_home: Option<&Path>) -> Result<(), SecurityError> {
    let cache_dir = get_safe_persistent_cache_dir(real_home)?;
    let mut baseline_refs: Vec<&BucketBaseline> = store.baselines.values().collect();
    if baseline_refs.len() > MAX_RESET_BASELINES {
        baseline_refs.sort_by(|a, b| {
            a.fetched_at_epoch.total_cmp(&b.fetched_at_epoch).then_with(|| {
                (&a.profile_id, &a.group_name, &a.bucket_id)
                    .cmp(&(&b.profile_id, &b.group_name, &b.bucket_id))
            })
        });
        let excess = baseline_refs.len().saturating_sub(MAX_RESET_BASELINES);
        baseline_refs.drain(..excess);
        baseline_refs.sort_by(|a, b| {
            (&a.profile_id, &a.group_name, &a.bucket_id)
                .cmp(&(&b.profile_id, &b.group_name, &b.bucket_id))
        });
    }

    let mut event_refs: Vec<&ResetEvent> = store.events.iter().collect();
    event_refs.sort_by(|a, b| {
        b.detected_at_epoch
            .total_cmp(&a.detected_at_epoch)
            .then_with(|| b.event_id.cmp(&a.event_id))
    });
    event_refs.truncate(MAX_RESET_EVENTS);

    let mut out = Vec::with_capacity((baseline_refs.len() + event_refs.len()) * 220);
    for baseline in baseline_refs {
        let rec = ResetRecordRef::Baseline(baseline);
        serde_json::to_writer(&mut out, &rec)
            .map_err(|e| SecurityError(format!("Failed serializing reset baseline: {e}")))?;
        out.push(b'\n');
    }
    for event in event_refs {
        let prev_len = out.len();
        let rec = ResetRecordRef::Event(WireResetEventRef::from(event));
        serde_json::to_writer(&mut out, &rec)
            .map_err(|e| SecurityError(format!("Failed serializing reset event: {e}")))?;
        out.push(b'\n');
        if out.len() as u64 > MAX_RESET_FILE_BYTES {
            out.truncate(prev_len);
            break;
        }
    }

    atomic_write_jsonl(&cache_dir, RESET_EVENTS_FILENAME, &out)?;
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

    #[allow(clippy::too_many_arguments)]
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
    fn first_seed_5h_offline_and_unprimed_emit_nothing() {
        let mut store = ResetStore::default();
        // First seed weekly
        let s1 = make_snap("p1", "Main", true, T0, "Gemini Models", "gw", "weekly", 0.40, Some(T0 + 86_400.0));
        assert!(detect_and_record_resets(&mut store, &[s1], T0).is_empty());
        assert_eq!(store.baselines.len(), 1);

        // 5h ignored completely
        let s5 = make_snap("p1", "Main", true, T0, "Gemini Models", "g5", "5h", 0.20, Some(T0 + 7200.0));
        assert!(detect_and_record_resets(&mut store, &[s5], T0).is_empty());
        let s5_refill = make_snap("p1", "Main", true, T0 + 300.0, "Gemini Models", "g5", "5h", 1.0, Some(T0 + 18_300.0));
        assert!(detect_and_record_resets(&mut store, &[s5_refill], T0 + 300.0).is_empty());
        assert_eq!(store.baselines.len(), 1);

        // Offline preserves baseline
        let offline = make_snap("p1", "Main", false, T0 + 300.0, "Gemini Models", "gw", "weekly", 0.0, None);
        assert!(detect_and_record_resets(&mut store, &[offline], T0 + 300.0).is_empty());
        let key = ("p1".to_string(), "Gemini Models".to_string(), "gw".to_string());
        assert!((store.baselines[&key].remaining_fraction - 0.40).abs() < f64::EPSILON);

        // Unprimed 1.0 -> 0.9998 priming emits nothing
        let u1 = make_snap("p2", "Alt", true, T0, "Gemini Models", "gw", "weekly", 1.0, None);
        assert!(detect_and_record_resets(&mut store, &[u1], T0).is_empty());
        let u2 = make_snap("p2", "Alt", true, T0 + 300.0, "Gemini Models", "gw", "weekly", 0.9998, Some(T0 + 604_800.0));
        assert!(detect_and_record_resets(&mut store, &[u2], T0 + 300.0).is_empty());
        assert!(store.events.is_empty());

        // Stale out-of-order snapshot ignored
        let stale = make_snap("p1", "Main", true, T0 - 100.0, "Gemini Models", "gw", "weekly", 0.99, Some(T0 + 604_800.0));
        assert!(detect_and_record_resets(&mut store, &[stale], T0 + 600.0).is_empty());
        assert!(store.events.is_empty());
    }

    #[test]
    fn early_refill_without_reset_time_change_catches_full_bar_and_huge_not_bounces() {
        let mut store = ResetStore::default();
        let rep = T0 + 3.0 * 86_400.0;

        // Real-world rolling/retry refund bounce (+1.53%, unchanged reset_epoch) emits NO event.
        let b0 = make_snap(
            "agy3",
            "agy3",
            true,
            T0,
            "Gemini Models",
            "gemini-weekly",
            "weekly",
            0.729_062_378_406_524_7,
            Some(rep),
        );
        let _ = detect_and_record_resets(&mut store, &[b0], T0);
        let b1 = make_snap(
            "agy3",
            "agy3",
            true,
            T0 + 125.0,
            "Gemini Models",
            "gemini-weekly",
            "weekly",
            0.744_313_716_888_427_7,
            Some(rep),
        );
        assert!(detect_and_record_resets(&mut store, &[b1], T0 + 125.0).is_empty());

        // Mid-bar bounce (+15%, unchanged reset_epoch) emits NO event.
        let m0 = make_snap("p_mid", "Mid", true, T0, "Gemini Models", "gw", "weekly", 0.50, Some(rep));
        let _ = detect_and_record_resets(&mut store, &[m0], T0);
        let m1 = make_snap("p_mid", "Mid", true, T0 + 300.0, "Gemini Models", "gw", "weekly", 0.65, Some(rep));
        assert!(detect_and_record_resets(&mut store, &[m1], T0 + 300.0).is_empty());

        // Full-bar bonus refills with SAME reset_epoch trigger EARLY.
        for (pid, prev_f, curr_f) in [
            ("p_near", 0.871, 0.9998),
            ("p_empty", 0.05, 1.0),
            ("p_primed", 0.20, 0.96),
            ("p_huge_burned", 0.05, 0.60),
        ] {
            let s1 = make_snap(pid, pid, true, T0, "Gemini Models", "gw", "weekly", prev_f, Some(rep));
            let _ = detect_and_record_resets(&mut store, &[s1], T0);
            let s2 = make_snap(pid, pid, true, T0 + 600.0, "Gemini Models", "gw", "weekly", curr_f, Some(rep));
            let emitted = detect_and_record_resets(&mut store, &[s2], T0 + 600.0);
            assert_eq!(emitted.len(), 1, "{pid}: {prev_f} -> {curr_f} should trigger");
            assert_eq!(emitted[0].prev_reset_epoch, emitted[0].new_reset_epoch);
            assert!((emitted[0].new_fraction - curr_f).abs() < 1e-9);
        }
    }

    #[test]
    fn early_cycle_shift_and_normal_end_of_week_rollover() {
        let mut store = ResetStore::default();
        let rep = T0 + 4.0 * 86_400.0;
        let s1 = make_snap("p1", "Main", true, T0, "Gemini 4 Argon", "aw", "weekly", 0.9998, Some(rep));
        assert!(detect_and_record_resets(&mut store, &[s1], T0).is_empty());

        // Idle near-100% mid-week cycle shift (>= 24h) emits early reset.
        let s2 = make_snap("p1", "Main", true, T0 + 600.0, "Gemini 4 Argon", "aw", "weekly", 0.9995, Some(rep + 3.0 * 86_400.0));
        assert_eq!(detect_and_record_resets(&mut store, &[s2], T0 + 600.0).len(), 1);

        // Early cycle shift after heavy spend (delta >= 0) emits early reset.
        let c1 = make_snap("p2", "Alt", true, T0, "Claude & GPT", "cw", "weekly", 0.10, Some(rep));
        assert!(detect_and_record_resets(&mut store, &[c1], T0).is_empty());
        let c2 = make_snap("p2", "Alt", true, T0 + 600.0, "Claude & GPT", "cw", "weekly", 0.105, Some(rep + 5.0 * 86_400.0));
        assert_eq!(detect_and_record_resets(&mut store, &[c2], T0 + 600.0).len(), 1);

        // Normal end-of-week rollover (at/after rep - 5m) emits NO event, updates baseline.
        let r1 = make_snap("p3", "Norm", true, T0, "Gemini Models", "gw", "weekly", 0.20, Some(T0 + 3600.0));
        assert!(detect_and_record_resets(&mut store, &[r1], T0).is_empty());
        let t_roll = T0 + 3660.0;
        let r2 = make_snap("p3", "Norm", true, t_roll, "Gemini Models", "gw", "weekly", 0.999, Some(t_roll + 604_800.0));
        assert!(detect_and_record_resets(&mut store, &[r2], t_roll).is_empty());
        let rkey = ("p3".to_string(), "Gemini Models".to_string(), "gw".to_string());
        assert!((store.baselines[&rkey].remaining_fraction - 0.999).abs() < 1e-9);
    }

    #[test]
    fn small_schedule_shift_without_refill_emits_nothing() {
        let mut store = ResetStore::default();
        let s1 = make_snap("p1", "Main", true, T0, "Gemini Models", "gw", "weekly", 0.80, Some(T0 + 86_400.0));
        let _ = detect_and_record_resets(&mut store, &[s1], T0);
        let s2 = make_snap("p1", "Main", true, T0 + 300.0, "Gemini Models", "gw", "weekly", 0.80, Some(T0 + 86_400.0 + 7200.0));
        assert!(detect_and_record_resets(&mut store, &[s2], T0 + 300.0).is_empty());
    }

    #[test]
    fn legacy_jsonl_keeps_v1_weekly_baselines_and_early_events_skips_others() {
        let home = TempHome::new("legacy-jsonl");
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
            "{\"kind\":\"e\",\"schema_version\":1,\"event_id\":\"old-sched\",\"reset_kind\":\"scheduled\",\"profile_id\":\"p1\",\"label\":\"Main\",\"group_name\":\"Gemini Models\",\"bucket_id\":\"gw\",\"window\":\"weekly\",\"prev_fraction\":0.2,\"new_fraction\":1.0,\"prev_reset_epoch\":1790003600.0,\"new_reset_epoch\":1790608400.0,\"prev_fetched_at_epoch\":1790000000.0,\"detected_at_epoch\":1790003700.0}",
            "{\"kind\":\"e\",\"schema_version\":1,\"event_id\":\"old-shift\",\"reset_kind\":\"shift\",\"profile_id\":\"p1\",\"label\":\"Main\",\"group_name\":\"Gemini Models\",\"bucket_id\":\"gw\",\"window\":\"weekly\",\"prev_fraction\":0.5,\"new_fraction\":0.5,\"prev_reset_epoch\":1790500000.0,\"new_reset_epoch\":1790507200.0,\"prev_fetched_at_epoch\":1790000000.0,\"detected_at_epoch\":1790000300.0}",
            "{\"kind\":\"e\",\"schema_version\":1,\"event_id\":\"old-5h\",\"reset_kind\":\"early\",\"profile_id\":\"p1\",\"label\":\"Main\",\"group_name\":\"Gemini Models\",\"bucket_id\":\"g5\",\"window\":\"5h\",\"prev_fraction\":0.2,\"new_fraction\":1.0,\"prev_reset_epoch\":1790007200.0,\"new_reset_epoch\":1790018000.0,\"prev_fetched_at_epoch\":1790000000.0,\"detected_at_epoch\":1790000300.0}",
            "{\"kind\":\"e\",\"schema_version\":1,\"event_id\":\"keep-wk\",\"reset_kind\":\"early\",\"profile_id\":\"p1\",\"label\":\"Main\",\"group_name\":\"Gemini Models\",\"bucket_id\":\"gw\",\"window\":\"weekly\",\"prev_fraction\":0.2,\"new_fraction\":0.99,\"prev_reset_epoch\":1790500000.0,\"new_reset_epoch\":1790600000.0,\"prev_fetched_at_epoch\":1790000000.0,\"detected_at_epoch\":1790000300.0}",
            "{broken json",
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

        // Re-save emits minimalist event JSON without reset_kind or window.
        save_reset_store(&loaded, Some(home.path())).expect("save store");
        let saved_text = fs::read_to_string(&file_path).expect("read saved jsonl");
        let ev_line = saved_text.lines().find(|l| l.contains("\"kind\":\"e\"")).expect("event line");
        assert!(!ev_line.contains("reset_kind"));
        assert!(!ev_line.contains("\"window\""));
        assert_eq!(load_reset_store(Some(home.path())), loaded);
    }

    #[test]
    fn deduplicates_and_enforces_retention_and_cap() {
        let mut store = ResetStore::default();
        let rep = T0 + 86_400.0;
        let s1 = make_snap("p1", "Main", true, T0, "Gemini Models", "gw", "weekly", 0.20, Some(rep));
        let _ = detect_and_record_resets(&mut store, &[s1], T0);
        let s2 = make_snap("p1", "Main", true, T0 + 300.0, "Gemini Models", "gw", "weekly", 0.99, Some(rep + 604_800.0));
        assert_eq!(detect_and_record_resets(&mut store, std::slice::from_ref(&s2), T0 + 300.0).len(), 1);

        // Re-evaluating from identical baseline deduplicates by event_id.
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
                reset_epoch: Some(rep),
                fetched_at_epoch: T0,
            },
        );
        assert!(detect_and_record_resets(&mut store, &[s2], T0 + 300.0).is_empty());

        // Old (>90d) evicted and count capped at MAX_RESET_EVENTS.
        let old_ts = T0 - 91.0 * 86_400.0;
        store.events.push(ResetEvent {
            schema_version: RESET_EVENTS_SCHEMA_VERSION,
            event_id: "old".to_string(),
            profile_id: "p1".to_string(),
            label: "Main".to_string(),
            group_name: "Gemini Models".to_string(),
            bucket_id: "gw".to_string(),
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
                profile_id: "p1".to_string(),
                label: "Main".to_string(),
                group_name: "Gemini Models".to_string(),
                bucket_id: "gw".to_string(),
                prev_fraction: 0.2,
                new_fraction: 0.99,
                prev_reset_epoch: Some(ts + 5000.0),
                new_reset_epoch: Some(ts + 604_800.0),
                prev_fetched_at_epoch: ts - 300.0,
                detected_at_epoch: ts,
            });
        }
        let s3 = make_snap("p9", "Other", true, T0, "Gemini Models", "gw", "weekly", 0.5, Some(rep));
        let _ = detect_and_record_resets(&mut store, &[s3], T0);
        assert_eq!(store.events.len(), MAX_RESET_EVENTS);
        assert!(!store.events.iter().any(|e| e.event_id == "old"));
    }

    #[test]
    fn global_correlation_count_and_helpers() {
        let mk = |id: &str, pid: &str, group: &str, ts: f64| ResetEvent {
            schema_version: RESET_EVENTS_SCHEMA_VERSION,
            event_id: id.to_string(),
            profile_id: pid.to_string(),
            label: pid.to_string(),
            group_name: group.to_string(),
            bucket_id: "gw".to_string(),
            prev_fraction: 0.2,
            new_fraction: 0.99,
            prev_reset_epoch: Some(ts + 5000.0),
            new_reset_epoch: Some(ts + 604_800.0),
            prev_fetched_at_epoch: ts - 300.0,
            detected_at_epoch: ts,
        };

        let chain = vec![
            mk("c1", "p1", "Gemini Models", T0),
            mk("c2", "p2", "Gemini", T0 + 1200.0),
            mk("c3", "p3", "Gemini Models", T0 + 2400.0),
            mk("c4", "p4", "Gemini Models", T0 + 3600.0),
            mk("a1", "p1", "Gemini 4 Argon", T0 + 60.0),
        ];
        let cmap = correlate_global_resets(&chain, 4);
        for id in ["c1", "c2", "c3", "c4"] {
            assert_eq!(cmap[id].distinct_profiles, 2);
        }
        assert!(!cmap.contains_key("a1"));
        let refs: Vec<&ResetEvent> = chain.iter().collect();
        assert_eq!(count_global_clusters(&refs, &cmap), 2);

        // count_bonus_waves: 3 simultaneous -> 1 wave; 2 days apart -> 2 waves; 0/1000/2000 -> 2 waves.
        let same_wave = [
            mk("s1", "p1", "Gemini Models", T0),
            mk("s2", "p2", "Gemini Models", T0 + 300.0),
            mk("s3", "p3", "Claude & GPT", T0 + 1800.0),
        ];
        assert_eq!(count_bonus_waves(&same_wave.iter().collect::<Vec<_>>()), 1);

        let two_days = [
            mk("d1", "p1", "Gemini Models", T0),
            mk("d2", "p1", "Gemini Models", T0 + 2.0 * 86_400.0),
        ];
        assert_eq!(count_bonus_waves(&two_days.iter().collect::<Vec<_>>()), 2);

        let no_chain = [
            mk("n1", "p1", "Gemini Models", T0),
            mk("n2", "p2", "Gemini Models", T0 + 1000.0),
            mk("n3", "p3", "Gemini Models", T0 + 2000.0),
        ];
        assert_eq!(count_bonus_waves(&no_chain.iter().collect::<Vec<_>>()), 2);
        assert_eq!(count_bonus_waves(&[]), 0);

        assert!(latest_bucket_reset(&chain, "p1", "Gemini Models", "gw", 600.0, T0 + 300.0).is_some());
        assert!(has_recent_early_reset(&chain, "p2", 600.0, T0 + 1500.0).is_some());
        assert_eq!(filter_resets(&chain, TimeWindow::H24, Some("P1"), T0 + 4000.0).len(), 2);

        assert_eq!(format_relative_ago(T0, T0 + 30.0), "<1m");
        assert_eq!(format_relative_ago(T0, T0 + 300.0), "5m");
        assert_eq!(format_relative_ago(T0, T0 + 7200.0), "2h");
        assert_eq!(format_relative_ago(T0, T0 + 3.0 * 86_400.0), "3d");
        assert_eq!(format_relative_ago(T0, f64::NAN), "—");

        let short_win = format_detection_window(T0, T0 + 300.0);
        assert!(short_win.starts_with('[') && short_win.contains(" → ") && short_win.ends_with(']'));
        let long_win = format_detection_window(T0, T0 + 1800.0);
        assert!(long_win.contains('/') && long_win.contains(" → "));
    }

    #[test]
    fn exact_25pct_boundary_refill_and_forward_only_cycle_shifts() {
        let mut store = ResetStore::default();
        let rep = T0 + 3.0 * 86_400.0;

        // IEEE-754 exact +25% boundary: 0.65 - 0.40 = 0.24999999999999994
        let s1 = make_snap("p1", "Main", true, T0, "Gemini Models", "gw", "weekly", 0.40, Some(rep));
        let _ = detect_and_record_resets(&mut store, &[s1], T0);
        let s2 = make_snap("p1", "Main", true, T0 + 300.0, "Gemini Models", "gw", "weekly", 0.65, Some(rep));
        assert_eq!(detect_and_record_resets(&mut store, &[s2], T0 + 300.0).len(), 1);

        // Backward -24h shift (with slight drop or flat) -> ignored
        let b1 = make_snap("p3", "Back", true, T0, "Gemini Models", "gw", "weekly", 0.97, Some(rep));
        let _ = detect_and_record_resets(&mut store, &[b1], T0);
        let b2 = make_snap("p3", "Back", true, T0 + 300.0, "Gemini Models", "gw", "weekly", 0.96, Some(rep - 86_400.0));
        assert!(detect_and_record_resets(&mut store, &[b2], T0 + 300.0).is_empty());

        // Forward +24h shift with exact delta == 0.0 at 0.50 -> ignored
        let z1 = make_snap("p4", "Flat", true, T0, "Gemini Models", "gw", "weekly", 0.50, Some(rep));
        let _ = detect_and_record_resets(&mut store, &[z1], T0);
        let z2 = make_snap("p4", "Flat", true, T0 + 300.0, "Gemini Models", "gw", "weekly", 0.50, Some(rep + 86_400.0));
        assert!(detect_and_record_resets(&mut store, &[z2], T0 + 300.0).is_empty());

        // Forward +24h idle near-full 0.9998 -> 0.9995 -> detected
        let i1 = make_snap("p5", "Idle", true, T0, "Gemini 4 Argon", "aw", "weekly", 0.9998, Some(rep));
        let _ = detect_and_record_resets(&mut store, &[i1], T0);
        let i2 = make_snap("p5", "Idle", true, T0 + 300.0, "Gemini 4 Argon", "aw", "weekly", 0.9995, Some(rep + 86_400.0));
        assert_eq!(detect_and_record_resets(&mut store, &[i2], T0 + 300.0).len(), 1);

        // Forward +24h after spend 0.10 -> 0.105 -> detected
        let sp1 = make_snap("p6", "Spend", true, T0, "Claude & GPT", "cw", "weekly", 0.10, Some(rep));
        let _ = detect_and_record_resets(&mut store, &[sp1], T0);
        let sp2 = make_snap("p6", "Spend", true, T0 + 300.0, "Claude & GPT", "cw", "weekly", 0.105, Some(rep + 86_400.0));
        assert_eq!(detect_and_record_resets(&mut store, &[sp2], T0 + 300.0).len(), 1);
    }

    #[test]
    fn hybrid_count_bonus_waves_eleven_scenarios() {
        let ev = |id: &str, pid: &str, group: &str, bid: &str, prev: f64, det: f64| ResetEvent {
            schema_version: RESET_EVENTS_SCHEMA_VERSION,
            event_id: id.to_string(),
            profile_id: pid.to_string(),
            label: pid.to_string(),
            group_name: group.to_string(),
            bucket_id: bid.to_string(),
            prev_fraction: 0.2,
            new_fraction: 0.99,
            prev_reset_epoch: Some(det + 86_400.0),
            new_reset_epoch: Some(det + 604_800.0),
            prev_fetched_at_epoch: prev,
            detected_at_epoch: det,
        };
        let count = |slice: &[ResetEvent]| count_bonus_waves(&slice.iter().collect::<Vec<_>>());

        // 1. 3 simultaneous -> 1
        assert_eq!(count(&[
            ev("1", "p1", "Gemini", "gw", T0 - 300.0, T0),
            ev("2", "p2", "Gemini", "gw", T0 - 300.0, T0 + 120.0),
            ev("3", "p3", "Gemini", "gw", T0 - 300.0, T0 + 240.0),
        ]), 1);
        // 2. agy2 offline 40m -> 1
        assert_eq!(count(&[
            ev("1", "p1", "Gemini", "gw", T0 - 300.0, T0),
            ev("2", "p2", "Gemini", "gw", T0 - 300.0, T0 + 2400.0),
        ]), 1);
        // 3. agy2 offline 6h -> 1
        assert_eq!(count(&[
            ev("1", "p1", "Gemini", "gw", T0 - 300.0, T0),
            ev("2", "p2", "Gemini", "gw", T0 - 300.0, T0 + 6.0 * 3600.0),
        ]), 1);
        // 4. 15m disjoint staged rollout -> 1
        assert_eq!(count(&[
            ev("1", "p1", "Gemini", "gw", T0 - 300.0, T0),
            ev("2", "p2", "Gemini", "gw", T0 + 600.0, T0 + 900.0),
        ]), 1);
        // 5. Same-bucket back-to-back 5m refills -> 2
        assert_eq!(count(&[
            ev("1", "p1", "Gemini", "gw", T0 - 300.0, T0),
            ev("2", "p1", "Gemini", "gw", T0, T0 + 300.0),
        ]), 2);
        // 6. 2-day sleep bridging 2 real waves -> 2
        assert_eq!(count(&[
            ev("w1", "p1", "Gemini", "gw", T0 - 300.0, T0),
            ev("w2", "p1", "Gemini", "gw", T0 + 2.0 * 86_400.0 - 300.0, T0 + 2.0 * 86_400.0),
            ev("br", "p2", "Gemini", "gw", T0 - 600.0, T0 + 2.0 * 86_400.0 + 300.0),
        ]), 2);
        // 7. b asleep across W1 + separate W2 -> 2
        assert_eq!(count(&[
            ev("w1", "p1", "Gemini", "gw", T0 - 300.0, T0),
            ev("w1b", "p2", "Gemini", "gw", T0 - 600.0, T0 + 5000.0),
            ev("w2b", "p2", "Gemini", "gw", T0 + 5000.0, T0 + 86_400.0),
        ]), 2);
        // 8. 0/1000/2000 with prev = t - 300 -> 2 (no transitive chaining)
        assert_eq!(count(&[
            ev("n1", "p1", "Gemini", "gw", T0 - 300.0, T0),
            ev("n2", "p2", "Gemini", "gw", T0 + 700.0, T0 + 1000.0),
            ev("n3", "p3", "Gemini", "gw", T0 + 1700.0, T0 + 2000.0),
        ]), 2);
        // 9. Tue Claude + Thu Gemini -> 2
        assert_eq!(count(&[
            ev("c", "p1", "Claude & GPT", "cw", T0 - 300.0, T0),
            ev("g", "p1", "Gemini", "gw", T0 + 2.0 * 86_400.0 - 300.0, T0 + 2.0 * 86_400.0),
        ]), 2);
        // 10. Tue Claude + Tue Gemini -> 1
        assert_eq!(count(&[
            ev("c", "p1", "Claude & GPT", "cw", T0 - 300.0, T0),
            ev("g", "p1", "Gemini", "gw", T0 - 300.0, T0 + 60.0),
        ]), 1);
        // 11. Late offline acct + 2nd wave 25m later -> 2
        assert_eq!(count(&[
            ev("w1", "p1", "Gemini", "gw", T0 - 300.0, T0),
            ev("w1_late", "p2", "Gemini", "gw", T0 - 300.0, T0 + 3600.0),
            ev("w2", "p1", "Gemini", "gw", T0 + 3600.0, T0 + 3600.0 + 1500.0),
        ]), 2);
    }

    #[test]
    fn try_load_reset_store_distinguishes_missing_from_error() {
        let home = TempHome::new("try-load");
        // Missing file -> Ok(empty)
        let missing = try_load_reset_store(Some(home.path())).expect("missing should be Ok");
        assert!(missing.baselines.is_empty() && missing.events.is_empty());

        // Symlinked reset-events.jsonl -> Err (refused by O_NOFOLLOW)
        let cache_dir = home.path().join(".cache").join("agy-tui");
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&cache_dir)
            .expect("create cache dir");
        std::os::unix::fs::symlink("/dev/null", cache_dir.join(RESET_EVENTS_FILENAME))
            .expect("create symlink");
        assert!(try_load_reset_store(Some(home.path())).is_err());
    }
}
