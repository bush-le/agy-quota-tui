//! Immutable data models for Antigravity quota snapshots and account recommendations.

use chrono::{DateTime, Local, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::security::{redact_sensitive_text, sanitize_terminal_text};

pub const MAX_VALID_EPOCH: f64 = 4_102_444_800.0; // 2100-01-01T00:00:00Z
const RESET_GAP_WARN_SECS: f64 = 900.0;

pub fn safe_fraction(val: f64) -> f64 {
    if !val.is_finite() {
        return 0.0;
    }
    val.clamp(0.0, 1.0)
}

pub fn safe_epoch(val: Option<f64>) -> Option<f64> {
    match val {
        Some(v) if v.is_finite() && (0.0..=MAX_VALID_EPOCH).contains(&v) => Some(v),
        _ => None,
    }
}

pub fn now_epoch_secs() -> f64 {
    Utc::now().timestamp_millis() as f64 / 1000.0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSpec {
    pub id: String,
    pub label: String,
    pub command_hint: String,
    pub mode: String, // "host" | "toolbox" | "distrobox" | "isolated_home"
    pub home_dir: String,
    pub container: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BucketQuota {
    pub id: String,
    pub name: String,
    pub window: String, // "5h" | "weekly" | other
    pub remaining_fraction: f64,
    pub reset_time_iso: String,
    pub reset_epoch: Option<f64>,
}

impl BucketQuota {
    pub fn remaining_pct(&self) -> u8 {
        let clamped = safe_fraction(self.remaining_fraction);
        (clamped * 100.0).round() as u8
    }

    pub fn is_full(&self) -> bool {
        safe_fraction(self.remaining_fraction) >= 1.0
    }

    pub fn seconds_until_reset(&self, now_epoch: f64) -> Option<f64> {
        let ep = safe_epoch(self.reset_epoch)?;
        Some((ep - now_epoch).max(0.0))
    }

    pub fn format_countdown(&self, now_epoch: f64, _include_seconds: bool) -> String {
        let Some(secs) = self.seconds_until_reset(now_epoch) else {
            return "—".to_string();
        };
        let total = secs as i64;
        if total <= 0 {
            return "Resetting...".to_string();
        }

        let days = total / 86_400;
        let rem1 = total % 86_400;
        let hours = rem1 / 3_600;
        let rem2 = rem1 % 3_600;
        let minutes = rem2 / 60;

        if days > 0 {
            format!("{days}d {hours:02}h {minutes:02}m")
        } else if hours > 0 {
            format!("{hours}h {minutes:02}m")
        } else if minutes > 0 {
            format!("{minutes}m")
        } else {
            "<1m".to_string()
        }
    }

    pub fn format_local_reset(&self) -> String {
        format_local_epoch(self.reset_epoch, Local::now())
    }

    pub fn from_json_value(v: &Value) -> Option<Self> {
        let obj = v.as_object()?;
        let id = sanitize_terminal_text(obj.get("id").and_then(Value::as_str).unwrap_or(""), 64);
        let name =
            sanitize_terminal_text(obj.get("name").and_then(Value::as_str).unwrap_or(""), 80);
        let window =
            sanitize_terminal_text(obj.get("window").and_then(Value::as_str).unwrap_or(""), 32);
        let remaining_fraction = safe_fraction(
            obj.get("remaining_fraction")
                .and_then(Value::as_f64)
                .unwrap_or(0.0),
        );
        let reset_time_iso = sanitize_terminal_text(
            obj.get("reset_time_iso")
                .or_else(|| obj.get("reset_time"))
                .and_then(Value::as_str)
                .unwrap_or(""),
            64,
        );
        let reset_epoch = safe_epoch(obj.get("reset_epoch").and_then(Value::as_f64));
        Some(Self {
            id,
            name,
            window,
            remaining_fraction,
            reset_time_iso,
            reset_epoch,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupQuota {
    pub name: String,
    pub buckets: Vec<BucketQuota>,
}

impl GroupQuota {
    pub fn short_name(&self) -> String {
        let lower = self.name.to_ascii_lowercase();
        if lower.contains("argon") {
            "Gemini 4 Argon".to_string()
        } else if lower.contains("gemini") {
            "Gemini Models".to_string()
        } else if lower.contains("claude") || lower.contains("gpt") {
            "Claude & GPT".to_string()
        } else {
            self.name.clone()
        }
    }

    pub fn get_bucket_by_window(&self, window: &str) -> Option<&BucketQuota> {
        self.buckets.iter().find(|b| b.window == window)
    }

    /// Return true ONLY if a `weekly` bucket in this group is completely unprimed (`1.0`).
    /// 5h buckets do not trigger auto-priming on their own.
    pub fn needs_priming(&self) -> bool {
        self.buckets
            .iter()
            .any(|b| b.window == "weekly" && b.is_full())
    }

    /// Return the default lightest model identifier for priming this quota group's timer.
    pub fn priming_model(&self) -> Option<&'static str> {
        self.priming_fallback_models().first().copied()
    }

    /// Return prioritized fallback model identifiers for priming this quota group's timer
    /// when dynamic `agy models` discovery is unavailable.
    pub fn priming_fallback_models(&self) -> &'static [&'static str] {
        let lower = self.name.to_ascii_lowercase();
        if lower.contains("argon") {
            &["Gemini 4 Argon (Low)", "Gemini 4 Hydrogen (Low)"]
        } else if lower.contains("gemini") {
            &[
                "Gemini 4 Hydrogen (Low)",
                "Gemini 4 Hydrogen (Medium)",
                "Gemini 3.8 Flash (Low)",
            ]
        } else if lower.contains("claude") || lower.contains("gpt") {
            &[
                "GPT-OSS 120B (Medium)",
                "Claude Sonnet 5.5 (Low)",
                "Claude Sonnet 4.5 (Low)",
            ]
        } else {
            &[]
        }
    }

    pub fn from_json_value(v: &Value) -> Option<Self> {
        let obj = v.as_object()?;
        let name =
            sanitize_terminal_text(obj.get("name").and_then(Value::as_str).unwrap_or(""), 80);
        let buckets = obj
            .get("buckets")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .take(10)
                    .filter_map(BucketQuota::from_json_value)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        Some(Self { name, buckets })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub conversation_id: String,
    pub title: String,
    pub step_count: u32,
    pub last_modified_epoch: f64,
    pub workspace_dir: String,
}

impl SessionSummary {
    pub fn short_id(&self) -> &str {
        match self.conversation_id.char_indices().nth(8) {
            Some((idx, _)) => &self.conversation_id[..idx],
            None => &self.conversation_id,
        }
    }

    pub fn format_relative_age(&self, now_epoch: f64) -> String {
        format_relative_short(self.last_modified_epoch, now_epoch)
    }

    pub fn display_workspace(&self, real_home: Option<&std::path::Path>) -> String {
        let trimmed = self.workspace_dir.trim();
        if trimmed.is_empty() {
            return "~".to_string();
        }
        if let Some(h) = real_home {
            let h_str = h.to_string_lossy();
            if trimmed == h_str.as_ref() {
                return "~".to_string();
            }
            if let Some(rest) = trimmed.strip_prefix(h_str.as_ref()) {
                if rest.is_empty() {
                    return "~".to_string();
                }
                if rest.starts_with('/') {
                    return format!("~{rest}");
                }
            }
        }
        redact_sensitive_text(trimmed, 60)
    }

    pub fn from_json_value(v: &Value) -> Option<Self> {
        let obj = v.as_object()?;
        let raw_id = obj.get("conversation_id").and_then(Value::as_str)?;
        let conversation_id = crate::security::validate_uuid(raw_id.trim()).ok()?.to_string();
        let title = sanitize_terminal_text(
            obj.get("title").and_then(Value::as_str).unwrap_or(""),
            80,
        );
        let step_count = obj
            .get("step_count")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(u32::MAX as u64) as u32;
        let last_modified_epoch =
            safe_epoch(obj.get("last_modified_epoch").and_then(Value::as_f64)).unwrap_or(0.0);
        let workspace_dir = sanitize_terminal_text(
            obj.get("workspace_dir").and_then(Value::as_str).unwrap_or(""),
            160,
        );

        Some(Self {
            conversation_id,
            title,
            step_count,
            last_modified_epoch,
            workspace_dir,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountSnapshot {
    pub profile_id: String,
    pub label: String,
    pub command_hint: String,
    pub mode: String,
    pub ok: bool,
    pub fetched_at_epoch: f64,
    pub groups: Vec<GroupQuota>,
    pub error: String,
    #[serde(default)]
    pub recent_sessions: Vec<SessionSummary>,
}

impl AccountSnapshot {
    pub fn all_buckets(&self, only_5h: bool) -> Vec<(String, &BucketQuota)> {
        let mut items = Vec::new();
        for g in &self.groups {
            let sname = g.short_name();
            for b in &g.buckets {
                if only_5h && b.window != "5h" {
                    continue;
                }
                items.push((sname.clone(), b));
            }
        }
        items
    }

    pub fn lowest_overall_bucket(&self) -> Option<&BucketQuota> {
        self.groups.iter().flat_map(|g| g.buckets.iter()).min_by(|a, b| {
            safe_fraction(a.remaining_fraction).total_cmp(&safe_fraction(b.remaining_fraction))
        })
    }

    pub fn effective_group_remaining(&self, group_keyword: &str) -> (f64, f64, Option<f64>) {
        let kw = group_keyword.to_ascii_lowercase();
        for g in &self.groups {
            if g.name.to_ascii_lowercase().contains(&kw) {
                let b5 = g.get_bucket_by_window("5h");
                let bw = g.get_bucket_by_window("weekly");
                let f5 = b5.map_or(1.0, |b| safe_fraction(b.remaining_fraction));
                let fw = bw.map_or(1.0, |b| safe_fraction(b.remaining_fraction));
                let r5 = b5.and_then(|b| if b.is_full() { None } else { safe_epoch(b.reset_epoch) });
                return (f5.min(fw), fw, r5);
            }
        }
        (0.0, 0.0, None)
    }

    pub fn health_state(&self) -> &'static str {
        if !self.ok {
            return "err";
        }
        let Some(lowest) = self.lowest_overall_bucket() else {
            return "ok";
        };
        let frac = safe_fraction(lowest.remaining_fraction);
        if frac < 0.25 {
            "crit"
        } else if frac < 0.60 {
            "warn"
        } else {
            "ok"
        }
    }

    pub fn from_json_value(v: &Value) -> Option<Self> {
        let obj = v.as_object()?;
        let profile_id = sanitize_terminal_text(
            obj.get("profile_id").and_then(Value::as_str).unwrap_or(""),
            64,
        );
        let label =
            sanitize_terminal_text(obj.get("label").and_then(Value::as_str).unwrap_or(""), 64);
        let command_hint = sanitize_terminal_text(
            obj.get("command_hint").and_then(Value::as_str).unwrap_or(""),
            64,
        );
        let mode = sanitize_terminal_text(
            obj.get("mode").and_then(Value::as_str).unwrap_or("host"),
            32,
        );
        let ok = obj.get("ok").and_then(Value::as_bool).unwrap_or(false);
        let fetched_at_epoch =
            safe_epoch(obj.get("fetched_at_epoch").and_then(Value::as_f64)).unwrap_or(0.0);
        let groups = obj
            .get("groups")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .take(10)
                    .filter_map(GroupQuota::from_json_value)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let error =
            redact_sensitive_text(obj.get("error").and_then(Value::as_str).unwrap_or(""), 240);
        let recent_sessions = obj
            .get("recent_sessions")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .take(10)
                    .filter_map(SessionSummary::from_json_value)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        Some(Self {
            profile_id,
            label,
            command_hint,
            mode,
            ok,
            fetched_at_epoch,
            groups,
            error,
            recent_sessions,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BestAccountRecommendation {
    pub family: String,
    pub profile_id: String,
    pub command_hint: String,
    pub effective_pct: u8,
    pub weekly_pct: u8,
    pub reason: String,
}

/// Format an epoch timestamp as `HH:MM:SS` in local time.
pub fn format_epoch_hms(epoch: f64) -> String {
    let Some(ep) = safe_epoch(Some(epoch)) else {
        return "—".to_string();
    };
    if ep <= 0.0 {
        return "—".to_string();
    }
    let Some(dt_utc) = DateTime::<Utc>::from_timestamp(ep.trunc() as i64, 0) else {
        return "—".to_string();
    };
    let dt_local = Local.from_utc_datetime(&dt_utc.naive_utc());
    dt_local.format("%H:%M:%S").to_string()
}

/// Truncate `text` to at most `max_chars` Unicode scalar values, appending `…` when clipped.
pub fn truncate_chars(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut indices = text.char_indices();
    let Some((cut_idx, _)) = indices.nth(max_chars - 1) else {
        return text.to_string();
    };
    if indices.next().is_none() {
        return text.to_string();
    }
    if max_chars == 1 {
        "…".to_string()
    } else {
        let mut out = String::with_capacity(cut_idx + '…'.len_utf8());
        out.push_str(&text[..cut_idx]);
        out.push('…');
        out
    }
}

/// Fit `text` to `target_width` Unicode scalar values, truncating with `…` or padding spaces on the right.
pub fn pad_right(text: &str, target_width: usize) -> String {
    if target_width == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count > target_width {
        truncate_chars(text, target_width)
    } else if count == target_width {
        text.to_string()
    } else {
        let mut out = String::with_capacity(text.len() + (target_width - count));
        out.push_str(text);
        for _ in 0..(target_width - count) {
            out.push(' ');
        }
        out
    }
}

/// Format an elapsed duration (`<1m`/`Xm`/`Xh`/`Xd`), returning `"—"` when either epoch is invalid.
pub fn format_relative_short(epoch: f64, now_epoch: f64) -> String {
    let (Some(ep), Some(now_ep)) = (
        safe_epoch(Some(epoch)).filter(|&t| t > 0.0),
        safe_epoch(Some(now_epoch)),
    ) else {
        return "—".to_string();
    };
    let diff = (now_ep - ep).max(0.0) as i64;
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

/// Format an optional epoch in local time relative to a caller-supplied `now_local` (`HH:MM` or `dd/mm HH:MM`).
pub fn format_local_epoch(epoch: Option<f64>, now_local: DateTime<Local>) -> String {
    let Some(ep) = safe_epoch(epoch) else {
        return String::new();
    };
    let Some(dt_utc) = DateTime::<Utc>::from_timestamp(ep.trunc() as i64, 0) else {
        return String::new();
    };
    let dt_local = dt_utc.with_timezone(&Local);
    if dt_local.date_naive() == now_local.date_naive() {
        dt_local.format("%H:%M").to_string()
    } else {
        dt_local.format("%d/%m %H:%M").to_string()
    }
}

/// Format a fraction delta as `+XX%`, `-XX%`, or `0%`.
pub fn format_delta_pct(prev_frac: f64, new_frac: f64) -> String {
    let prev = (safe_fraction(prev_frac) * 100.0).round() as i32;
    let next = (safe_fraction(new_frac) * 100.0).round() as i32;
    let delta = next - prev;
    if delta > 0 {
        format!("+{delta}%")
    } else if delta < 0 {
        format!("{delta}%")
    } else {
        "0%".to_string()
    }
}

/// Format a reset detection timestamp or window when the poll gap exceeds 15 minutes.
pub fn format_strip_when(
    prev_epoch: f64,
    detected_epoch: f64,
    now_local: DateTime<Local>,
) -> String {
    let gap = (detected_epoch - prev_epoch).abs();
    if gap > RESET_GAP_WARN_SECS {
        return crate::resets::format_detection_window(prev_epoch, detected_epoch);
    }
    let Some(ep) = safe_epoch(Some(detected_epoch)).filter(|&t| t > 0.0) else {
        return "—".to_string();
    };
    let s = format_local_epoch(Some(ep), now_local);
    if s.is_empty() {
        "—".to_string()
    } else {
        s
    }
}
