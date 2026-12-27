//! Local-only telemetry engine for Antigravity CLI sessions.
//!
//! Optimized for minimal latency and allocations while keeping 100% safe Rust and zero new crates:
//! - Pre-verified `VerifiedTelemetryDirs` eliminates redundant `canonicalize()` / ancestor `lstat()`.
//! - Zero-allocation `serde::de::Visitor` transcript parser with a reused line buffer.
//! - Zero-copy SQLite BLOB scan for `gen_metadata` protobuf blobs.
//! - Compact Schema v7 incremental cache (`analytics-cache.jsonl`, mode `0600`) with
//!   `ProfileFingerprint` fast-path (checks summaries db/wal + `is_running`/top-5 recent sessions).
//! - Work-stealing multi-core thread pool across all dirty conversations.
//! - NEVER stores raw prompt bodies, source code, or tool output in cache.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::collector::parse_iso_timestamp;
use crate::models::ProfileSpec;
use crate::security::{
    anonymize_home_path, atomic_write_jsonl, get_safe_persistent_cache_dir,
    open_verified_telemetry_file, redact_sensitive_text, safe_read_bytes, sanitize_terminal_text,
    validate_uuid, verify_safe_workspace_dir, FileStat, TelemetryFileKind, VerifiedTelemetryDirs,
};
use crate::sqlite_reader::{SqliteReader, SqliteValue};

pub const ANALYTICS_CACHE_FILENAME: &str = "analytics-cache.jsonl";
pub const ANALYTICS_CACHE_SCHEMA_VERSION: u32 = 7;
pub const MAX_ANALYTICS_CACHE_BYTES: u64 = 33_554_432; // 32 MB
pub const DEFAULT_CONTEXT_LIMIT_TOKENS: u64 = 512_000;
pub const CONTEXT_BLOAT_ABS_THRESHOLD: u64 = 250_000;
pub const CONTEXT_BLOAT_RATIO_THRESHOLD: f64 = 0.60;
pub const SHORT_FOLLOWUP_MAX_CHARS: usize = 80;
const FAST_PATH_TOP_RECENT_CHECKS: usize = 5;

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}
fn is_false(v: &bool) -> bool {
    !*v
}
fn is_default_ctx_limit(v: &u64) -> bool {
    *v == DEFAULT_CONTEXT_LIMIT_TOKENS
}

const IDLE_CACHE_BREAK_SECS: f64 = 300.0;
const BLOAT_REPLAY_FLOOR_TOKENS: u64 = 200_000;
const LATE_CONSTRAINT_CTX_TOKENS: u64 = 220_000;
const CACHE_BREAK_MIN_PROMPT_TOKENS: u64 = 10_000;

/// Zero-content numeric counters for deep cache-loss & prompting-habit diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDiagnosticCounters {
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub cache_breaks_idle: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub cache_breaks_model_switch: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub cache_breaks_compaction: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub cache_breaks_other: u32,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub wasted_cache_miss_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub wasted_bloat_replay_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub wasted_error_loop_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub model_switches: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub max_idle_gap_secs: u32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub vague_opening: bool,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub late_constraint_turns: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub raw_error_paste_turns: u32,
}

impl SessionDiagnosticCounters {
    pub fn is_empty(&self) -> bool {
        self.cache_breaks_idle == 0
            && self.cache_breaks_model_switch == 0
            && self.cache_breaks_compaction == 0
            && self.cache_breaks_other == 0
            && self.wasted_cache_miss_tokens == 0
            && self.wasted_bloat_replay_tokens == 0
            && self.wasted_error_loop_tokens == 0
            && self.model_switches == 0
            && self.max_idle_gap_secs == 0
            && !self.vague_opening
            && self.late_constraint_turns == 0
            && self.raw_error_paste_turns == 0
    }

    pub fn total_cache_breaks(&self) -> u32 {
        self.cache_breaks_idle
            .saturating_add(self.cache_breaks_model_switch)
            .saturating_add(self.cache_breaks_compaction)
            .saturating_add(self.cache_breaks_other)
    }

    pub fn total_estimated_waste(&self) -> u64 {
        self.wasted_cache_miss_tokens
            .saturating_add(self.wasted_bloat_replay_tokens)
            .saturating_add(self.wasted_error_loop_tokens)
    }
}

fn detect_prompt_grounding(text: &str) -> bool {
    const MARKERS: [&str; 17] = [
        ".rs", ".py", ".ts", ".js", ".tsx", ".jsx", ".json", ".toml", ".md", ".sh", ".go", "src/",
        "tests/", "`", "::", "#L", "--",
    ];
    if MARKERS.iter().any(|m| text.contains(m)) {
        return true;
    }
    text.contains("fn ") || text.contains("def ") || text.contains("class ")
}

fn detect_raw_error_paste(text: &str, char_len: usize) -> bool {
    if char_len < 700 || text.lines().count() < 6 {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    const ERR_SIGS: [&str; 8] = [
        "traceback",
        "panicked at",
        "error[e",
        "command exited",
        "stack backtrace",
        "exception",
        "securityerror",
        "exit=101",
    ];
    ERR_SIGS.iter().any(|s| lower.contains(s))
}

/// Decoded generation metrics from a single `gen_metadata.data` protobuf blob.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GenMetaEntry {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub thinking_tokens: u64,
    pub visible_output_tokens: u64,
    pub context_est_tokens: u64,
    pub context_limit_tokens: u64,
    pub ttft_ms: u64,
    pub stream_ms: u64,
    pub model_slug: String,
    pub model_display: String,
}

fn read_pb_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val: u64 = 0;
    for shift_idx in 0..10 {
        let b = *buf.get(*pos)?;
        *pos += 1;
        let shift = shift_idx * 7;
        if shift < 64 {
            val |= u64::from(b & 0x7f) << shift;
        }
        if (b & 0x80) == 0 {
            return Some(val);
        }
    }
    None
}

fn next_pb_field<'a>(buf: &'a [u8], pos: &mut usize) -> Option<(u32, u8, u64, &'a [u8])> {
    if *pos >= buf.len() {
        return None;
    }
    let tag = read_pb_varint(buf, pos)?;
    let field_num = u32::try_from(tag >> 3).ok()?;
    let wire_type = (tag & 0x07) as u8;
    match wire_type {
        0 => {
            let v = read_pb_varint(buf, pos)?;
            Some((field_num, wire_type, v, &[]))
        }
        1 => {
            let end = pos.checked_add(8)?;
            let slice = buf.get(*pos..end)?;
            *pos = end;
            Some((field_num, wire_type, 0, slice))
        }
        2 => {
            let len_u64 = read_pb_varint(buf, pos)?;
            let len = usize::try_from(len_u64).ok()?;
            let end = pos.checked_add(len)?;
            let slice = buf.get(*pos..end)?;
            *pos = end;
            Some((field_num, wire_type, len_u64, slice))
        }
        5 => {
            let end = pos.checked_add(4)?;
            let slice = buf.get(*pos..end)?;
            *pos = end;
            Some((field_num, wire_type, 0, slice))
        }
        _ => None,
    }
}

fn decode_pb_duration_ms(buf: &[u8]) -> u64 {
    let mut pos = 0;
    let mut secs: u64 = 0;
    let mut nanos: u64 = 0;
    while let Some((fn_num, wt, v, _)) = next_pb_field(buf, &mut pos) {
        if wt != 0 {
            continue;
        }
        match fn_num {
            1 => secs = v,
            2 => nanos = v,
            _ => {}
        }
    }
    secs.saturating_mul(1000).saturating_add(nanos / 1_000_000)
}

/// Pure-Rust wire-format decoder for Antigravity `gen_metadata.data` protobuf blobs.
pub fn decode_gen_metadata_blob(blob: &[u8]) -> Option<GenMetaEntry> {
    if blob.is_empty() {
        return None;
    }
    let mut top_pos = 0;
    let mut f1_bytes: Option<&[u8]> = None;
    while let Some((fn_num, wt, _, slice)) = next_pb_field(blob, &mut top_pos) {
        if fn_num == 1 && wt == 2 {
            f1_bytes = Some(slice);
            break;
        }
    }
    let f1 = f1_bytes?;
    let mut entry = GenMetaEntry::default();
    let mut pos = 0;
    let mut saw_any = false;

    while let Some((fn_num, wt, _, slice)) = next_pb_field(f1, &mut pos) {
        if wt != 2 {
            continue;
        }
        match fn_num {
            4 => {
                let mut u_pos = 0;
                while let Some((ufn, uwt, uv, _)) = next_pb_field(slice, &mut u_pos) {
                    if uwt != 0 {
                        continue;
                    }
                    match ufn {
                        2 => {
                            entry.input_tokens = uv;
                            saw_any = true;
                        }
                        3 => {
                            entry.output_tokens = uv;
                            saw_any = true;
                        }
                        5 => {
                            entry.cache_read_tokens = uv;
                            saw_any = true;
                        }
                        9 => {
                            entry.thinking_tokens = uv;
                            saw_any = true;
                        }
                        10 => {
                            entry.visible_output_tokens = uv;
                            saw_any = true;
                        }
                        _ => {}
                    }
                }
            }
            9 => {
                let mut p9 = 0;
                while let Some((k9, w9, _, v9)) = next_pb_field(slice, &mut p9) {
                    if k9 == 10 && w9 == 2 {
                        let mut p10 = 0;
                        while let Some((k10, w10, v10, _)) = next_pb_field(v9, &mut p10) {
                            if w10 != 0 {
                                continue;
                            }
                            match k10 {
                                1 => {
                                    entry.context_est_tokens = v10;
                                    saw_any = true;
                                }
                                4 => {
                                    entry.context_limit_tokens = v10;
                                    saw_any = true;
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            11 => {
                entry.ttft_ms = decode_pb_duration_ms(slice);
                saw_any = true;
            }
            12 => {
                entry.stream_ms = decode_pb_duration_ms(slice);
                saw_any = true;
            }
            19 => {
                if let Ok(s) = std::str::from_utf8(slice) {
                    let clean = sanitize_terminal_text(s, 80);
                    if !clean.is_empty() {
                        entry.model_slug = clean;
                        saw_any = true;
                    }
                }
            }
            21 => {
                if let Ok(s) = std::str::from_utf8(slice) {
                    let clean = sanitize_terminal_text(s, 80);
                    if !clean.is_empty() {
                        entry.model_display = clean;
                        saw_any = true;
                    }
                }
            }
            _ => {}
        }
    }

    if saw_any {
        Some(entry)
    } else {
        None
    }
}

fn load_gen_metadata_with_dirs(dirs: &VerifiedTelemetryDirs, cid: &str) -> Vec<GenMetaEntry> {
    let Some((db_v, wal_opt)) = dirs.open_conv_db_and_wal(cid) else {
        return Vec::new();
    };
    let wal_pair = wal_opt.map(|w| (w.file, w.len));
    let Some(reader) = SqliteReader::open(db_v.file, db_v.len, wal_pair) else {
        return Vec::new();
    };
    let Some(rootpage) = reader.find_table_rootpage("gen_metadata") else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    reader.scan_table_column_blobs(rootpage, 1, 65_536, &mut |blob| {
        if let Some(entry) = decode_gen_metadata_blob(blob) {
            entries.push(entry);
        }
    });
    entries
}

/// Read all decodable `gen_metadata` entries from `<profile_home>/.gemini/antigravity-cli/conversations/<cid>.db`.
pub fn load_gen_metadata(
    profile_home: &Path,
    cid: &str,
    real_home: Option<&Path>,
) -> Vec<GenMetaEntry> {
    let Ok(Some(dirs)) = VerifiedTelemetryDirs::open(profile_home, real_home) else {
        return Vec::new();
    };
    load_gen_metadata_with_dirs(&dirs, cid)
}

/// Conversation metadata from `conversation_summaries.db` (includes subagents).
#[derive(Debug, Clone)]
pub struct ConversationMeta {
    pub conversation_id: String,
    pub title: String,
    pub step_count: u32,
    pub last_modified_epoch: f64,
    pub workspace_display: String,
    pub project_name: String,
    pub agent_name: String,
    pub parent_cid: String,
    pub spawner_cid: String,
    pub nesting_depth: u32,
    pub is_running: bool,
    pub is_killed: bool,
}

fn extract_project_name(ws_display: &str) -> String {
    let trimmed = ws_display.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "~" {
        return "~".to_string();
    }
    trimmed
        .rsplit('/')
        .find(|seg| !seg.is_empty())
        .map(|s| sanitize_terminal_text(s, 48))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "~".to_string())
}

fn load_all_conversation_metas_with_dirs(
    dirs: &VerifiedTelemetryDirs,
    real_home: Option<&Path>,
) -> Vec<ConversationMeta> {
    let Some((db_v, wal_opt)) = dirs.open_summaries() else {
        return Vec::new();
    };
    let wal_pair = wal_opt.map(|w| (w.file, w.len));
    let Some(reader) = SqliteReader::open(db_v.file, db_v.len, wal_pair) else {
        return Vec::new();
    };
    let Some(rootpage) = reader.find_table_rootpage("conversation_summaries") else {
        return Vec::new();
    };

    let mut metas = Vec::new();
    let mut ws_cache: HashMap<String, (String, String)> = HashMap::new();
    reader.scan_table(rootpage, 26, false, 16_384, &mut |cols| {
        let Some(raw_cid) = cols.first().and_then(SqliteValue::as_str) else {
            return;
        };
        let Ok(cid) = validate_uuid(raw_cid.trim()) else {
            return;
        };
        let step_count_i64 = cols.get(3).and_then(SqliteValue::as_i64).unwrap_or(0);
        if step_count_i64 <= 0 {
            return;
        }
        let raw_ws_uris = cols.get(5).and_then(SqliteValue::as_str).unwrap_or("");
        if raw_ws_uris.contains("/usr/share/empty")
            || raw_ws_uris.contains("/var/empty")
            || raw_ws_uris.contains("empty-workspace")
        {
            return;
        }
        let raw_mod_time = cols.get(4).and_then(SqliteValue::as_str).unwrap_or("");
        let Some(mod_ep) = parse_iso_timestamp(raw_mod_time) else {
            return;
        };

        let raw_title = cols.get(1).and_then(SqliteValue::as_str).unwrap_or("");
        let raw_preview = cols.get(2).and_then(SqliteValue::as_str).unwrap_or("");
        let chosen_title_raw = if !raw_title.trim().is_empty() {
            raw_title.trim()
        } else {
            raw_preview
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("")
        };
        let clean_title = redact_sensitive_text(chosen_title_raw, 80);
        let title = if clean_title.is_empty() {
            "Untitled Session".to_string()
        } else {
            clean_title
        };

        let (ws_display, project_name) = match ws_cache.get(raw_ws_uris) {
            Some(cached) => cached.clone(),
            None => {
                let ws_path = verify_safe_workspace_dir(raw_ws_uris, real_home);
                let disp = sanitize_terminal_text(&anonymize_home_path(&ws_path.to_string_lossy()), 120);
                let proj = extract_project_name(&disp);
                let pair = (disp, proj);
                ws_cache.insert(raw_ws_uris.to_string(), pair.clone());
                pair
            }
        };

        let agent_name = sanitize_terminal_text(
            cols.get(9).and_then(SqliteValue::as_str).unwrap_or(""),
            48,
        );
        let parent_cid = cols
            .get(10)
            .and_then(SqliteValue::as_str)
            .and_then(|s| validate_uuid(s.trim()).ok())
            .unwrap_or("")
            .to_string();
        let nesting_depth = cols
            .get(11)
            .and_then(SqliteValue::as_i64)
            .unwrap_or(0)
            .clamp(0, 16) as u32;
        let not_fully_idle = cols.get(14).and_then(SqliteValue::as_i64).unwrap_or(0) != 0;
        let is_killed = cols.get(15).and_then(SqliteValue::as_i64).unwrap_or(0) != 0;
        let spawner_cid = cols
            .get(25)
            .and_then(SqliteValue::as_str)
            .and_then(|s| validate_uuid(s.trim()).ok())
            .unwrap_or("")
            .to_string();

        metas.push(ConversationMeta {
            conversation_id: cid.to_string(),
            title,
            step_count: u32::try_from(step_count_i64).unwrap_or(0).min(1_000_000),
            last_modified_epoch: mod_ep,
            workspace_display: ws_display,
            project_name,
            agent_name,
            parent_cid,
            spawner_cid,
            nesting_depth,
            is_running: not_fully_idle && !is_killed,
            is_killed,
        });
    });

    metas
}

/// Load all conversation summary rows (including subagents) for a single profile.
pub fn load_all_conversation_metas(
    profile_home: &Path,
    real_home: Option<&Path>,
) -> Vec<ConversationMeta> {
    let Ok(Some(dirs)) = VerifiedTelemetryDirs::open(profile_home, real_home) else {
        return Vec::new();
    };
    load_all_conversation_metas_with_dirs(&dirs, real_home)
}

fn parse_leading_slash_cmd(text: &str) -> Option<String> {
    let trimmed = text.trim_start();
    let rest = trimmed.strip_prefix('/')?;
    let cmd_len: usize = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
        .count();
    if cmd_len == 0 || cmd_len > 32 {
        return None;
    }
    let next_byte = rest.as_bytes().get(cmd_len).copied();
    if let Some(nb) = next_byte {
        if !nb.is_ascii_whitespace() {
            return None;
        }
    }
    Some(format!("/{}", rest[..cmd_len].to_ascii_lowercase()))
}

#[derive(Default, Deserialize)]
struct HistoryLineFast {
    display: Option<String>,
    #[serde(rename = "type")]
    entry_type: Option<String>,
    #[serde(rename = "conversationId")]
    conversation_id: Option<String>,
}

fn load_history_slash_commands_with_dirs(
    dirs: &VerifiedTelemetryDirs,
) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let Some(vfile) = dirs.open_history() else {
        return map;
    };

    let mut reader = BufReader::with_capacity(32_768, vfile.file);
    let mut line_buf = String::with_capacity(512);
    let mut lines_read = 0usize;
    while lines_read < 50_000 {
        line_buf.clear();
        let Ok(n) = reader.read_line(&mut line_buf) else {
            break;
        };
        if n == 0 {
            break;
        }
        lines_read += 1;
        let trimmed = line_buf.trim();
        if trimmed.is_empty() || !trimmed.contains('/') {
            continue;
        }
        let Ok(entry) = serde_json::from_str::<HistoryLineFast>(trimmed) else {
            continue;
        };
        let display = entry.display.as_deref().unwrap_or("");
        let is_slash = entry.entry_type.as_deref() == Some("slash_command")
            || display.trim_start().starts_with('/');
        if !is_slash {
            continue;
        }
        let Some(cmd) = parse_leading_slash_cmd(display) else {
            continue;
        };
        if let Some(raw_cid) = entry.conversation_id.as_deref() {
            if let Ok(cid) = validate_uuid(raw_cid.trim()) {
                let list = map.entry(cid.to_string()).or_default();
                if list.len() < 64 {
                    list.push(cmd);
                }
            }
        }
    }
    map
}

/// Stream `history.jsonl` and collect validated slash commands mapped by `conversationId`.
pub fn load_history_slash_commands(
    profile_home: &Path,
    real_home: Option<&Path>,
) -> BTreeMap<String, Vec<String>> {
    let Ok(Some(dirs)) = VerifiedTelemetryDirs::open(profile_home, real_home) else {
        return BTreeMap::new();
    };
    load_history_slash_commands_with_dirs(&dirs)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelBreakdown {
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub turns: u32,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub input_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cache_read_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub output_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub thinking_tokens: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolBreakdown {
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub calls: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub errors: u32,
}

/// Zero-content metrics record persisted in `~/.cache/agy-tui/analytics-cache.jsonl`.
/// Contains ONLY numeric telemetry, validated identifiers, and redacted short titles.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionMetrics {
    pub schema_version: u32,
    pub profile_id: String,
    pub conversation_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub workspace_display: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub project_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub agent_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent_cid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub spawner_cid: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub nesting_depth: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub step_count: u32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_running: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_killed: bool,
    pub first_timestamp_epoch: f64,
    pub last_modified_epoch: f64,

    // Cache invalidation fingerprint
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub transcript_size: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub transcript_mtime: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub db_size: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub db_mtime: u64,

    // Turn & prompt stats (counts/lengths only — never prompt text)
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub user_turns: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub planner_turns: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub first_prompt_chars: u32,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub user_prompt_chars_sum: u64,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub short_followup_turns: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub max_consecutive_short_followups: u32,

    // Token & context metrics
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub input_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cache_read_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub output_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub thinking_tokens: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub thinking_tokens_exact: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub peak_context_tokens: u64,
    #[serde(default = "default_ctx_limit", skip_serializing_if = "is_default_ctx_limit")]
    pub context_limit_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub turns_over_context_threshold: u32,

    // Compaction & error metrics
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub checkpoint_count: u32,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub max_checkpoint_uncached_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub tool_calls_total: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub tool_errors_total: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub error_messages_total: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub max_consecutive_errors: u32,

    // Workflow / agency usage
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub subagent_invocations: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub skill_reads: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slash_commands: Vec<String>,

    // Latency metrics (from `gen_metadata`)
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub avg_ttft_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub avg_stream_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub latency_samples: u32,

    // Breakdowns
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub models: BTreeMap<String, ModelBreakdown>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tools: BTreeMap<String, ToolBreakdown>,
    #[serde(default, skip_serializing_if = "SessionDiagnosticCounters::is_empty")]
    pub signals: SessionDiagnosticCounters,
}

fn default_ctx_limit() -> u64 {
    DEFAULT_CONTEXT_LIMIT_TOKENS
}

impl SessionMetrics {
    pub fn total_prompt_tokens(&self) -> u64 {
        self.input_tokens.saturating_add(self.cache_read_tokens)
    }

    pub fn total_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.cache_read_tokens)
            .saturating_add(self.output_tokens)
    }

    pub fn cache_hit_ratio(&self) -> f64 {
        let denom = self.total_prompt_tokens();
        if denom == 0 {
            0.0
        } else {
            (self.cache_read_tokens as f64 / denom as f64).clamp(0.0, 1.0)
        }
    }

    pub fn primary_model(&self) -> Option<&str> {
        self.models
            .iter()
            .max_by_key(|(_, b)| (b.turns, b.input_tokens.saturating_add(b.cache_read_tokens)))
            .map(|(k, _)| k.as_str())
    }
}

/// Fast per-profile fingerprint of `conversation_summaries.db` (+ `-wal`) for zero-DB-open cache hits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileFingerprint {
    pub schema_version: u32,
    pub profile_id: String,
    pub summaries_db_size: u64,
    pub summaries_db_mtime: u64,
    pub summaries_wal_size: u64,
    pub summaries_wal_mtime: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind")]
enum CacheRecord {
    #[serde(rename = "pf")]
    ProfileFp(ProfileFingerprint),
    #[serde(rename = "s")]
    Session(Box<SessionMetrics>),
}

/// Reusable in-RAM cache store (loaded once per CLI call or once per TUI session).
#[derive(Debug, Default, Clone)]
pub struct AnalyticsCacheStore {
    pub profiles: BTreeMap<String, ProfileFingerprint>,
    pub sessions: BTreeMap<(String, String), SessionMetrics>,
}

// --- Zero-Allocation `serde::de::Visitor` types for streaming `transcript.jsonl` ---

#[derive(Default)]
struct ThinkingCharCount(usize);

impl<'de> Deserialize<'de> for ThinkingCharCount {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ThinkingCharCount;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("optional thinking string")
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(ThinkingCharCount(v.chars().count()))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(ThinkingCharCount(0))
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(ThinkingCharCount(0))
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                ThinkingCharCount::deserialize(d)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(ThinkingCharCount(0))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(ThinkingCharCount(0))
            }
        }
        deserializer.deserialize_any(V)
    }
}

fn is_permission_block_msg(s: &str) -> bool {
    let bytes = s.as_bytes();
    let head = &bytes[..bytes.len().min(512)];
    fn contains_ascii_ci(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
    }
    contains_ascii_ci(head, b"permission check failed")
        || contains_ascii_ci(head, b"denied by user")
        || contains_ascii_ci(head, b"user rejected")
}

#[derive(Default)]
struct ContentSummary {
    char_len: usize,
    leading_slash: Option<String>,
    has_grounding: bool,
    looks_like_raw_error_paste: bool,
    permission_block: bool,
}

impl<'de> Deserialize<'de> for ContentSummary {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ContentSummary;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("content value")
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                let body = v.trim();
                let char_len = body.chars().count();
                let leading_slash = if body.starts_with('/') {
                    parse_leading_slash_cmd(body)
                } else {
                    None
                };
                Ok(ContentSummary {
                    char_len,
                    leading_slash,
                    has_grounding: detect_prompt_grounding(body),
                    looks_like_raw_error_paste: detect_raw_error_paste(body, char_len),
                    permission_block: is_permission_block_msg(body),
                })
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(ContentSummary::default())
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(ContentSummary::default())
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                ContentSummary::deserialize(d)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(ContentSummary::default())
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(ContentSummary::default())
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default)]
struct SkillMention(bool);

impl<'de> Deserialize<'de> for SkillMention {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = SkillMention;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("tool call args JSON")
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(SkillMention(
                    v.contains("SKILL.md") || v.contains("/skills/"),
                ))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(SkillMention(false))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(SkillMention(false))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(SkillMention(false))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(SkillMention(false))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(SkillMention(false))
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(SkillMention(false))
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                SkillMention::deserialize(d)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut found = false;
                while let Some(SkillMention(m)) = seq.next_element()? {
                    if m {
                        found = true;
                    }
                }
                Ok(SkillMention(found))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut found = false;
                while let Some((_, SkillMention(m))) = map.next_entry::<IgnoredAny, SkillMention>()? {
                    if m {
                        found = true;
                    }
                }
                Ok(SkillMention(found))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default)]
struct ErrorFlag {
    non_empty: bool,
    permission_block: bool,
}

impl<'de> Deserialize<'de> for ErrorFlag {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ErrorFlag;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("optional error value")
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                let trimmed = v.trim();
                Ok(ErrorFlag {
                    non_empty: !trimmed.is_empty(),
                    permission_block: is_permission_block_msg(trimmed),
                })
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(ErrorFlag::default())
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(ErrorFlag::default())
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                ErrorFlag::deserialize(d)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut any = false;
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    any = true;
                }
                Ok(ErrorFlag {
                    non_empty: any,
                    permission_block: false,
                })
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut any = false;
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {
                    any = true;
                }
                Ok(ErrorFlag {
                    non_empty: any,
                    permission_block: false,
                })
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default, Deserialize)]
struct RawToolCallFast {
    name: Option<String>,
    #[serde(default)]
    args: SkillMention,
}

#[derive(Default, Deserialize)]
struct TranscriptLineFast {
    #[serde(rename = "type")]
    step_type: Option<String>,
    status: Option<String>,
    created_at: Option<String>,
    model: Option<String>,
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    cache_read_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
    exit_code: Option<i64>,
    #[serde(default)]
    error: ErrorFlag,
    #[serde(default)]
    thinking: ThinkingCharCount,
    #[serde(default)]
    content: ContentSummary,
    #[serde(default)]
    tool_calls: Vec<RawToolCallFast>,
}

fn canonical_model_slug(raw: &str) -> String {
    let cleaned = sanitize_terminal_text(raw, 64).to_ascii_lowercase();
    if cleaned.is_empty() {
        "unknown".to_string()
    } else {
        cleaned
    }
}

fn normalize_model_match_key(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn distribute_thinking_tokens(
    models: &mut BTreeMap<String, ModelBreakdown>,
    gen_entries: &[GenMetaEntry],
    gm_thinking_sum: u64,
) {
    if models.is_empty() || gm_thinking_sum == 0 {
        return;
    }
    if models.len() == 1 {
        if let Some((_, mb)) = models.iter_mut().next() {
            mb.thinking_tokens = mb.thinking_tokens.saturating_add(gm_thinking_sum);
        }
        return;
    }

    let model_keys: Vec<(String, String)> = models
        .keys()
        .map(|k| (k.clone(), normalize_model_match_key(k)))
        .collect();
    let mut matched_sum: u64 = 0;

    for g in gen_entries {
        if g.thinking_tokens == 0 {
            continue;
        }
        let disp_key = normalize_model_match_key(&g.model_display);
        let slug_key = normalize_model_match_key(&g.model_slug);
        let matched = model_keys
            .iter()
            .find(|(_, mk)| {
                (!disp_key.is_empty() && *mk == disp_key)
                    || (!slug_key.is_empty() && *mk == slug_key)
            })
            .or_else(|| {
                model_keys.iter().find(|(_, mk)| {
                    (!slug_key.is_empty() && (mk.starts_with(&slug_key) || mk.contains(&slug_key)))
                        || (!disp_key.is_empty()
                            && (mk.contains(&disp_key) || disp_key.contains(mk.as_str())))
                })
            });
        if let Some((orig_key, _)) = matched {
            if let Some(mb) = models.get_mut(orig_key) {
                mb.thinking_tokens = mb.thinking_tokens.saturating_add(g.thinking_tokens);
                matched_sum = matched_sum.saturating_add(g.thinking_tokens);
            }
        }
    }

    let remainder = gm_thinking_sum.saturating_sub(matched_sum);
    if remainder == 0 {
        return;
    }

    let total_out: u64 = models.values().map(|mb| mb.output_tokens).sum();
    if total_out == 0 {
        let per = remainder / models.len() as u64;
        let extra = remainder % models.len() as u64;
        for (idx, (_, mb)) in models.iter_mut().enumerate() {
            let add = per + u64::from(idx == 0) * extra;
            mb.thinking_tokens = mb.thinking_tokens.saturating_add(add);
        }
        return;
    }

    let mut assigned: u64 = 0;
    let last_idx = models.len() - 1;
    for (idx, (_, mb)) in models.iter_mut().enumerate() {
        let add = if idx == last_idx {
            remainder.saturating_sub(assigned)
        } else {
            ((u128::from(remainder) * u128::from(mb.output_tokens)) / u128::from(total_out)) as u64
        };
        mb.thinking_tokens = mb.thinking_tokens.saturating_add(add);
        assigned = assigned.saturating_add(add);
    }
}

/// Returns lost cached tokens when a real cache break occurred (prevents false positives
/// when cache_read stays intact while a large file read temporarily increases input_tokens).
fn detect_true_cache_break(
    prev_ctx: u64,
    prev_ratio: f64,
    inp: u64,
    cread: u64,
) -> Option<u64> {
    let prompt_tok = inp.saturating_add(cread);
    if prev_ctx < CACHE_BREAK_MIN_PROMPT_TOKENS || prompt_tok < CACHE_BREAK_MIN_PROMPT_TOKENS {
        return None;
    }
    let ratio = cread as f64 / prompt_tok as f64;
    let ratio_dropped = ratio < 0.50 || (prev_ratio >= 0.70 && ratio + 0.35 < prev_ratio);
    let cache_actually_lost = cread < prev_ctx.saturating_mul(3) / 4;
    if ratio_dropped && cache_actually_lost {
        Some(prev_ctx.saturating_sub(cread).min(inp))
    } else {
        None
    }
}

fn parse_session_metrics_with_dirs(
    profile_id: &str,
    dirs: &VerifiedTelemetryDirs,
    meta: &ConversationMeta,
    history_slashes: &[String],
    transcript_stat: Option<(u64, u64)>,
    db_stat: Option<(u64, u64)>,
) -> SessionMetrics {
    let (transcript_size, transcript_mtime) = transcript_stat.unwrap_or((0, 0));
    let (db_size, db_mtime) = db_stat.unwrap_or((0, 0));

    let mut m = SessionMetrics {
        schema_version: ANALYTICS_CACHE_SCHEMA_VERSION,
        profile_id: profile_id.to_string(),
        conversation_id: meta.conversation_id.clone(),
        title: meta.title.clone(),
        workspace_display: meta.workspace_display.clone(),
        project_name: meta.project_name.clone(),
        agent_name: meta.agent_name.clone(),
        parent_cid: meta.parent_cid.clone(),
        spawner_cid: meta.spawner_cid.clone(),
        nesting_depth: meta.nesting_depth,
        step_count: meta.step_count,
        is_running: meta.is_running,
        is_killed: meta.is_killed,
        first_timestamp_epoch: 0.0,
        last_modified_epoch: meta.last_modified_epoch,
        transcript_size,
        transcript_mtime,
        db_size,
        db_mtime,
        user_turns: 0,
        planner_turns: 0,
        first_prompt_chars: 0,
        user_prompt_chars_sum: 0,
        short_followup_turns: 0,
        max_consecutive_short_followups: 0,
        input_tokens: 0,
        cache_read_tokens: 0,
        output_tokens: 0,
        thinking_tokens: 0,
        thinking_tokens_exact: false,
        peak_context_tokens: 0,
        context_limit_tokens: DEFAULT_CONTEXT_LIMIT_TOKENS,
        turns_over_context_threshold: 0,
        checkpoint_count: 0,
        max_checkpoint_uncached_tokens: 0,
        tool_calls_total: 0,
        tool_errors_total: 0,
        error_messages_total: 0,
        max_consecutive_errors: 0,
        subagent_invocations: 0,
        skill_reads: 0,
        slash_commands: history_slashes.iter().take(64).cloned().collect(),
        avg_ttft_ms: 0,
        avg_stream_ms: 0,
        latency_samples: 0,
        models: BTreeMap::new(),
        tools: BTreeMap::new(),
        signals: SessionDiagnosticCounters::default(),
    };

    let mut per_turn_contexts: Vec<u64> = Vec::new();
    let mut est_thinking_tokens: u64 = 0;
    let mut pending_tools: VecDeque<String> = VecDeque::new();
    let mut cur_error_streak: u32 = 0;
    let mut cur_short_streak: u32 = 0;
    let mut has_transcript_tokens = false;
    let mut has_transcript_models = false;
    let mut last_planner_epoch: Option<f64> = None;
    let mut last_planner_model: Option<String> = None;
    let mut last_planner_ctx: u64 = 0;
    let mut last_planner_cache_ratio: f64 = 0.0;
    let mut just_had_checkpoint = false;
    let mut first_prompt_grounded = false;
    let mut first_prompt_has_slash = false;

    if transcript_size > 0 {
        if let Some(vfile) = dirs.open_transcript(&meta.conversation_id) {
            let mut reader = BufReader::with_capacity(65_536, vfile.file);
            let mut line_buf = String::with_capacity(4096);
            loop {
                line_buf.clear();
                let Ok(n) = reader.read_line(&mut line_buf) else {
                    break;
                };
                if n == 0 {
                    break;
                }
                let trimmed = line_buf.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(step) = serde_json::from_str::<TranscriptLineFast>(trimmed) else {
                    continue;
                };

                let step_epoch = step.created_at.as_deref().and_then(parse_iso_timestamp);
                if m.first_timestamp_epoch <= 0.0 {
                    if let Some(ep) = step_epoch {
                        m.first_timestamp_epoch = ep;
                    }
                }

                match step.step_type.as_deref().unwrap_or("") {
                    "USER_INPUT" => {
                        let char_len = step.content.char_len;
                        if m.user_turns == 0 {
                            m.first_prompt_chars = char_len.min(u32::MAX as usize) as u32;
                            first_prompt_grounded = step.content.has_grounding;
                            first_prompt_has_slash = step.content.leading_slash.is_some();
                            cur_short_streak = 0;
                        } else {
                            if char_len < SHORT_FOLLOWUP_MAX_CHARS {
                                m.short_followup_turns = m.short_followup_turns.saturating_add(1);
                                cur_short_streak = cur_short_streak.saturating_add(1);
                                if cur_short_streak > m.max_consecutive_short_followups {
                                    m.max_consecutive_short_followups = cur_short_streak;
                                }
                            } else {
                                cur_short_streak = 0;
                            }
                            if last_planner_ctx >= LATE_CONSTRAINT_CTX_TOKENS && char_len >= 120 {
                                m.signals.late_constraint_turns =
                                    m.signals.late_constraint_turns.saturating_add(1);
                            }
                        }
                        if step.content.looks_like_raw_error_paste {
                            m.signals.raw_error_paste_turns =
                                m.signals.raw_error_paste_turns.saturating_add(1);
                        }
                        m.user_turns = m.user_turns.saturating_add(1);
                        m.user_prompt_chars_sum =
                            m.user_prompt_chars_sum.saturating_add(char_len as u64);

                        if let Some(cmd) = step.content.leading_slash {
                            if m.slash_commands.len() < 64 && !m.slash_commands.contains(&cmd) {
                                m.slash_commands.push(cmd);
                            }
                        }
                    }
                    "PLANNER_RESPONSE" => {
                        m.planner_turns = m.planner_turns.saturating_add(1);
                        let inp = step.input_tokens;
                        let cread = step.cache_read_tokens;
                        let outp = step.output_tokens;
                        if inp > 0 || cread > 0 || outp > 0 {
                            has_transcript_tokens = true;
                        }
                        m.input_tokens = m.input_tokens.saturating_add(inp);
                        m.cache_read_tokens = m.cache_read_tokens.saturating_add(cread);
                        m.output_tokens = m.output_tokens.saturating_add(outp);

                        let ctx = inp.saturating_add(cread);
                        if ctx > 0 {
                            if ctx > m.peak_context_tokens {
                                m.peak_context_tokens = ctx;
                            }
                            per_turn_contexts.push(ctx);
                        }

                        let idle_secs = match (step_epoch, last_planner_epoch) {
                            (Some(cur), Some(prev)) => (cur - prev).max(0.0),
                            _ => 0.0,
                        };
                        let idle_u32 = idle_secs.min(u32::MAX as f64) as u32;
                        if idle_u32 > m.signals.max_idle_gap_secs {
                            m.signals.max_idle_gap_secs = idle_u32;
                        }

                        let cur_slug = step
                            .model
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                            .map(canonical_model_slug);
                        let mut switched = false;
                        if let (Some(ref cur), Some(ref prev)) = (&cur_slug, &last_planner_model) {
                            if cur != prev {
                                switched = true;
                                m.signals.model_switches =
                                    m.signals.model_switches.saturating_add(1);
                            }
                        }

                        let prompt_tok = inp.saturating_add(cread);
                        let turn_cache_ratio = if prompt_tok == 0 {
                            0.0
                        } else {
                            cread as f64 / prompt_tok as f64
                        };
                        if m.planner_turns > 1 {
                            if let Some(lost_tokens) = detect_true_cache_break(
                                last_planner_ctx,
                                last_planner_cache_ratio,
                                inp,
                                cread,
                            ) {
                                if just_had_checkpoint {
                                    m.signals.cache_breaks_compaction =
                                        m.signals.cache_breaks_compaction.saturating_add(1);
                                } else if switched {
                                    m.signals.cache_breaks_model_switch =
                                        m.signals.cache_breaks_model_switch.saturating_add(1);
                                } else if idle_secs >= IDLE_CACHE_BREAK_SECS {
                                    m.signals.cache_breaks_idle =
                                        m.signals.cache_breaks_idle.saturating_add(1);
                                } else {
                                    m.signals.cache_breaks_other =
                                        m.signals.cache_breaks_other.saturating_add(1);
                                }
                                m.signals.wasted_cache_miss_tokens = m
                                    .signals
                                    .wasted_cache_miss_tokens
                                    .saturating_add(lost_tokens);
                            }
                        }
                        if ctx > BLOAT_REPLAY_FLOOR_TOKENS {
                            m.signals.wasted_bloat_replay_tokens = m
                                .signals
                                .wasted_bloat_replay_tokens
                                .saturating_add(ctx - BLOAT_REPLAY_FLOOR_TOKENS);
                        }
                        if cur_error_streak >= 2 {
                            m.signals.wasted_error_loop_tokens = m
                                .signals
                                .wasted_error_loop_tokens
                                .saturating_add(inp.saturating_add(outp));
                        }

                        if step_epoch.is_some() {
                            last_planner_epoch = step_epoch;
                        }
                        if let Some(slug) = cur_slug {
                            has_transcript_models = true;
                            let mb = m.models.entry(slug.clone()).or_default();
                            mb.turns = mb.turns.saturating_add(1);
                            mb.input_tokens = mb.input_tokens.saturating_add(inp);
                            mb.cache_read_tokens = mb.cache_read_tokens.saturating_add(cread);
                            mb.output_tokens = mb.output_tokens.saturating_add(outp);
                            last_planner_model = Some(slug);
                        }
                        if prompt_tok > 0 {
                            last_planner_cache_ratio = turn_cache_ratio;
                        }
                        last_planner_ctx = ctx;
                        just_had_checkpoint = false;

                        if step.thinking.0 > 0 {
                            est_thinking_tokens =
                                est_thinking_tokens.saturating_add((step.thinking.0 / 4) as u64);
                        }

                        for tc in step.tool_calls {
                            let name = sanitize_terminal_text(
                                tc.name.as_deref().unwrap_or("unknown"),
                                48,
                            );
                            let final_name = if name.is_empty() {
                                "unknown".to_string()
                            } else {
                                name
                            };
                            m.tool_calls_total = m.tool_calls_total.saturating_add(1);
                            let tb = m.tools.entry(final_name.clone()).or_default();
                            tb.calls = tb.calls.saturating_add(1);

                            if final_name == "invoke_subagent" || final_name == "swarm" {
                                m.subagent_invocations = m.subagent_invocations.saturating_add(1);
                            } else if final_name == "read_file" && tc.args.0 {
                                m.skill_reads = m.skill_reads.saturating_add(1);
                            }
                            pending_tools.push_back(final_name);
                        }
                    }
                    "CHECKPOINT" => {
                        m.checkpoint_count = m.checkpoint_count.saturating_add(1);
                        just_had_checkpoint = true;
                        let inp = step.input_tokens;
                        let cread = step.cache_read_tokens;
                        let outp = step.output_tokens;
                        if inp > 0 || cread > 0 || outp > 0 {
                            has_transcript_tokens = true;
                        }
                        m.input_tokens = m.input_tokens.saturating_add(inp);
                        m.cache_read_tokens = m.cache_read_tokens.saturating_add(cread);
                        m.output_tokens = m.output_tokens.saturating_add(outp);
                        if cread == 0 && inp > 20_000 {
                            m.signals.wasted_cache_miss_tokens =
                                m.signals.wasted_cache_miss_tokens.saturating_add(inp);
                        }
                        if cread == 0 && inp > m.max_checkpoint_uncached_tokens {
                            m.max_checkpoint_uncached_tokens = inp;
                        }
                    }
                    "GENERIC" => {
                        let tool_name = pending_tools
                            .pop_front()
                            .unwrap_or_else(|| "unknown".to_string());
                        let status = step.status.as_deref().unwrap_or("");
                        let is_err = status == "ERROR"
                            || step.exit_code.is_some_and(|c| c != 0)
                            || step.error.non_empty;
                        if is_err {
                            let is_permission_block = step.error.permission_block
                                || (!step.error.non_empty && step.content.permission_block);
                            m.tool_errors_total = m.tool_errors_total.saturating_add(1);
                            let tb = m.tools.entry(tool_name).or_default();
                            tb.errors = tb.errors.saturating_add(1);
                            if !is_permission_block {
                                cur_error_streak = cur_error_streak.saturating_add(1);
                                if cur_error_streak > m.max_consecutive_errors {
                                    m.max_consecutive_errors = cur_error_streak;
                                }
                            }
                        } else if status == "DONE" && step.exit_code.unwrap_or(0) == 0 {
                            cur_error_streak = 0;
                        }
                    }
                    "ERROR_MESSAGE" => {
                        m.error_messages_total = m.error_messages_total.saturating_add(1);
                        cur_error_streak = cur_error_streak.saturating_add(1);
                        if cur_error_streak > m.max_consecutive_errors {
                            m.max_consecutive_errors = cur_error_streak;
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let gen_entries = if db_size > 0 {
        load_gen_metadata_with_dirs(dirs, &meta.conversation_id)
    } else {
        Vec::new()
    };

    if !gen_entries.is_empty() {
        let mut gm_thinking_sum: u64 = 0;
        let mut gm_in_sum: u64 = 0;
        let mut gm_cread_sum: u64 = 0;
        let mut gm_out_sum: u64 = 0;
        let mut gm_ctx_limit: u64 = 0;
        let mut gm_ctx_est_peak: u64 = 0;
        let mut gm_ttft_sum: u64 = 0;
        let mut gm_stream_sum: u64 = 0;
        let mut gm_latency_cnt: u32 = 0;
        let mut gm_models: BTreeMap<String, ModelBreakdown> = BTreeMap::new();
        let mut gm_turn_ctxs: Vec<u64> = Vec::with_capacity(gen_entries.len());

        for g in &gen_entries {
            gm_in_sum = gm_in_sum.saturating_add(g.input_tokens);
            gm_cread_sum = gm_cread_sum.saturating_add(g.cache_read_tokens);
            gm_out_sum = gm_out_sum.saturating_add(g.output_tokens);
            gm_thinking_sum = gm_thinking_sum.saturating_add(g.thinking_tokens);
            if g.context_limit_tokens > gm_ctx_limit {
                gm_ctx_limit = g.context_limit_tokens;
            }
            if g.context_est_tokens > gm_ctx_est_peak {
                gm_ctx_est_peak = g.context_est_tokens;
            }
            if g.context_est_tokens > 0 {
                gm_turn_ctxs.push(g.context_est_tokens);
            } else {
                let prompt_sum = g.input_tokens.saturating_add(g.cache_read_tokens);
                if prompt_sum > 0 {
                    gm_turn_ctxs.push(prompt_sum);
                }
            }
            if g.ttft_ms > 0 || g.stream_ms > 0 {
                gm_ttft_sum = gm_ttft_sum.saturating_add(g.ttft_ms);
                gm_stream_sum = gm_stream_sum.saturating_add(g.stream_ms);
                gm_latency_cnt = gm_latency_cnt.saturating_add(1);
            }
            let slug_src = if !g.model_display.is_empty() {
                &g.model_display
            } else {
                &g.model_slug
            };
            if !slug_src.is_empty() {
                let slug = canonical_model_slug(slug_src);
                let mb = gm_models.entry(slug).or_default();
                mb.turns = mb.turns.saturating_add(1);
                mb.input_tokens = mb.input_tokens.saturating_add(g.input_tokens);
                mb.cache_read_tokens = mb.cache_read_tokens.saturating_add(g.cache_read_tokens);
                mb.output_tokens = mb.output_tokens.saturating_add(g.output_tokens);
                mb.thinking_tokens = mb.thinking_tokens.saturating_add(g.thinking_tokens);
            }
        }

        m.thinking_tokens = gm_thinking_sum;
        m.thinking_tokens_exact = true;

        if gm_ctx_limit > 0 {
            m.context_limit_tokens = gm_ctx_limit;
        }
        if gm_ctx_est_peak > m.peak_context_tokens {
            m.peak_context_tokens = gm_ctx_est_peak;
        }
        if gm_latency_cnt > 0 {
            m.latency_samples = gm_latency_cnt;
            m.avg_ttft_ms = gm_ttft_sum / u64::from(gm_latency_cnt);
            m.avg_stream_ms = gm_stream_sum / u64::from(gm_latency_cnt);
        }

        if !has_transcript_tokens && (gm_in_sum > 0 || gm_cread_sum > 0 || gm_out_sum > 0) {
            m.input_tokens = gm_in_sum;
            m.cache_read_tokens = gm_cread_sum;
            m.output_tokens = gm_out_sum;
            if m.planner_turns == 0 {
                m.planner_turns = gen_entries.len().min(u32::MAX as usize) as u32;
            }
            if per_turn_contexts.is_empty() {
                per_turn_contexts = gm_turn_ctxs;
            }
        }
        if (!has_transcript_models || m.models.is_empty()) && !gm_models.is_empty() {
            m.models = gm_models;
        } else if !m.models.is_empty() && gm_thinking_sum > 0 {
            distribute_thinking_tokens(&mut m.models, &gen_entries, gm_thinking_sum);
        }
    } else if est_thinking_tokens > 0 {
        m.thinking_tokens = est_thinking_tokens;
        m.thinking_tokens_exact = false;
    }

    let ctx_ratio_limit = (m.context_limit_tokens as f64 * CONTEXT_BLOAT_RATIO_THRESHOLD) as u64;
    let bloat_threshold = CONTEXT_BLOAT_ABS_THRESHOLD.min(ctx_ratio_limit.max(1));
    m.turns_over_context_threshold = per_turn_contexts
        .iter()
        .filter(|&&c| c > bloat_threshold)
        .count() as u32;

    m.signals.vague_opening = m.user_turns > 0
        && m.first_prompt_chars < 60
        && !first_prompt_grounded
        && !first_prompt_has_slash
        && m.planner_turns >= 6
        && m.tool_calls_total >= 10;

    if m.first_timestamp_epoch <= 0.0 {
        m.first_timestamp_epoch = m.last_modified_epoch;
    }

    m
}

/// Parse a single conversation's `transcript.jsonl` and enrich with `gen_metadata` from `<cid>.db`.
pub fn parse_session_metrics(
    profile_id: &str,
    profile_home: &Path,
    meta: &ConversationMeta,
    history_slashes: &[String],
    transcript_stat: Option<(u64, u64)>,
    db_stat: Option<(u64, u64)>,
    real_home: Option<&Path>,
) -> SessionMetrics {
    if let Ok(Some(dirs)) = VerifiedTelemetryDirs::open(profile_home, real_home) {
        return parse_session_metrics_with_dirs(
            profile_id,
            &dirs,
            meta,
            history_slashes,
            transcript_stat,
            db_stat,
        );
    }
    let (ts, tm) = transcript_stat.unwrap_or((0, 0));
    let (ds, dm) = db_stat.unwrap_or((0, 0));
    SessionMetrics {
        schema_version: ANALYTICS_CACHE_SCHEMA_VERSION,
        profile_id: profile_id.to_string(),
        conversation_id: meta.conversation_id.clone(),
        title: meta.title.clone(),
        workspace_display: meta.workspace_display.clone(),
        project_name: meta.project_name.clone(),
        agent_name: meta.agent_name.clone(),
        parent_cid: meta.parent_cid.clone(),
        spawner_cid: meta.spawner_cid.clone(),
        nesting_depth: meta.nesting_depth,
        step_count: meta.step_count,
        is_running: meta.is_running,
        is_killed: meta.is_killed,
        first_timestamp_epoch: meta.last_modified_epoch,
        last_modified_epoch: meta.last_modified_epoch,
        transcript_size: ts,
        transcript_mtime: tm,
        db_size: ds,
        db_mtime: dm,
        user_turns: 0,
        planner_turns: 0,
        first_prompt_chars: 0,
        user_prompt_chars_sum: 0,
        short_followup_turns: 0,
        max_consecutive_short_followups: 0,
        input_tokens: 0,
        cache_read_tokens: 0,
        output_tokens: 0,
        thinking_tokens: 0,
        thinking_tokens_exact: false,
        peak_context_tokens: 0,
        context_limit_tokens: DEFAULT_CONTEXT_LIMIT_TOKENS,
        turns_over_context_threshold: 0,
        checkpoint_count: 0,
        max_checkpoint_uncached_tokens: 0,
        tool_calls_total: 0,
        tool_errors_total: 0,
        error_messages_total: 0,
        max_consecutive_errors: 0,
        subagent_invocations: 0,
        skill_reads: 0,
        slash_commands: history_slashes.iter().take(64).cloned().collect(),
        avg_ttft_ms: 0,
        avg_stream_ms: 0,
        latency_samples: 0,
        models: BTreeMap::new(),
        tools: BTreeMap::new(),
        signals: SessionDiagnosticCounters::default(),
    }
}

pub fn load_analytics_cache_store(real_home: Option<&Path>) -> AnalyticsCacheStore {
    let mut store = AnalyticsCacheStore::default();
    let Ok(cache_dir) = get_safe_persistent_cache_dir(real_home) else {
        return store;
    };
    let Ok(Some(bytes)) =
        safe_read_bytes(&cache_dir, ANALYTICS_CACHE_FILENAME, MAX_ANALYTICS_CACHE_BYTES)
    else {
        return store;
    };
    for raw_line in bytes.split(|&b| b == b'\n') {
        let start = raw_line
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .unwrap_or(raw_line.len());
        let end = raw_line
            .iter()
            .rposition(|b| !b.is_ascii_whitespace())
            .map_or(start, |i| i + 1);
        let trimmed = &raw_line[start..end];
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_slice::<CacheRecord>(trimmed) {
            match rec {
                CacheRecord::ProfileFp(fp) => {
                    if fp.schema_version == ANALYTICS_CACHE_SCHEMA_VERSION {
                        store.profiles.insert(fp.profile_id.clone(), fp);
                    }
                }
                CacheRecord::Session(entry) => {
                    if entry.schema_version == ANALYTICS_CACHE_SCHEMA_VERSION
                        && validate_uuid(&entry.conversation_id).is_ok()
                    {
                        store.sessions.insert(
                            (entry.profile_id.clone(), entry.conversation_id.clone()),
                            *entry,
                        );
                    }
                }
            }
        }
    }
    store
}

fn save_analytics_cache_store(store: &AnalyticsCacheStore, real_home: Option<&Path>) {
    let Ok(cache_dir) = get_safe_persistent_cache_dir(real_home) else {
        return;
    };
    let est_bytes = store
        .profiles
        .len()
        .saturating_mul(120)
        .saturating_add(store.sessions.len().saturating_mul(260));
    let mut buf = Vec::with_capacity(est_bytes);
    for fp in store.profiles.values() {
        if let Ok(line) = serde_json::to_vec(&CacheRecord::ProfileFp(fp.clone())) {
            buf.extend_from_slice(&line);
            buf.push(b'\n');
        }
    }
    for entry in store.sessions.values() {
        if let Ok(line) = serde_json::to_vec(&CacheRecord::Session(Box::new(entry.clone()))) {
            buf.extend_from_slice(&line);
            buf.push(b'\n');
        }
    }
    if (buf.len() as u64) <= MAX_ANALYTICS_CACHE_BYTES {
        let _ = atomic_write_jsonl(&cache_dir, ANALYTICS_CACHE_FILENAME, &buf);
    }
}

struct DirtyJob {
    profile_id: String,
    dirs_idx: usize,
    meta: ConversationMeta,
    history_slashes: Vec<String>,
    transcript_stat: Option<(u64, u64)>,
    db_stat: Option<(u64, u64)>,
}

/// Incrementally collect zero-content `SessionMetrics` using an in-RAM `AnalyticsCacheStore`.
/// Fast-path skips opening `conversation_summaries.db` and `history.jsonl` for unchanged profiles,
/// and processes all dirty conversations across a work-stealing multi-core thread pool.
pub fn collect_all_profile_sessions_with_store(
    profiles: &[ProfileSpec],
    store: &mut AnalyticsCacheStore,
    real_home: Option<&Path>,
) -> Vec<SessionMetrics> {
    let mut all_sessions: Vec<SessionMetrics> = Vec::new();
    let mut new_profiles: BTreeMap<String, ProfileFingerprint> = BTreeMap::new();
    let mut new_sessions_map: BTreeMap<(String, String), SessionMetrics> = BTreeMap::new();
    let mut profile_dirs: Vec<VerifiedTelemetryDirs> = Vec::with_capacity(profiles.len());
    let mut dirty_jobs: Vec<DirtyJob> = Vec::new();
    let mut any_dirty = false;

    for prof in profiles {
        let Ok(Some(dirs)) = VerifiedTelemetryDirs::open(Path::new(&prof.home_dir), real_home)
        else {
            continue;
        };
        let (sum_db, sum_wal) = dirs.stat_summaries();
        let Some((db_sz, db_mt)) = sum_db else {
            continue;
        };
        let (wal_sz, wal_mt) = sum_wal.unwrap_or((0, 0));
        let cur_fp = ProfileFingerprint {
            schema_version: ANALYTICS_CACHE_SCHEMA_VERSION,
            profile_id: prof.id.clone(),
            summaries_db_size: db_sz,
            summaries_db_mtime: db_mt,
            summaries_wal_size: wal_sz,
            summaries_wal_mtime: wal_mt,
        };

        // Fast-path: summaries db/wal match fingerprint AND all running + top-5 recent cached sessions match on disk.
        if let Some(prev_fp) = store.profiles.get(&prof.id) {
            if prev_fp == &cur_fp {
                let mut prof_cached: Vec<&SessionMetrics> = store
                    .sessions
                    .values()
                    .filter(|s| s.profile_id == prof.id)
                    .collect();
                if !prof_cached.is_empty() {
                    prof_cached.sort_by(|a, b| {
                        b.is_running
                            .cmp(&a.is_running)
                            .then_with(|| {
                                b.last_modified_epoch
                                    .partial_cmp(&a.last_modified_epoch)
                                    .unwrap_or(std::cmp::Ordering::Equal)
                            })
                    });
                    let mut fast_ok = true;
                    for (idx, s) in prof_cached.iter().enumerate() {
                        if !s.is_running && idx >= FAST_PATH_TOP_RECENT_CHECKS {
                            break;
                        }
                        let (t_sz, t_mt) =
                            dirs.stat_transcript(&s.conversation_id).unwrap_or((0, 0));
                        let (d_sz, d_mt) = dirs.stat_conv_db(&s.conversation_id).unwrap_or((0, 0));
                        if s.transcript_size != t_sz
                            || s.transcript_mtime != t_mt
                            || s.db_size != d_sz
                            || s.db_mtime != d_mt
                        {
                            fast_ok = false;
                            break;
                        }
                    }
                    if fast_ok {
                        new_profiles.insert(prof.id.clone(), cur_fp);
                        for s in prof_cached {
                            new_sessions_map.insert(
                                (s.profile_id.clone(), s.conversation_id.clone()),
                                s.clone(),
                            );
                            all_sessions.push(s.clone());
                        }
                        continue;
                    }
                }
            }
        }

        // Slow-path for this profile: scan summaries db once, stat conversations, queue only dirty rows.
        any_dirty = true;
        let metas = load_all_conversation_metas_with_dirs(&dirs, real_home);
        let dirs_idx = profile_dirs.len();
        profile_dirs.push(dirs);
        let dirs_ref = &profile_dirs[dirs_idx];
        let mut prof_dirty_metas: Vec<(ConversationMeta, Option<FileStat>, Option<FileStat>)> =
            Vec::new();

        for meta in metas {
            let t_stat = dirs_ref.stat_transcript(&meta.conversation_id);
            let db_stat = dirs_ref.stat_conv_db(&meta.conversation_id);
            let (t_sz, t_mt) = t_stat.unwrap_or((0, 0));
            let (d_sz, d_mt) = db_stat.unwrap_or((0, 0));
            let key = (prof.id.clone(), meta.conversation_id.clone());

            if let Some(cached) = store.sessions.get(&key) {
                if cached.transcript_size == t_sz
                    && cached.transcript_mtime == t_mt
                    && cached.db_size == d_sz
                    && cached.db_mtime == d_mt
                {
                    let mut updated = cached.clone();
                    updated.title = meta.title;
                    updated.workspace_display = meta.workspace_display;
                    updated.project_name = meta.project_name;
                    updated.agent_name = meta.agent_name;
                    updated.parent_cid = meta.parent_cid;
                    updated.spawner_cid = meta.spawner_cid;
                    updated.nesting_depth = meta.nesting_depth;
                    updated.step_count = meta.step_count;
                    updated.is_running = meta.is_running;
                    updated.is_killed = meta.is_killed;
                    updated.last_modified_epoch = meta.last_modified_epoch;
                    new_sessions_map.insert(key, updated.clone());
                    all_sessions.push(updated);
                    continue;
                }
            }
            prof_dirty_metas.push((meta, t_stat, db_stat));
        }

        // Lazy-load history.jsonl ONLY when this profile has at least 1 dirty conversation.
        if !prof_dirty_metas.is_empty() {
            let history_map = load_history_slash_commands_with_dirs(dirs_ref);
            for (meta, t_stat, db_stat) in prof_dirty_metas {
                let slashes = history_map
                    .get(&meta.conversation_id)
                    .cloned()
                    .unwrap_or_default();
                dirty_jobs.push(DirtyJob {
                    profile_id: prof.id.clone(),
                    dirs_idx,
                    meta,
                    history_slashes: slashes,
                    transcript_stat: t_stat,
                    db_stat,
                });
            }
        }
        new_profiles.insert(prof.id.clone(), cur_fp);
    }

    // Multi-core work-stealing pool for all dirty conversations across all profiles.
    if !dirty_jobs.is_empty() {
        let num_workers = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 16)
            .min(dirty_jobs.len());
        let next_idx = AtomicUsize::new(0);
        let jobs_ref = &dirty_jobs;
        let dirs_ref = &profile_dirs;

        let worker_results: Vec<Vec<SessionMetrics>> = thread::scope(|s| {
            let handles: Vec<_> = (0..num_workers)
                .map(|_| {
                    s.spawn(|| {
                        let mut local = Vec::new();
                        loop {
                            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                            let Some(job) = jobs_ref.get(idx) else {
                                break;
                            };
                            let parsed = parse_session_metrics_with_dirs(
                                &job.profile_id,
                                &dirs_ref[job.dirs_idx],
                                &job.meta,
                                &job.history_slashes,
                                job.transcript_stat,
                                job.db_stat,
                            );
                            local.push(parsed);
                        }
                        local
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_default())
                .collect()
        });

        for batch in worker_results {
            for row in batch {
                new_sessions_map.insert(
                    (row.profile_id.clone(), row.conversation_id.clone()),
                    row.clone(),
                );
                all_sessions.push(row);
            }
        }
    }

    let fp_changed = new_profiles != store.profiles;
    let count_changed = new_sessions_map.len() != store.sessions.len();
    if any_dirty || fp_changed || count_changed {
        store.profiles = new_profiles;
        store.sessions = new_sessions_map;
        save_analytics_cache_store(store, real_home);
    }

    all_sessions
}

/// Incrementally collect zero-content `SessionMetrics` across all provided profiles in parallel.
pub fn collect_all_profile_sessions(
    profiles: &[ProfileSpec],
    real_home: Option<&Path>,
) -> Vec<SessionMetrics> {
    let mut store = load_analytics_cache_store(real_home);
    collect_all_profile_sessions_with_store(profiles, &mut store, real_home)
}

/// On-demand redacted tool error sample (NEVER cached on disk).
#[derive(Debug, Clone, Serialize)]
pub struct ToolErrorSample {
    pub step_index: u32,
    pub tool: String,
    pub exit_code: Option<i64>,
    pub summary: String,
}

/// Strip Antigravity command wrapper boilerplate (`Created At:...Command output:`)
/// and pick the first high-signal error line, redacted for privacy.
pub fn summarize_tool_error(raw: &str, max_chars: usize) -> String {
    let body = if let Some(idx) = raw.find("Command output:") {
        raw[idx + "Command output:".len()..].trim()
    } else if raw.trim_start().starts_with("Created At:") {
        let mut s = raw.trim();
        for marker in ["Command exited with code", "Completed At:"] {
            if let Some(pos) = s.find(marker) {
                let after = &s[pos..];
                if let Some(nl) = after.find('\n') {
                    s = after[nl + 1..].trim();
                } else if marker == "Command exited with code" {
                    if let Some(dot) = after.find('.') {
                        s = after[dot + 1..].trim();
                    }
                }
            }
        }
        s
    } else {
        raw.trim()
    };

    let lines: Vec<&str> = body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();

    const ERROR_MARKERS: [&str; 13] = [
        "error[",
        "error:",
        "failed",
        "panicked",
        "fatal:",
        "exception",
        "traceback",
        "permission denied",
        "timed out",
        "connection reset",
        "connection refused",
        "no such file",
        "cannot find",
    ];
    const NOISE_PREFIXES: [&str; 8] = [
        "Compiling ",
        "Checking ",
        "Finished ",
        "Running ",
        "Downloading ",
        "Updating ",
        "warning:",
        "Blocking waiting",
    ];

    let chosen = lines
        .iter()
        .copied()
        .find(|line| {
            let low = line.to_ascii_lowercase();
            // Skip cargo's passing summary line `test result: ok. 0 passed; 0 failed; ...`
            if low.starts_with("test result: ok.") || (low.contains("0 failed") && !low.contains("error")) {
                return false;
            }
            ERROR_MARKERS.iter().any(|m| low.contains(m))
        })
        .or_else(|| {
            lines
                .iter()
                .copied()
                .find(|line| !NOISE_PREFIXES.iter().any(|p| line.starts_with(p)))
        })
        .or_else(|| lines.first().copied())
        .unwrap_or_else(|| raw.trim());

    let redacted = redact_sensitive_text(chosen, max_chars.saturating_mul(2));
    // Collapse verbose Go TCP wrapper around redacted IPs so the real error reason stays visible.
    let collapsed = if let Some(start) = redacted.find("read tcp [REDACTED_IP]") {
        let after = &redacted[start..];
        let cut = after
            .find(": read: ")
            .map(|i| i + ": read: ".len())
            .or_else(|| after.find("->[REDACTED_IP]").and_then(|i| after[i..].find(": ").map(|j| i + j + 2)));
        if let Some(len) = cut {
            let mut s = format!("{}tcp: {}", &redacted[..start], &after[len..]);
            s = s.replace("API error (attempt 1): stream reading error: ", "API error: ");
            s
        } else {
            redacted
        }
    } else {
        redacted
    };
    let count = collapsed.chars().count();
    if count > max_chars && max_chars > 1 {
        let mut out: String = collapsed.chars().take(max_chars - 1).collect();
        out.push('…');
        out
    } else {
        collapsed
    }
}

/// Extract up to `max_samples` redacted, de-boilerplated tool/runtime error samples on demand.
pub fn extract_session_tool_errors(
    profile_home: &Path,
    cid: &str,
    max_samples: usize,
    real_home: Option<&Path>,
) -> Vec<ToolErrorSample> {
    if max_samples == 0 {
        return Vec::new();
    }
    analyze_session_diagnostics(profile_home, cid, max_samples, real_home).tool_errors
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum CacheBreakCause {
    IdleTtl,
    ModelSwitch,
    CompactionReset,
    PrefixBust,
}

impl CacheBreakCause {
    pub fn label(self) -> &'static str {
        match self {
            Self::IdleTtl => "IDLE",
            Self::ModelSwitch => "SWITCH",
            Self::CompactionReset => "COMPACT",
            Self::PrefixBust => "EVICT",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CacheBreakEvent {
    pub turn_index: u32,
    pub step_index: u32,
    pub cause: CacheBreakCause,
    pub idle_secs: u32,
    pub prev_cache_pct: u8,
    pub new_cache_pct: u8,
    pub uncached_tokens: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TurnPoint {
    pub turn_index: u32,
    pub context_tokens: u64,
    pub cache_hit_pct: u8,
    pub had_checkpoint: bool,
    pub had_cache_break: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum IssueSeverity {
    Info,
    Warn,
    Crit,
}

#[derive(Debug, Clone, Serialize)]
pub struct PromptIssue {
    pub severity: IssueSeverity,
    pub code: &'static str,
    pub title: String,
    pub detail: String,
    pub fix: String,
    pub impact_tokens: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SessionDiagnostics {
    pub turn_points: Vec<TurnPoint>,
    pub cache_breaks: Vec<CacheBreakEvent>,
    pub prompt_issues: Vec<PromptIssue>,
    pub top_failing_tools: Vec<(String, u32, u32)>,
    pub tool_errors: Vec<ToolErrorSample>,
    pub wasted_cache_tokens: u64,
    pub wasted_bloat_tokens: u64,
    pub wasted_error_tokens: u64,
}

fn short_model_label(slug: &str) -> &str {
    slug.strip_prefix("gemini-4-")
        .or_else(|| slug.strip_prefix("gemini-"))
        .unwrap_or(slug)
}

/// Zero-DOM typed deserializer helper that borrows JSON strings when unescaped
/// and safely ignores non-string values (e.g. structured error objects).
#[derive(Default)]
struct OptText<'a>(Option<Cow<'a, str>>);

impl<'de: 'a, 'a> Deserialize<'de> for OptText<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = OptText<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("optional string")
            }
            fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(OptText(Some(Cow::Borrowed(v))))
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(OptText(Some(Cow::Owned(v.to_string()))))
            }
            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(OptText(Some(Cow::Owned(v))))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(OptText(None))
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(OptText(None))
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                OptText::deserialize(d)
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptText(None))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OptText(None))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OptText(None))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptText(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(OptText(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(OptText(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default, Deserialize)]
struct DiagToolCall<'a> {
    #[serde(borrow, default)]
    name: OptText<'a>,
}

#[derive(Default, Deserialize)]
struct DiagTranscriptLine<'a> {
    #[serde(default)]
    step_index: u32,
    #[serde(rename = "type", borrow, default)]
    step_type: OptText<'a>,
    #[serde(borrow, default)]
    status: OptText<'a>,
    #[serde(borrow, default)]
    created_at: OptText<'a>,
    #[serde(borrow, default)]
    model: OptText<'a>,
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    cache_read_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
    exit_code: Option<i64>,
    #[serde(borrow, default)]
    error: OptText<'a>,
    #[serde(default)]
    thinking: ThinkingCharCount,
    #[serde(borrow, default)]
    content: OptText<'a>,
    #[serde(borrow, default)]
    tool_calls: Vec<DiagToolCall<'a>>,
}

/// On-demand deep local diagnostic pass for a single conversation's `transcript.jsonl`.
/// Uses a zero-DOM typed deserializer (`DiagTranscriptLine`) that skips unused fields.
pub fn analyze_session_diagnostics(
    profile_home: &Path,
    cid: &str,
    max_errors: usize,
    real_home: Option<&Path>,
) -> SessionDiagnostics {
    let mut diag = SessionDiagnostics::default();
    let Ok(Some(vfile)) =
        open_verified_telemetry_file(profile_home, TelemetryFileKind::TranscriptJsonl(cid), real_home)
    else {
        return diag;
    };

    let mut pending_tools: VecDeque<String> = VecDeque::new();
    let mut tool_stats: BTreeMap<String, (u32, u32)> = BTreeMap::new();
    let mut planner_turn: u32 = 0;
    let mut user_turns: u32 = 0;
    let mut first_prompt_chars: usize = 0;
    let mut first_prompt_grounded = false;
    let mut first_prompt_has_slash = false;
    let mut short_followups: u32 = 0;
    let mut short_streak: u32 = 0;
    let mut max_short_streak: u32 = 0;
    let mut short_turn_nums: Vec<u32> = Vec::new();
    let mut late_constraint_turns: Vec<u32> = Vec::new();
    let mut raw_error_paste_turns: Vec<u32> = Vec::new();

    let mut last_planner_epoch: Option<f64> = None;
    let mut last_planner_model: Option<String> = None;
    let mut last_planner_ctx: u64 = 0;
    let mut last_planner_cache_ratio: f64 = 0.0;
    let mut just_had_checkpoint = false;
    let mut last_step_was_system = false;
    let mut checkpoint_count: u32 = 0;
    let mut max_cp_uncached: u64 = 0;
    let mut cur_error_streak: u32 = 0;
    let mut max_error_streak: u32 = 0;
    let mut tool_calls_total: u32 = 0;
    let mut tool_errors_total: u32 = 0;
    let mut retry_errors_total: u32 = 0;
    let mut output_tokens_total: u64 = 0;
    let mut thinking_chars_total: u64 = 0;
    let mut peak_ctx: u64 = 0;
    let mut turns_over_250k: u32 = 0;

    let mut idle_breaks: Vec<(u32, u32, u64)> = Vec::new();
    let mut switch_breaks: Vec<(u32, u64)> = Vec::new();
    let mut compact_breaks: Vec<(u32, u64)> = Vec::new();

    let mut reader = BufReader::with_capacity(65_536, vfile.file);
    let mut line_buf = String::with_capacity(4096);
    loop {
        line_buf.clear();
        let Ok(n) = reader.read_line(&mut line_buf) else {
            break;
        };
        if n == 0 {
            break;
        }
        let trimmed = line_buf.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(step) = serde_json::from_str::<DiagTranscriptLine<'_>>(trimmed) else {
            continue;
        };
        let step_index = step.step_index;
        let step_type = step.step_type.0.as_deref().unwrap_or("");
        let step_epoch = step
            .created_at
            .0
            .as_deref()
            .and_then(parse_iso_timestamp);

        match step_type {
            "USER_INPUT" => {
                let body = step.content.0.as_deref().unwrap_or("").trim();
                let char_len = body.chars().count();
                if user_turns == 0 {
                    first_prompt_chars = char_len;
                    first_prompt_grounded = detect_prompt_grounding(body);
                    first_prompt_has_slash =
                        body.starts_with('/') && parse_leading_slash_cmd(body).is_some();
                    short_streak = 0;
                } else {
                    if char_len < SHORT_FOLLOWUP_MAX_CHARS {
                        short_followups = short_followups.saturating_add(1);
                        short_streak = short_streak.saturating_add(1);
                        if short_streak > max_short_streak {
                            max_short_streak = short_streak;
                        }
                        if short_turn_nums.len() < 8 {
                            short_turn_nums.push(user_turns + 1);
                        }
                    } else {
                        short_streak = 0;
                    }
                    if last_planner_ctx >= LATE_CONSTRAINT_CTX_TOKENS && char_len >= 120 {
                        late_constraint_turns.push(user_turns + 1);
                    }
                }
                if detect_raw_error_paste(body, char_len) {
                    raw_error_paste_turns.push(user_turns + 1);
                }
                user_turns = user_turns.saturating_add(1);
            }
            "CHECKPOINT" => {
                checkpoint_count = checkpoint_count.saturating_add(1);
                just_had_checkpoint = true;
                let inp = step.input_tokens;
                let cread = step.cache_read_tokens;
                if cread == 0 && inp > 20_000 {
                    diag.wasted_cache_tokens = diag.wasted_cache_tokens.saturating_add(inp);
                }
                if cread == 0 && inp > max_cp_uncached {
                    max_cp_uncached = inp;
                }
            }
            "PLANNER_RESPONSE" => {
                planner_turn = planner_turn.saturating_add(1);
                let inp = step.input_tokens;
                let cread = step.cache_read_tokens;
                let outp = step.output_tokens;
                output_tokens_total = output_tokens_total.saturating_add(outp);
                thinking_chars_total = thinking_chars_total.saturating_add(step.thinking.0 as u64);

                let ctx = inp.saturating_add(cread);
                if ctx > peak_ctx {
                    peak_ctx = ctx;
                }
                if ctx > CONTEXT_BLOAT_ABS_THRESHOLD {
                    turns_over_250k = turns_over_250k.saturating_add(1);
                }
                if ctx > BLOAT_REPLAY_FLOOR_TOKENS {
                    diag.wasted_bloat_tokens = diag
                        .wasted_bloat_tokens
                        .saturating_add(ctx - BLOAT_REPLAY_FLOOR_TOKENS);
                }
                if cur_error_streak >= 2 {
                    diag.wasted_error_tokens = diag
                        .wasted_error_tokens
                        .saturating_add(inp.saturating_add(outp));
                }

                let idle_secs = match (step_epoch, last_planner_epoch) {
                    (Some(cur), Some(prev)) => (cur - prev).max(0.0),
                    _ => 0.0,
                };
                let idle_u32 = idle_secs.min(u32::MAX as f64) as u32;

                let cur_slug = step
                    .model
                    .0
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(canonical_model_slug);
                let switched = matches!(
                    (&cur_slug, &last_planner_model),
                    (Some(cur), Some(prev)) if cur != prev
                );

                let turn_cache_ratio = if ctx == 0 {
                    0.0
                } else {
                    cread as f64 / ctx as f64
                };
                let mut had_break = false;
                if planner_turn > 1 {
                    if let Some(lost_tokens) = detect_true_cache_break(
                        last_planner_ctx,
                        last_planner_cache_ratio,
                        inp,
                        cread,
                    ) {
                        had_break = true;
                        let prev_pct = (last_planner_cache_ratio * 100.0).round() as u8;
                        let new_pct = (turn_cache_ratio * 100.0).round() as u8;
                        let (cause, detail) = if just_had_checkpoint {
                            compact_breaks.push((planner_turn, lost_tokens));
                            (
                                CacheBreakCause::CompactionReset,
                                "after /compact".to_string(),
                            )
                        } else if switched {
                            switch_breaks.push((planner_turn, lost_tokens));
                            let from =
                                short_model_label(last_planner_model.as_deref().unwrap_or("?"));
                            let to = short_model_label(cur_slug.as_deref().unwrap_or("?"));
                            (CacheBreakCause::ModelSwitch, format!("{from} → {to}"))
                        } else if idle_secs >= IDLE_CACHE_BREAK_SECS {
                            idle_breaks.push((planner_turn, idle_u32, lost_tokens));
                            (
                                CacheBreakCause::IdleTtl,
                                format!("idle {}m", (idle_u32 / 60).max(1)),
                            )
                        } else {
                            let reason = if last_step_was_system {
                                "system/task message"
                            } else {
                                "server cache eviction"
                            };
                            (CacheBreakCause::PrefixBust, reason.to_string())
                        };
                        diag.wasted_cache_tokens =
                            diag.wasted_cache_tokens.saturating_add(lost_tokens);
                        diag.cache_breaks.push(CacheBreakEvent {
                            turn_index: planner_turn,
                            step_index,
                            cause,
                            idle_secs: idle_u32,
                            prev_cache_pct: prev_pct,
                            new_cache_pct: new_pct,
                            uncached_tokens: lost_tokens,
                            detail,
                        });
                    }
                }

                diag.turn_points.push(TurnPoint {
                    turn_index: planner_turn,
                    context_tokens: ctx,
                    cache_hit_pct: (turn_cache_ratio * 100.0).round() as u8,
                    had_checkpoint: just_had_checkpoint,
                    had_cache_break: had_break,
                });

                if step_epoch.is_some() {
                    last_planner_epoch = step_epoch;
                }
                if let Some(slug) = cur_slug {
                    last_planner_model = Some(slug);
                }
                if ctx > 0 {
                    last_planner_cache_ratio = turn_cache_ratio;
                }
                last_planner_ctx = ctx;
                just_had_checkpoint = false;

                for tc in step.tool_calls {
                    let name =
                        sanitize_terminal_text(tc.name.0.as_deref().unwrap_or("unknown"), 48);
                    let final_name = if name.is_empty() {
                        "unknown".to_string()
                    } else {
                        name
                    };
                    tool_calls_total = tool_calls_total.saturating_add(1);
                    tool_stats.entry(final_name.clone()).or_insert((0, 0)).0 += 1;
                    pending_tools.push_back(final_name);
                }
            }
            "GENERIC" => {
                let tool = pending_tools
                    .pop_front()
                    .unwrap_or_else(|| "unknown".to_string());
                let status = step.status.0.as_deref().unwrap_or("");
                let exit_code = step.exit_code;
                let err_str = step.error.0.as_deref().unwrap_or("");
                let content = step.content.0.as_deref().unwrap_or("");
                let is_err = status == "ERROR"
                    || exit_code.is_some_and(|c| c != 0)
                    || !err_str.trim().is_empty();
                if is_err {
                    let raw_msg = if !err_str.trim().is_empty() {
                        err_str
                    } else {
                        content
                    };
                    let is_permission_block = is_permission_block_msg(raw_msg);
                    tool_errors_total = tool_errors_total.saturating_add(1);
                    tool_stats.entry(tool.clone()).or_insert((0, 0)).1 += 1;
                    if !is_permission_block {
                        retry_errors_total = retry_errors_total.saturating_add(1);
                        cur_error_streak = cur_error_streak.saturating_add(1);
                        if cur_error_streak > max_error_streak {
                            max_error_streak = cur_error_streak;
                        }
                    }
                    if diag.tool_errors.len() < max_errors {
                        diag.tool_errors.push(ToolErrorSample {
                            step_index,
                            tool,
                            exit_code,
                            summary: summarize_tool_error(raw_msg, 240),
                        });
                    }
                } else if status == "DONE" && exit_code.unwrap_or(0) == 0 {
                    cur_error_streak = 0;
                }
            }
            "ERROR_MESSAGE" => {
                cur_error_streak = cur_error_streak.saturating_add(1);
                if cur_error_streak > max_error_streak {
                    max_error_streak = cur_error_streak;
                }
                if diag.tool_errors.len() < max_errors {
                    let err_str = step.error.0.as_deref().unwrap_or("");
                    diag.tool_errors.push(ToolErrorSample {
                        step_index,
                        tool: "runtime".to_string(),
                        exit_code: None,
                        summary: summarize_tool_error(err_str, 240),
                    });
                }
            }
            _ => {}
        }
        last_step_was_system = step_type == "SYSTEM_MESSAGE";
    }

    // Sort cache breaks by biggest uncached token loss
    diag.cache_breaks
        .sort_by_key(|b| std::cmp::Reverse(b.uncached_tokens));
    diag.cache_breaks.truncate(8);

    // Top failing tools
    let mut failing: Vec<(String, u32, u32)> = tool_stats
        .into_iter()
        .filter(|(_, (_, errs))| *errs > 0)
        .map(|(name, (calls, errs))| (name, calls, errs))
        .collect();
    failing.sort_by_key(|(_, _, errs)| std::cmp::Reverse(*errs));
    failing.truncate(5);
    diag.top_failing_tools = failing;

    // Concrete Prompting Mistakes & Fixes
    let fmt = crate::analytics::format_tokens;
    let mut issues: Vec<PromptIssue> = Vec::new();

    if !idle_breaks.is_empty() {
        let loss: u64 = idle_breaks.iter().map(|(_, _, t)| *t).sum();
        let max_min = idle_breaks.iter().map(|(_, s, _)| *s).max().unwrap_or(0) / 60;
        let turns_txt = idle_breaks
            .iter()
            .take(3)
            .map(|(t, _, _)| format!("T#{t}"))
            .collect::<Vec<_>>()
            .join(", ");
        issues.push(PromptIssue {
            severity: if loss >= 250_000 {
                IssueSeverity::Crit
            } else {
                IssueSeverity::Warn
            },
            code: "IDLE_CACHE_LOSS",
            title: format!("Idle expired cache {}x (-{})", idle_breaks.len(), fmt(loss)),
            detail: format!("max {max_min}m pause · {turns_txt}"),
            fix: "Use /clear after >5m away".to_string(),
            impact_tokens: loss,
        });
    }

    if !switch_breaks.is_empty() {
        let loss: u64 = switch_breaks.iter().map(|(_, t)| *t).sum();
        let turns_txt = switch_breaks
            .iter()
            .take(3)
            .map(|(t, _)| format!("T#{t}"))
            .collect::<Vec<_>>()
            .join(", ");
        issues.push(PromptIssue {
            severity: if loss >= 150_000 {
                IssueSeverity::Crit
            } else {
                IssueSeverity::Warn
            },
            code: "MODEL_SWITCH_BUST",
            title: format!("Model switch wiped cache {}x (-{})", switch_breaks.len(), fmt(loss)),
            detail: turns_txt,
            fix: "Keep 1 model per phase; /clear before switching".to_string(),
            impact_tokens: loss,
        });
    }

    if diag.wasted_bloat_tokens > 250_000 || (peak_ctx > CONTEXT_BLOAT_ABS_THRESHOLD && turns_over_250k >= 3) {
        issues.push(PromptIssue {
            severity: if diag.wasted_bloat_tokens >= 2_000_000 || turns_over_250k >= 8 {
                IssueSeverity::Crit
            } else {
                IssueSeverity::Warn
            },
            code: "CONTEXT_REPLAY_BLOAT",
            title: format!("Context >200K replayed +{}", fmt(diag.wasted_bloat_tokens)),
            detail: format!("peak {} · {turns_over_250k}t", fmt(peak_ctx)),
            fix: "/compact near ~200K or split milestones".to_string(),
            impact_tokens: diag.wasted_bloat_tokens,
        });
    }

    let compact_loss: u64 = compact_breaks
        .iter()
        .map(|(_, t)| *t)
        .sum::<u64>()
        .max(max_cp_uncached);
    if compact_loss >= 100_000 {
        issues.push(PromptIssue {
            severity: if compact_loss >= 250_000 {
                IssueSeverity::Crit
            } else {
                IssueSeverity::Warn
            },
            code: "COMPACTION_CACHE_SPIKE",
            title: format!("Compaction burned -{}", fmt(compact_loss)),
            detail: format!("{checkpoint_count} checkpoint(s)"),
            fix: "/compact earlier before hitting soft limit".to_string(),
            impact_tokens: compact_loss,
        });
    }

    let vague_opening = user_turns > 0
        && first_prompt_chars < 60
        && !first_prompt_grounded
        && !first_prompt_has_slash
        && planner_turn >= 6
        && tool_calls_total >= 10;
    if vague_opening {
        issues.push(PromptIssue {
            severity: IssueSeverity::Warn,
            code: "VAGUE_OPENING",
            title: format!("Vague Turn 1 ({first_prompt_chars}c, no file ref)"),
            detail: format!("{planner_turn} turns · {tool_calls_total} calls"),
            fix: "Give file path + goal + verify cmd in Turn 1".to_string(),
            impact_tokens: 0,
        });
    }

    let churn_ratio = user_turns >= 6 && short_followups.saturating_mul(100) / user_turns >= 65;
    if max_short_streak >= 4 || churn_ratio {
        let sample = short_turn_nums
            .iter()
            .take(4)
            .map(|t| format!("T#{t}"))
            .collect::<Vec<_>>()
            .join(",");
        issues.push(PromptIssue {
            severity: IssueSeverity::Warn,
            code: "PROMPT_CHURN",
            title: format!("Short follow-up churn ({short_followups}/{user_turns} <80c)"),
            detail: format!("streak {max_short_streak}x · {sample}"),
            fix: "Batch feedback into 1 concrete message".to_string(),
            impact_tokens: 0,
        });
    }

    if !late_constraint_turns.is_empty() {
        let sample = late_constraint_turns
            .iter()
            .take(3)
            .map(|t| format!("T#{t}"))
            .collect::<Vec<_>>()
            .join(", ");
        issues.push(PromptIssue {
            severity: IssueSeverity::Info,
            code: "LATE_CONSTRAINTS",
            title: format!("{} large prompt(s) at ctx >220K", late_constraint_turns.len()),
            detail: sample,
            fix: "Front-load constraints or /compact first".to_string(),
            impact_tokens: 0,
        });
    }

    if !raw_error_paste_turns.is_empty() {
        let sample = raw_error_paste_turns
            .iter()
            .take(3)
            .map(|t| format!("T#{t}"))
            .collect::<Vec<_>>()
            .join(", ");
        issues.push(PromptIssue {
            severity: IssueSeverity::Info,
            code: "RAW_ERROR_PASTE",
            title: format!("{} raw error dump(s) pasted", raw_error_paste_turns.len()),
            detail: sample,
            fix: "Paste only failing line + file + expected".to_string(),
            impact_tokens: 0,
        });
    }

    let retry_err_rate_pct = retry_errors_total
        .saturating_mul(100)
        .checked_div(tool_calls_total)
        .unwrap_or(0);
    if max_error_streak >= 3 || (retry_errors_total >= 4 && retry_err_rate_pct > 20) {
        let err_rate_pct = tool_errors_total
            .saturating_mul(100)
            .checked_div(tool_calls_total)
            .unwrap_or(0);
        let top_tool = diag
            .top_failing_tools
            .first()
            .map(|(n, _, e)| format!("{n} {e}err"))
            .unwrap_or_else(|| "tools".to_string());
        issues.push(PromptIssue {
            severity: if max_error_streak >= 5 {
                IssueSeverity::Crit
            } else {
                IssueSeverity::Warn
            },
            code: "TOOL_RETRY_LOOP",
            title: format!("Retry loop {max_error_streak}x ({err_rate_pct}% err)"),
            detail: top_tool,
            fix: "Run targeted check before full build/test".to_string(),
            impact_tokens: diag.wasted_error_tokens,
        });
    }

    let est_think_tok = thinking_chars_total / 4;
    if output_tokens_total >= 500 && est_think_tok.saturating_mul(100) / output_tokens_total > 60 {
        let ratio = est_think_tok.saturating_mul(100) / output_tokens_total;
        issues.push(PromptIssue {
            severity: IssueSeverity::Info,
            code: "THINKING_OVERHEAD",
            title: format!("High thinking overhead (~{ratio}% of out)"),
            detail: "high effort vs emitted output".to_string(),
            fix: "Use lower effort tier for routine edits".to_string(),
            impact_tokens: 0,
        });
    }

    issues.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.impact_tokens.cmp(&a.impact_tokens))
    });
    issues.truncate(6);
    diag.prompt_issues = issues;

    diag
}
