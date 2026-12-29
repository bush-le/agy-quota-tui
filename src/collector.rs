//! Parallel quota collector, bounded subprocess runner, and Best Account recommendation engine.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use chrono::DateTime;
use serde_json::{json, Value};

use crate::models::{
    now_epoch_secs, safe_epoch, safe_fraction, AccountSnapshot, BestAccountRecommendation,
    BucketQuota, GroupQuota, ProfileSpec, SessionSummary,
};
use crate::profiles::locate_agy_binary;
use crate::resets::{
    detect_and_record_resets, load_reset_store, save_reset_store, try_load_reset_store, ResetEvent,
};
use crate::security::{
    atomic_write_json, build_isolated_command, build_isolated_models_command,
    build_isolated_prime_command, current_uid, get_safe_cache_dir, get_safe_empty_workspace,
    kill_process_group, open_verified_sqlite_file, purge_priming_conversation,
    redact_sensitive_text, safe_read_json, sanitize_terminal_text, validate_priming_model_name,
    validate_uuid, verify_safe_home_dir, verify_safe_workspace_dir, MAX_SQLITE_DB_BYTES,
    MAX_SQLITE_WAL_BYTES,
};
use crate::sqlite_reader::{SqliteReader, SqliteValue};

pub const MAX_SUBPROCESS_OUTPUT_BYTES: u64 = 262_144; // 256 KB hard cap
pub const SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(45);
pub const CACHE_FILENAME: &str = "quota-cache.json";

pub fn parse_iso_timestamp(iso_str: &str) -> Option<f64> {
    let trimmed = iso_str.trim();
    if trimmed.is_empty() {
        return None;
    }
    let dt = DateTime::parse_from_rfc3339(trimmed)
        .or_else(|_| {
            if trimmed.as_bytes().get(10) == Some(&b' ') {
                if let (Some(date), Some(time)) = (trimmed.get(..10), trimmed.get(11..)) {
                    let normalized = format!("{date}T{time}");
                    DateTime::parse_from_rfc3339(&normalized)
                } else {
                    DateTime::parse_from_rfc3339(trimmed)
                }
            } else {
                DateTime::parse_from_rfc3339(trimmed)
            }
        })
        .ok()?;

    let ep = dt.timestamp_millis() as f64 / 1000.0;
    if ep < 946_684_800.0 {
        return None;
    }
    safe_epoch(Some(ep))
}

/// Validate and transform `agy -p /usage --output-format json` stdout into `AccountSnapshot`.
pub fn parse_usage_json(
    raw_stdout: &str,
    profile: &ProfileSpec,
    fetched_at: Option<f64>,
) -> AccountSnapshot {
    let now = fetched_at.unwrap_or_else(now_epoch_secs);

    let Some(start_idx) = raw_stdout.find('{') else {
        let err = redact_sensitive_text(
            if raw_stdout.trim().is_empty() {
                "Empty response from agy CLI"
            } else {
                raw_stdout
            },
            240,
        );
        return AccountSnapshot {
            profile_id: profile.id.clone(),
            label: profile.label.clone(),
            command_hint: profile.command_hint.clone(),
            mode: profile.mode.clone(),
            ok: false,
            fetched_at_epoch: now,
            groups: Vec::new(),
            error: if err.is_empty() {
                "Invalid output format".to_string()
            } else {
                err
            },
            recent_sessions: Vec::new(),
        };
    };

    let Some(end_idx) = raw_stdout.rfind('}') else {
        return AccountSnapshot {
            profile_id: profile.id.clone(),
            label: profile.label.clone(),
            command_hint: profile.command_hint.clone(),
            mode: profile.mode.clone(),
            ok: false,
            fetched_at_epoch: now,
            groups: Vec::new(),
            error: "Incomplete JSON output from agy CLI".to_string(),
            recent_sessions: Vec::new(),
        };
    };

    if end_idx < start_idx {
        return AccountSnapshot {
            profile_id: profile.id.clone(),
            label: profile.label.clone(),
            command_hint: profile.command_hint.clone(),
            mode: profile.mode.clone(),
            ok: false,
            fetched_at_epoch: now,
            groups: Vec::new(),
            error: "Malformed JSON slice from agy CLI".to_string(),
            recent_sessions: Vec::new(),
        };
    }

    let json_slice = &raw_stdout[start_idx..=end_idx];
    let payload: Value = match serde_json::from_str(json_slice) {
        Ok(v) => v,
        Err(e) => {
            return AccountSnapshot {
                profile_id: profile.id.clone(),
                label: profile.label.clone(),
                command_hint: profile.command_hint.clone(),
                mode: profile.mode.clone(),
                ok: false,
                fetched_at_epoch: now,
                groups: Vec::new(),
                error: format!("JSON parse error: {}", sanitize_terminal_text(&e.to_string(), 160)),
                recent_sessions: Vec::new(),
            };
        }
    };

    let status = payload
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("ERROR");
    if status != "SUCCESS" {
        let raw_err = payload
            .get("error")
            .and_then(Value::as_str)
            .or_else(|| payload.get("response").and_then(Value::as_str))
            .unwrap_or("Query failed");
        return AccountSnapshot {
            profile_id: profile.id.clone(),
            label: profile.label.clone(),
            command_hint: profile.command_hint.clone(),
            mode: profile.mode.clone(),
            ok: false,
            fetched_at_epoch: now,
            groups: Vec::new(),
            error: redact_sensitive_text(raw_err, 240),
            recent_sessions: Vec::new(),
        };
    }

    let Some(groups_raw) = payload
        .get("command")
        .and_then(|c| c.get("data"))
        .and_then(|d| d.get("groups"))
        .and_then(Value::as_array)
    else {
        return AccountSnapshot {
            profile_id: profile.id.clone(),
            label: profile.label.clone(),
            command_hint: profile.command_hint.clone(),
            mode: profile.mode.clone(),
            ok: false,
            fetched_at_epoch: now,
            groups: Vec::new(),
            error: "No quota groups returned by CLI".to_string(),
            recent_sessions: Vec::new(),
        };
    };

    let mut groups = Vec::new();
    for g_val in groups_raw.iter().take(10) {
        let Some(g_obj) = g_val.as_object() else {
            continue;
        };
        let g_name = sanitize_terminal_text(
            g_obj.get("name").and_then(Value::as_str).unwrap_or("Models"),
            60,
        );
        let Some(b_arr) = g_obj.get("buckets").and_then(Value::as_array) else {
            continue;
        };

        let mut buckets = Vec::new();
        for b_val in b_arr.iter().take(10) {
            let Some(b_obj) = b_val.as_object() else {
                continue;
            };
            let b_id = sanitize_terminal_text(
                b_obj.get("id").and_then(Value::as_str).unwrap_or("bucket"),
                48,
            );
            let b_name = sanitize_terminal_text(
                b_obj.get("name").and_then(Value::as_str).unwrap_or("Limit"),
                60,
            );
            let b_window = sanitize_terminal_text(
                b_obj.get("window").and_then(Value::as_str).unwrap_or(""),
                16,
            );
            let frac = safe_fraction(
                b_obj
                    .get("remaining_fraction")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0),
            );
            let reset_iso = sanitize_terminal_text(
                b_obj.get("reset_time").and_then(Value::as_str).unwrap_or(""),
                40,
            );
            let reset_ep = parse_iso_timestamp(&reset_iso);

            buckets.push(BucketQuota {
                id: b_id,
                name: b_name,
                window: b_window,
                remaining_fraction: frac,
                reset_time_iso: reset_iso,
                reset_epoch: reset_ep,
            });
        }

        if !buckets.is_empty() {
            groups.push(GroupQuota {
                name: g_name,
                buckets,
            });
        }
    }

    let ok = !groups.is_empty();
    AccountSnapshot {
        profile_id: profile.id.clone(),
        label: profile.label.clone(),
        command_hint: profile.command_hint.clone(),
        mode: profile.mode.clone(),
        ok,
        fetched_at_epoch: now,
        groups,
        error: if ok {
            String::new()
        } else {
            "Empty quota buckets".to_string()
        },
        recent_sessions: Vec::new(),
    }
}

fn run_bounded_subprocess(
    argv: &[String],
    clean_env: &std::collections::BTreeMap<String, String>,
    empty_cwd: &Path,
) -> Result<(std::process::ExitStatus, String, String), String> {
    let Some((prog, rest)) = argv.split_first() else {
        return Err("Empty command".to_string());
    };
    let mut child = Command::new(prog)
        .args(rest)
        .current_dir(empty_cwd)
        .env_clear()
        .envs(clean_env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|e| format!("Spawn error: {e}"))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_handle = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(pipe) = stdout_pipe {
            let _ = pipe.take(MAX_SUBPROCESS_OUTPUT_BYTES).read_to_end(&mut buf);
        }
        buf
    });

    let err_handle = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(pipe) = stderr_pipe {
            let _ = pipe.take(MAX_SUBPROCESS_OUTPUT_BYTES).read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                if start.elapsed() >= SUBPROCESS_TIMEOUT {
                    kill_process_group(&mut child);
                    break Err(format!(
                        "Timeout querying CLI (>{}s)",
                        SUBPROCESS_TIMEOUT.as_secs()
                    ));
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                kill_process_group(&mut child);
                break Err(format!("Wait error: {e}"));
            }
        }
    };

    let stdout_bytes = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();

    let exit_status = status?;
    let stdout_str = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr_str = String::from_utf8_lossy(&stderr_bytes).into_owned();
    Ok((exit_status, stdout_str, stderr_str))
}

fn query_usage_once(
    profile: &ProfileSpec,
    agy_bin: &Path,
    empty_cwd: &Path,
    real_home: Option<&Path>,
) -> AccountSnapshot {
    let now = now_epoch_secs();
    let (argv, clean_env) = match build_isolated_command(
        &profile.mode,
        agy_bin,
        Path::new(&profile.home_dir),
        profile.container.as_deref(),
        real_home,
    ) {
        Ok(pair) => pair,
        Err(e) => {
            return AccountSnapshot {
                profile_id: profile.id.clone(),
                label: profile.label.clone(),
                command_hint: profile.command_hint.clone(),
                mode: profile.mode.clone(),
                ok: false,
                fetched_at_epoch: now,
                groups: Vec::new(),
                error: redact_sensitive_text(&e.to_string(), 240),
                recent_sessions: Vec::new(),
            };
        }
    };

    let (exit_status, stdout_str, stderr_str) =
        match run_bounded_subprocess(&argv, &clean_env, empty_cwd) {
            Ok(res) => res,
            Err(err_msg) => {
                return AccountSnapshot {
                    profile_id: profile.id.clone(),
                    label: profile.label.clone(),
                    command_hint: profile.command_hint.clone(),
                    mode: profile.mode.clone(),
                    ok: false,
                    fetched_at_epoch: now_epoch_secs(),
                    groups: Vec::new(),
                    error: redact_sensitive_text(&err_msg, 240),
                    recent_sessions: Vec::new(),
                };
            }
        };

    if !exit_status.success() && !stdout_str.contains('{') {
        let combined = if !stderr_str.trim().is_empty() {
            stderr_str.trim().to_string()
        } else if !stdout_str.trim().is_empty() {
            stdout_str.trim().to_string()
        } else {
            format!("Exit status: {exit_status}")
        };
        return AccountSnapshot {
            profile_id: profile.id.clone(),
            label: profile.label.clone(),
            command_hint: profile.command_hint.clone(),
            mode: profile.mode.clone(),
            ok: false,
            fetched_at_epoch: now_epoch_secs(),
            groups: Vec::new(),
            error: redact_sensitive_text(&combined, 240),
            recent_sessions: Vec::new(),
        };
    }

    parse_usage_json(&stdout_str, profile, Some(now_epoch_secs()))
}

fn extract_conversation_id_from_stdout(raw_stdout: &str) -> Option<String> {
    let start_idx = raw_stdout.find('{')?;
    let end_idx = raw_stdout.rfind('}')?;
    if end_idx < start_idx {
        return None;
    }
    let val: Value = serde_json::from_str(&raw_stdout[start_idx..=end_idx]).ok()?;
    val.get("conversation_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// Parse `agy models` stdout into validated, deduplicated display model names.
pub fn parse_agy_models_output(raw_stdout: &str) -> Vec<String> {
    let mut models = Vec::new();
    let mut seen = BTreeSet::new();

    for raw_line in raw_stdout.lines() {
        let mut candidate = if let Some((_, rhs)) = raw_line.split_once('\t') {
            rhs
        } else if let Some((_, rhs)) = raw_line.rsplit_once("  ") {
            rhs
        } else {
            raw_line
        };
        if let Some(last_cr) = candidate.rfind('\r') {
            candidate = &candidate[last_cr + 1..];
        }
        let cleaned = sanitize_terminal_text(candidate, 100);
        if cleaned.is_empty()
            || cleaned.starts_with("Fetching")
            || cleaned.starts_with("Error:")
        {
            continue;
        }
        if let Ok(valid) = validate_priming_model_name(&cleaned) {
            let s = valid.to_string();
            if seen.insert(s.clone()) {
                models.push(s);
            }
        }
    }

    models
}

fn query_available_models(
    profile: &ProfileSpec,
    agy_bin: &Path,
    empty_cwd: &Path,
    real_home: Option<&Path>,
) -> Vec<String> {
    let home_path = Path::new(&profile.home_dir);
    let Ok((argv, clean_env)) = build_isolated_models_command(
        &profile.mode,
        agy_bin,
        home_path,
        profile.container.as_deref(),
        real_home,
    ) else {
        return Vec::new();
    };

    match run_bounded_subprocess(&argv, &clean_env, empty_cwd) {
        Ok((status, stdout_str, _)) if status.success() => parse_agy_models_output(&stdout_str),
        _ => Vec::new(),
    }
}

fn model_matches_group(model_lower: &str, group_lower: &str) -> bool {
    if group_lower.contains("argon") {
        return model_lower.contains("argon");
    }
    if group_lower.contains("gemini") {
        return model_lower.contains("gemini")
            || model_lower.contains("hydrogen")
            || model_lower.contains("neon")
            || model_lower.contains("argon");
    }
    if group_lower.contains("claude") || group_lower.contains("gpt") {
        return model_lower.contains("gpt")
            || model_lower.contains("claude")
            || model_lower.contains("sonnet")
            || model_lower.contains("haiku")
            || model_lower.contains("opus");
    }
    false
}

fn priming_cost_rank(model_name: &str) -> (u8, u8, usize) {
    let lower = model_name.to_ascii_lowercase();
    let effort_rank = if lower.contains("(low)") {
        0
    } else if lower.contains("(medium)") {
        1
    } else if lower.contains("(high)") {
        2
    } else if lower.contains("(xhigh)") {
        3
    } else {
        4
    };
    let tier_rank = if lower.contains("flash")
        || lower.contains("haiku")
        || lower.contains("gpt-oss")
        || lower.contains("hydrogen")
        || lower.contains("argon")
    {
        0
    } else if lower.contains("sonnet") || lower.contains("pro") {
        1
    } else {
        2
    };
    (effort_rank, tier_rank, model_name.len())
}

/// Select ordered priming model candidates for an unprimed quota group, preferring
/// dynamically discovered models from `agy models` and falling back to static defaults.
pub fn select_priming_candidates_for_group(
    group: &GroupQuota,
    available_models: &[String],
) -> Vec<String> {
    let group_lower = group.name.to_ascii_lowercase();
    let mut dynamic: Vec<String> = available_models
        .iter()
        .filter(|m| model_matches_group(&m.to_ascii_lowercase(), &group_lower))
        .cloned()
        .collect();

    if !dynamic.is_empty() {
        dynamic.sort_by_key(|m| priming_cost_rank(m));
        dynamic.dedup();
        return dynamic;
    }

    group
        .priming_fallback_models()
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

fn prime_single_group(
    profile: &ProfileSpec,
    agy_bin: &Path,
    empty_cwd: &Path,
    model_name: &str,
    real_home: Option<&Path>,
) -> bool {
    let home_path = Path::new(&profile.home_dir);
    let Ok((argv, clean_env)) = build_isolated_prime_command(
        &profile.mode,
        agy_bin,
        home_path,
        profile.container.as_deref(),
        model_name,
        real_home,
    ) else {
        return false;
    };

    match run_bounded_subprocess(&argv, &clean_env, empty_cwd) {
        Ok((status, stdout_str, _)) => {
            if let Some(cid) = extract_conversation_id_from_stdout(&stdout_str) {
                let _ = purge_priming_conversation(home_path, &cid, real_home);
            }
            status.success() || stdout_str.contains("\"SUCCESS\"")
        }
        Err(_) => false,
    }
}

/// Read the top `max_items` recent root conversations for `profile_home` directly from
/// `conversation_summaries.db` (and its `.db-wal` Write-Ahead Log overlay) in 100% safe Rust.
pub fn load_profile_recent_sessions(
    profile_home: &Path,
    real_home: Option<&Path>,
    max_items: usize,
) -> Vec<SessionSummary> {
    if max_items == 0 {
        return Vec::new();
    }
    let Ok(verified_profile_home) = verify_safe_home_dir(profile_home, real_home) else {
        return Vec::new();
    };
    let Ok(uid) = current_uid() else {
        return Vec::new();
    };
    let Ok(Some((db_file, db_len))) = open_verified_sqlite_file(
        &verified_profile_home,
        "conversation_summaries.db",
        MAX_SQLITE_DB_BYTES,
        real_home,
    ) else {
        return Vec::new();
    };
    let wal_opt = open_verified_sqlite_file(
        &verified_profile_home,
        "conversation_summaries.db-wal",
        MAX_SQLITE_WAL_BYTES,
        real_home,
    )
    .ok()
    .flatten();

    let Some(reader) = SqliteReader::open(db_file, db_len, wal_opt) else {
        return Vec::new();
    };
    let Some(rootpage) = reader.find_table_rootpage("conversation_summaries") else {
        return Vec::new();
    };

    let conv_dir = verified_profile_home
        .join(".gemini")
        .join("antigravity-cli")
        .join("conversations");

    let mut sessions = Vec::new();
    let mut ws_cache: HashMap<String, std::path::PathBuf> = HashMap::new();
    reader.scan_table(rootpage, 12, false, 16_384, &mut |cols| {
        let Some(raw_cid) = cols.first().and_then(SqliteValue::as_str) else {
            return;
        };
        let Ok(cid) = validate_uuid(raw_cid.trim()) else {
            return;
        };
        let raw_title = cols.get(1).and_then(SqliteValue::as_str).unwrap_or("");
        let raw_preview = cols.get(2).and_then(SqliteValue::as_str).unwrap_or("");
        let step_count_i64 = cols.get(3).and_then(SqliteValue::as_i64).unwrap_or(0);
        let raw_mod_time = cols.get(4).and_then(SqliteValue::as_str).unwrap_or("");
        let raw_ws_uris = cols.get(5).and_then(SqliteValue::as_str).unwrap_or("");
        let parent_cid = cols.get(10).and_then(SqliteValue::as_str).unwrap_or("");
        let nesting_depth = cols.get(11).and_then(SqliteValue::as_i64).unwrap_or(0);

        if !parent_cid.trim().is_empty() || nesting_depth > 0 {
            return;
        }
        if step_count_i64 <= 0 {
            return;
        }
        if raw_ws_uris.contains("/usr/share/empty")
            || raw_ws_uris.contains("/var/empty")
            || raw_ws_uris.contains("empty-workspace")
        {
            return;
        }

        let conv_db_path = conv_dir.join(format!("{cid}.db"));
        let Ok(conv_meta) = fs::symlink_metadata(&conv_db_path) else {
            return;
        };
        if conv_meta.file_type().is_symlink()
            || !conv_meta.file_type().is_file()
            || conv_meta.uid() != uid
        {
            return;
        }

        let Some(mod_ep) = parse_iso_timestamp(raw_mod_time) else {
            return;
        };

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
        let final_title = if clean_title.is_empty() {
            "Untitled Session".to_string()
        } else {
            clean_title
        };

        let ws_path = match ws_cache.get(raw_ws_uris) {
            Some(cached) => cached.clone(),
            None => {
                let resolved = verify_safe_workspace_dir(raw_ws_uris, real_home);
                ws_cache.insert(raw_ws_uris.to_string(), resolved.clone());
                resolved
            }
        };
        let step_count = u32::try_from(step_count_i64).unwrap_or(0).min(1_000_000);

        sessions.push(SessionSummary {
            conversation_id: cid.to_string(),
            title: final_title,
            step_count,
            last_modified_epoch: mod_ep,
            workspace_dir: ws_path.to_string_lossy().into_owned(),
        });
    });

    sessions.sort_by(|a, b| b.last_modified_epoch.total_cmp(&a.last_modified_epoch));
    sessions.truncate(max_items);
    sessions
}

/// Execute a single isolated `agy -p /usage` query with bounded output reading, auto-priming any
/// 100% (`1.0`) unprimed quota groups and re-querying immediately so the reset countdown runs.
pub fn fetch_single_profile(
    profile: &ProfileSpec,
    agy_bin: &Path,
    empty_cwd: &Path,
    real_home: Option<&Path>,
) -> AccountSnapshot {
    let profile_home = Path::new(&profile.home_dir);
    let mut initial = query_usage_once(profile, agy_bin, empty_cwd, real_home);
    if !initial.ok {
        initial.recent_sessions = load_profile_recent_sessions(profile_home, real_home, 10);
        return initial;
    }

    let groups_to_prime: Vec<&GroupQuota> = initial
        .groups
        .iter()
        .filter(|g| g.needs_priming())
        .collect();

    if groups_to_prime.is_empty() {
        initial.recent_sessions = load_profile_recent_sessions(profile_home, real_home, 10);
        return initial;
    }

    let available_models = query_available_models(profile, agy_bin, empty_cwd, real_home);
    let mut any_primed = false;
    for group in groups_to_prime {
        let candidates = select_priming_candidates_for_group(group, &available_models);
        for model_name in candidates {
            if prime_single_group(profile, agy_bin, empty_cwd, &model_name, real_home) {
                any_primed = true;
                break;
            }
        }
    }

    if any_primed {
        let mut refreshed = query_usage_once(profile, agy_bin, empty_cwd, real_home);
        if refreshed.ok {
            refreshed.recent_sessions = load_profile_recent_sessions(profile_home, real_home, 10);
            return refreshed;
        }
    }

    initial.recent_sessions = load_profile_recent_sessions(profile_home, real_home, 10);
    initial
}

/// Compute the optimal account to use right now for Gemini and Claude/GPT.
pub fn compute_recommendations(snapshots: &[AccountSnapshot]) -> Vec<BestAccountRecommendation> {
    let healthy: Vec<&AccountSnapshot> = snapshots.iter().filter(|s| s.ok).collect();
    if healthy.is_empty() {
        return Vec::new();
    }

    let families = [("Gemini", "gemini"), ("Claude / GPT", "claude")];
    let mut recs = Vec::with_capacity(2);

    for (display_family, keyword) in families {
        type Candidate<'a> = ((i64, i64, f64), &'a AccountSnapshot, f64, f64);
        let mut best: Option<Candidate<'_>> = None;
        for snap in &healthy {
            let (eff_frac, wk_frac, reset_5h) = snap.effective_group_remaining(keyword);
            let eff_bucket = (eff_frac * 100.0).round() as i64;
            let wk_bucket = (wk_frac * 1000.0).round() as i64;
            let sooner_score = reset_5h.map_or(f64::NEG_INFINITY, |r| -r);
            let key = (eff_bucket, wk_bucket, sooner_score);

            let replace = match &best {
                None => true,
                Some((best_key, _, _, _)) => {
                    key.0 > best_key.0
                        || (key.0 == best_key.0 && key.1 > best_key.1)
                        || (key.0 == best_key.0 && key.1 == best_key.1 && key.2 > best_key.2)
                }
            };
            if replace {
                best = Some((key, snap, eff_frac, wk_frac));
            }
        }

        if let Some((_, best_snap, best_eff, best_wk)) = best {
            let eff_pct = (best_eff.clamp(0.0, 1.0) * 100.0).round() as u8;
            let wk_pct = (best_wk.clamp(0.0, 1.0) * 100.0).round() as u8;
            let reason = format!("5h: {eff_pct}% · Wk: {wk_pct}%");
            recs.push(BestAccountRecommendation {
                family: display_family.to_string(),
                profile_id: best_snap.profile_id.clone(),
                command_hint: best_snap.command_hint.clone(),
                effective_pct: eff_pct,
                weekly_pct: wk_pct,
                reason,
            });
        }
    }

    recs
}

const MAX_PENDING_RESET_EVENTS: usize = 200;

fn append_pending_reset_events(pending: &mut Vec<ResetEvent>, new_events: Vec<ResetEvent>) {
    pending.extend(new_events);
    pending.sort_by(|a, b| {
        b.detected_at_epoch
            .total_cmp(&a.detected_at_epoch)
            .then_with(|| b.event_id.cmp(&a.event_id))
    });
    pending.truncate(MAX_PENDING_RESET_EVENTS);
}

struct CollectorInner {
    last_fetch: Option<Instant>,
    latest_snapshots: Vec<AccountSnapshot>,
    pending_reset_events: Vec<ResetEvent>,
}

/// Thread-safe, debounced parallel collector with atomic `0600` caching.
pub struct QuotaCollector {
    profiles: Vec<ProfileSpec>,
    min_refresh_gap: Duration,
    inner: Mutex<CollectorInner>,
}

impl QuotaCollector {
    pub fn new(profiles: Vec<ProfileSpec>, min_refresh_gap: Duration) -> Self {
        Self {
            profiles,
            min_refresh_gap,
            inner: Mutex::new(CollectorInner {
                last_fetch: None,
                latest_snapshots: Vec::new(),
                pending_reset_events: Vec::new(),
            }),
        }
    }

    pub fn profiles(&self) -> &[ProfileSpec] {
        &self.profiles
    }

    /// Drain newly detected reset events accumulated since the previous call.
    pub fn drain_new_reset_events(&self) -> Vec<ResetEvent> {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        std::mem::take(&mut guard.pending_reset_events)
    }

    /// Load persisted reset events (newest-first) from disk.
    pub fn load_reset_events(&self) -> Vec<ResetEvent> {
        load_reset_store(None).events
    }

    pub fn load_cached(&self) -> Vec<AccountSnapshot> {
        let Ok(cache_dir) = get_safe_cache_dir(None) else {
            return Vec::new();
        };
        let Ok(Some(val)) = safe_read_json(&cache_dir, CACHE_FILENAME, 65_536) else {
            return Vec::new();
        };
        let Some(arr) = val.get("accounts").and_then(Value::as_array) else {
            return Vec::new();
        };
        let mut snapshots: Vec<AccountSnapshot> = arr
            .iter()
            .take(12)
            .filter_map(AccountSnapshot::from_json_value)
            .collect();
        for snap in &mut snapshots {
            if let Some(prof) = self.profiles.iter().find(|p| p.id == snap.profile_id) {
                let live_sessions =
                    load_profile_recent_sessions(Path::new(&prof.home_dir), None, 10);
                if !live_sessions.is_empty() || snap.recent_sessions.is_empty() {
                    snap.recent_sessions = live_sessions;
                }
            }
        }
        if !snapshots.is_empty() {
            if let Ok(mut guard) = self.inner.lock() {
                guard.latest_snapshots = snapshots.clone();
            }
        }
        snapshots
    }

    pub fn save_cache(&self, snapshots: &[AccountSnapshot]) {
        let Ok(cache_dir) = get_safe_cache_dir(None) else {
            return;
        };
        let payload = json!({
            "updated_at_epoch": (now_epoch_secs() * 1000.0).round() / 1000.0,
            "accounts": snapshots,
        });
        if let Ok(bytes) = serde_json::to_vec_pretty(&payload) {
            let _ = atomic_write_json(&cache_dir, CACHE_FILENAME, &bytes);
        }
    }

    pub fn collect_all(&self, force: bool) -> Vec<AccountSnapshot> {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        if !force && !guard.latest_snapshots.is_empty() {
            if let Some(last) = guard.last_fetch {
                if last.elapsed() < self.min_refresh_gap {
                    return guard.latest_snapshots.clone();
                }
            }
        }

        let agy_bin = match locate_agy_binary(None) {
            Ok(b) => b,
            Err(e) => {
                let now = now_epoch_secs();
                return self
                    .profiles
                    .iter()
                    .map(|p| AccountSnapshot {
                        profile_id: p.id.clone(),
                        label: p.label.clone(),
                        command_hint: p.command_hint.clone(),
                        mode: p.mode.clone(),
                        ok: false,
                        fetched_at_epoch: now,
                        groups: Vec::new(),
                        error: redact_sensitive_text(&e.to_string(), 240),
                        recent_sessions: Vec::new(),
                    })
                    .collect();
            }
        };

        let empty_cwd = match get_safe_empty_workspace(None) {
            Ok(c) => c,
            Err(e) => {
                let now = now_epoch_secs();
                return self
                    .profiles
                    .iter()
                    .map(|p| AccountSnapshot {
                        profile_id: p.id.clone(),
                        label: p.label.clone(),
                        command_hint: p.command_hint.clone(),
                        mode: p.mode.clone(),
                        ok: false,
                        fetched_at_epoch: now,
                        groups: Vec::new(),
                        error: redact_sensitive_text(&e.to_string(), 240),
                        recent_sessions: Vec::new(),
                    })
                    .collect();
            }
        };

        let results: Vec<AccountSnapshot> = thread::scope(|s| {
            let handles: Vec<_> = self
                .profiles
                .iter()
                .map(|prof| s.spawn(|| fetch_single_profile(prof, &agy_bin, &empty_cwd, None)))
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| AccountSnapshot {
                        profile_id: "unknown".to_string(),
                        label: "Unknown".to_string(),
                        command_hint: "agy".to_string(),
                        mode: "host".to_string(),
                        ok: false,
                        fetched_at_epoch: now_epoch_secs(),
                        groups: Vec::new(),
                        error: "Worker thread panicked".to_string(),
                        recent_sessions: Vec::new(),
                    })
                })
                .collect()
        });

        if results.iter().any(|s| s.ok) {
            let now = now_epoch_secs();
            if let Ok(mut store) = try_load_reset_store(None) {
                let before = store.clone();
                let new_events = detect_and_record_resets(&mut store, &results, now);
                let saved_ok = if store != before {
                    save_reset_store(&store, None).is_ok()
                } else {
                    true
                };
                if saved_ok && !new_events.is_empty() {
                    append_pending_reset_events(&mut guard.pending_reset_events, new_events);
                }
            }
        }

        guard.latest_snapshots = results.clone();
        guard.last_fetch = Some(Instant::now());
        self.save_cache(&results);
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resets::RESET_EVENTS_SCHEMA_VERSION;

    fn mk_ev(idx: usize, ts: f64) -> ResetEvent {
        ResetEvent {
            schema_version: RESET_EVENTS_SCHEMA_VERSION,
            event_id: format!("ev-{idx:04}"),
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
        }
    }

    #[test]
    fn pending_reset_events_cap_keeps_newest_200() {
        let mut pending = Vec::new();
        // Simulate detect_and_record_resets returning 250 events sorted newest-first.
        let burst: Vec<ResetEvent> = (0..250usize)
            .rev()
            .map(|i| mk_ev(i, 1_790_000_000.0 + i as f64))
            .collect();
        append_pending_reset_events(&mut pending, burst);
        assert_eq!(pending.len(), MAX_PENDING_RESET_EVENTS);
        assert_eq!(pending[0].event_id, "ev-0249");
        assert_eq!(pending[MAX_PENDING_RESET_EVENTS - 1].event_id, "ev-0050");

        // Appending a newer event keeps it at front and evicts the oldest (ev-0050).
        append_pending_reset_events(&mut pending, vec![mk_ev(300, 1_790_000_300.0)]);
        assert_eq!(pending.len(), MAX_PENDING_RESET_EVENTS);
        assert_eq!(pending[0].event_id, "ev-0300");
        assert_eq!(pending[MAX_PENDING_RESET_EVENTS - 1].event_id, "ev-0051");
    }
}
