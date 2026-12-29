//! Roll-up aggregation, transparent efficiency scoring, anti-pattern detection,
//! and ANSI terminal renderers for `agy-top` local analytics.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Local, Utc};
use serde::Serialize;

use crate::models::now_epoch_secs;
use crate::profiles::AlertThresholds;
use crate::snapshot::AnsiPalette;
use crate::telemetry::{
    IssueSeverity, SessionDiagnosticCounters, SessionDiagnostics, SessionMetrics,
    CONTEXT_BLOAT_ABS_THRESHOLD, DEFAULT_CONTEXT_LIMIT_TOKENS,
};

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const BOX_FOOTER: &str =
    "╰───────────────────────────────────────────────────────────────────────────────────────────╯";

fn score_color(score: u8, pal: &AnsiPalette) -> &str {
    if score >= 80 {
        &pal.green
    } else if score >= 65 {
        &pal.amber
    } else {
        &pal.red
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeWindow {
    H24,
    D7,
    D30,
    All,
}

impl TimeWindow {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "24h" | "1d" => Some(Self::H24),
            "7d" | "1w" => Some(Self::D7),
            "30d" | "1m" => Some(Self::D30),
            "all" => Some(Self::All),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::H24 => "24h",
            Self::D7 => "7d",
            Self::D30 => "30d",
            Self::All => "all",
        }
    }

    pub fn cutoff_epoch(&self, now_epoch: f64) -> f64 {
        match self {
            Self::H24 => (now_epoch - 86_400.0).max(0.0),
            Self::D7 => (now_epoch - 7.0 * 86_400.0).max(0.0),
            Self::D30 => (now_epoch - 30.0 * 86_400.0).max(0.0),
            Self::All => 0.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FlagSeverity {
    Warn,
    Crit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EfficiencyFlag {
    pub code: &'static str,
    pub severity: FlagSeverity,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubScores {
    pub cache: u8,
    pub context: u8,
    pub tools: u8,
    pub model_fit: u8,
    pub prompt: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionEvaluation {
    pub overall_score: u8,
    pub grade: char,
    pub sub_scores: SubScores,
    pub flags: Vec<EfficiencyFlag>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RolledUpSession {
    pub root: SessionMetrics,
    pub subagents: Vec<SessionMetrics>,
    pub subagent_count: usize,
    pub combined_input_tokens: u64,
    pub combined_cache_read_tokens: u64,
    pub combined_output_tokens: u64,
    pub combined_thinking_tokens: u64,
    pub thinking_tokens_exact: bool,
    pub combined_total_tokens: u64,
    pub combined_cache_hit_ratio: f64,
    pub combined_planner_turns: u32,
    pub combined_tool_calls: u32,
    pub combined_tool_errors: u32,
    pub combined_error_messages: u32,
    pub combined_checkpoints: u32,
    pub max_checkpoint_uncached_tokens: u64,
    pub max_consecutive_errors: u32,
    pub peak_context_tokens: u64,
    pub context_limit_tokens: u64,
    pub max_turns_over_context_threshold: u32,
    pub effective_last_modified_epoch: f64,
    pub is_any_running: bool,
    pub combined_signals: SessionDiagnosticCounters,
    pub evaluation: SessionEvaluation,
}

impl RolledUpSession {
    pub fn short_id(&self) -> &str {
        match self.root.conversation_id.char_indices().nth(8) {
            Some((idx, _)) => &self.root.conversation_id[..idx],
            None => &self.root.conversation_id,
        }
    }

    pub fn is_flagged(&self) -> bool {
        !self.evaluation.flags.is_empty()
    }
}

pub fn score_to_grade(score: u8) -> char {
    match score {
        90..=100 => 'A',
        80..=89 => 'B',
        70..=79 => 'C',
        60..=69 => 'D',
        _ => 'F',
    }
}

fn is_heavy_model_name(model_slug: &str) -> bool {
    let lower = model_slug.to_ascii_lowercase();
    lower.contains("neon")
        || lower.contains("opus")
        || lower.contains("xhigh")
        || lower.contains("-high")
        || lower.contains("(high)")
        || lower.contains("pro")
}

/// Evaluate a rolled-up session transparently into sub-scores (0–100), grade (A–F), and flags.
pub fn evaluate_session(s: &RolledUpSession) -> SessionEvaluation {
    evaluate_session_with_thresholds(s, &AlertThresholds::default())
}

/// Evaluate a rolled-up session using configurable `AlertThresholds`.
pub fn evaluate_session_with_thresholds(
    s: &RolledUpSession,
    thresholds: &AlertThresholds,
) -> SessionEvaluation {
    let mut flags = Vec::new();
    let cache_min_ratio = f64::from(thresholds.cache_hit_min_pct.clamp(10, 95)) / 100.0;
    let ctx_bloat_ratio = f64::from(thresholds.context_bloat_pct.clamp(30, 95)) / 100.0;
    let err_loop_min = thresholds.error_loop_min.clamp(2, 20);

    // 1. Cache Efficiency (25%)
    let cache_score: u8 = if s.combined_planner_turns < 3
        || (s.combined_input_tokens == 0 && s.combined_cache_read_tokens == 0)
    {
        90
    } else {
        let pct = (s.combined_cache_hit_ratio * 100.0).round() as i32;
        let mut sc = match pct {
            80..=100 => 100,
            70..=79 => 88,
            60..=69 => 75,
            45..=59 => 55,
            30..=44 => 38,
            _ => 20,
        };
        if s.combined_planner_turns >= 5 && s.combined_cache_hit_ratio < cache_min_ratio {
            let sev = if s.combined_cache_hit_ratio < (cache_min_ratio - 0.25).max(0.15) {
                FlagSeverity::Crit
            } else {
                FlagSeverity::Warn
            };
            flags.push(EfficiencyFlag {
                code: "CACHE_MISS",
                severity: sev,
                message: format!(
                    "Cache hit rate {:.1}% across {} turns",
                    s.combined_cache_hit_ratio * 100.0,
                    s.combined_planner_turns
                ),
            });
        }
        if s.max_checkpoint_uncached_tokens > 100_000 {
            let sev = if s.max_checkpoint_uncached_tokens > 250_000 {
                sc -= 25;
                FlagSeverity::Crit
            } else {
                sc -= 15;
                FlagSeverity::Warn
            };
            flags.push(EfficiencyFlag {
                code: "COMPACTION_SPIKE",
                severity: sev,
                message: format!(
                    "Checkpoint burned {} uncached input tokens",
                    format_tokens(s.max_checkpoint_uncached_tokens)
                ),
            });
        }
        sc.clamp(0, 100) as u8
    };

    // 2. Context Hygiene (20%)
    let ctx_limit = s.context_limit_tokens.max(1);
    let peak_ratio = s.peak_context_tokens as f64 / ctx_limit as f64;
    let mut context_score: i32 = if peak_ratio <= 0.35 && s.peak_context_tokens <= 150_000 {
        100
    } else if peak_ratio <= 0.50 && s.peak_context_tokens <= 220_000 {
        85
    } else if peak_ratio <= 0.65 && s.peak_context_tokens <= 280_000 {
        68
    } else if peak_ratio <= 0.80 {
        48
    } else {
        28
    };
    if (peak_ratio > ctx_bloat_ratio || s.peak_context_tokens > CONTEXT_BLOAT_ABS_THRESHOLD)
        && s.max_turns_over_context_threshold >= 3
    {
        let sev = if peak_ratio > 0.80 || s.max_turns_over_context_threshold >= 8 {
            context_score -= 10;
            FlagSeverity::Crit
        } else {
            FlagSeverity::Warn
        };
        let message = if s.peak_context_tokens > ctx_limit {
            format!(
                "Peak context {} (over {} soft limit) for {} turns",
                format_tokens(s.peak_context_tokens),
                format_tokens(ctx_limit),
                s.max_turns_over_context_threshold
            )
        } else {
            format!(
                "Peak context {} ({:.0}% of {}) for {} turns",
                format_tokens(s.peak_context_tokens),
                peak_ratio * 100.0,
                format_tokens(ctx_limit),
                s.max_turns_over_context_threshold
            )
        };
        flags.push(EfficiencyFlag {
            code: "CONTEXT_BLOAT",
            severity: sev,
            message,
        });
    }
    let context_score = context_score.clamp(0, 100) as u8;

    // 3. Tool & Error Discipline (20%)
    let mut tools_score: i32 = if s.combined_tool_calls == 0 && s.combined_error_messages == 0 {
        95
    } else {
        let err_rate = if s.combined_tool_calls > 0 {
            s.combined_tool_errors as f64 / s.combined_tool_calls as f64
        } else {
            0.0
        };
        let mut sc = if err_rate <= 0.05 {
            100
        } else if err_rate <= 0.12 {
            85
        } else if err_rate <= 0.22 {
            68
        } else if err_rate <= 0.35 {
            48
        } else {
            28
        };
        sc -= (s.combined_error_messages.min(4) as i32) * 5;
        sc
    };
    if s.max_consecutive_errors >= err_loop_min {
        let sev = if s.max_consecutive_errors >= err_loop_min.saturating_add(2) {
            tools_score -= 25;
            FlagSeverity::Crit
        } else {
            tools_score -= 15;
            FlagSeverity::Warn
        };
        flags.push(EfficiencyFlag {
            code: "ERROR_LOOP",
            severity: sev,
            message: format!(
                "{} consecutive tool/runtime errors detected",
                s.max_consecutive_errors
            ),
        });
    }
    let tools_score = tools_score.clamp(0, 100) as u8;

    // 4. Model Fit & Thinking Ratio (15%)
    let mut model_fit_score: i32 = 95;
    let primary_model = s.root.primary_model().unwrap_or("");
    let is_trivial_root = s.root.planner_turns > 0
        && s.root.planner_turns <= 2
        && s.root.tool_calls_total <= 2
        && s.subagent_count == 0
        && s.root.output_tokens < 1_500;
    if is_trivial_root && is_heavy_model_name(primary_model) {
        model_fit_score -= 30;
        flags.push(EfficiencyFlag {
            code: "MODEL_OVERKILL",
            severity: FlagSeverity::Warn,
            message: format!(
                "Heavy model '{primary_model}' used on a {}-turn trivial task",
                s.root.planner_turns
            ),
        });
    }
    if s.combined_output_tokens >= 500
        && s.combined_thinking_tokens.saturating_mul(100) / s.combined_output_tokens > 75
    {
        let ratio_pct = s.combined_thinking_tokens.saturating_mul(100) / s.combined_output_tokens;
        model_fit_score -= 20;
        flags.push(EfficiencyFlag {
            code: "THINKING_OVERHEAD",
            severity: FlagSeverity::Warn,
            message: format!(
                "Thinking tokens are {ratio_pct}% of total output ({})",
                if s.thinking_tokens_exact {
                    "exact"
                } else {
                    "est."
                }
            ),
        });
    }
    let model_fit_score = model_fit_score.clamp(0, 100) as u8;

    // 5. Prompt & Workflow Habits (20%)
    let mut prompt_score: i32 = 85;
    if s.root.first_prompt_chars >= 120 {
        prompt_score += 5;
    } else if s.root.user_turns > 0 && s.root.first_prompt_chars < 25 {
        prompt_score -= 10;
    }
    if !s.root.slash_commands.is_empty() || s.root.skill_reads > 0 || s.subagent_count > 0 {
        prompt_score += 10;
    }
    let churn_ratio = s.root.user_turns >= 6
        && s.root.short_followup_turns.saturating_mul(100) / s.root.user_turns >= 65;
    if s.root.max_consecutive_short_followups >= 4 || churn_ratio {
        prompt_score -= 28;
        flags.push(EfficiencyFlag {
            code: "PROMPT_CHURN",
            severity: FlagSeverity::Warn,
            message: format!(
                "{}/{} follow-up prompts were short (<80 chars, max streak {})",
                s.root.short_followup_turns,
                s.root.user_turns,
                s.root.max_consecutive_short_followups
            ),
        });
    }
    let prompt_score = prompt_score.clamp(0, 100) as u8;

    let weighted = (u32::from(cache_score) * 25
        + u32::from(context_score) * 20
        + u32::from(tools_score) * 20
        + u32::from(model_fit_score) * 15
        + u32::from(prompt_score) * 20)
        / 100;
    let overall_score = weighted.min(100) as u8;

    SessionEvaluation {
        overall_score,
        grade: score_to_grade(overall_score),
        sub_scores: SubScores {
            cache: cache_score,
            context: context_score,
            tools: tools_score,
            model_fit: model_fit_score,
            prompt: prompt_score,
        },
        flags,
    }
}

/// Group sessions by `(profile_id, root_cid)`, rolling subagent metrics up into their root session
/// with cycle protection.
pub fn rollup_sessions(raw: Vec<SessionMetrics>) -> Vec<RolledUpSession> {
    rollup_sessions_with_thresholds(raw, &AlertThresholds::default())
}

/// Same as `rollup_sessions`, applying configurable `AlertThresholds`.
pub fn rollup_sessions_with_thresholds(
    raw: Vec<SessionMetrics>,
    thresholds: &AlertThresholds,
) -> Vec<RolledUpSession> {
    let mut by_key: BTreeMap<(String, String), SessionMetrics> = BTreeMap::new();
    for item in raw {
        by_key.insert((item.profile_id.clone(), item.conversation_id.clone()), item);
    }

    let mut parent_of: BTreeMap<(String, String), (String, String)> = BTreeMap::new();
    for (key, item) in &by_key {
        let p_cid = if !item.parent_cid.is_empty() {
            &item.parent_cid
        } else if !item.spawner_cid.is_empty() {
            &item.spawner_cid
        } else {
            ""
        };
        if !p_cid.is_empty() && p_cid != item.conversation_id {
            let p_key = (item.profile_id.clone(), p_cid.to_string());
            if by_key.contains_key(&p_key) {
                parent_of.insert(key.clone(), p_key);
            }
        }
    }

    let mut children_of: BTreeMap<(String, String), Vec<(String, String)>> = BTreeMap::new();
    for (key, item) in &by_key {
        if parent_of.contains_key(key) {
            // Resolve ultimate root with cycle protection (only for linked subagents)
            let mut cur = key.clone();
            let mut visited = BTreeSet::new();
            visited.insert(cur.clone());
            while let Some(next_p) = parent_of.get(&cur) {
                if !visited.insert(next_p.clone()) {
                    break;
                }
                cur = next_p.clone();
            }
            if cur != *key {
                children_of.entry(cur).or_default().push(key.clone());
            } else if item.nesting_depth == 0 {
                children_of.entry(cur).or_default();
            }
        } else if item.nesting_depth == 0 {
            children_of.entry(key.clone()).or_default();
        }
    }

    let mut rolled = Vec::with_capacity(children_of.len());
    for (root_key, child_keys) in children_of {
        let Some(root) = by_key.remove(&root_key) else {
            continue;
        };
        let mut subagents: Vec<SessionMetrics> = child_keys
            .iter()
            .filter_map(|ck| by_key.remove(ck))
            .collect();
        subagents.sort_by_key(|a| std::cmp::Reverse(a.total_tokens()));

        let mut in_tok = root.input_tokens;
        let mut cread_tok = root.cache_read_tokens;
        let mut out_tok = root.output_tokens;
        let mut think_tok = root.thinking_tokens;
        let mut all_exact = root.thinking_tokens_exact || root.thinking_tokens == 0;
        let mut planner_turns = root.planner_turns;
        let mut tool_calls = root.tool_calls_total;
        let mut tool_errors = root.tool_errors_total;
        let mut err_msgs = root.error_messages_total;
        let mut checkpoints = root.checkpoint_count;
        let mut max_cp_uncached = root.max_checkpoint_uncached_tokens;
        let mut max_err_streak = root.max_consecutive_errors;
        let mut peak_ctx = root.peak_context_tokens;
        let mut ctx_limit = root.context_limit_tokens.max(DEFAULT_CONTEXT_LIMIT_TOKENS);
        let mut max_turns_over = root.turns_over_context_threshold;
        let mut eff_mod = root.last_modified_epoch;
        let mut any_running = root.is_running;
        let mut signals = root.signals.clone();

        for sub in &subagents {
            in_tok = in_tok.saturating_add(sub.input_tokens);
            cread_tok = cread_tok.saturating_add(sub.cache_read_tokens);
            out_tok = out_tok.saturating_add(sub.output_tokens);
            think_tok = think_tok.saturating_add(sub.thinking_tokens);
            if sub.thinking_tokens > 0 && !sub.thinking_tokens_exact {
                all_exact = false;
            }
            planner_turns = planner_turns.saturating_add(sub.planner_turns);
            tool_calls = tool_calls.saturating_add(sub.tool_calls_total);
            tool_errors = tool_errors.saturating_add(sub.tool_errors_total);
            err_msgs = err_msgs.saturating_add(sub.error_messages_total);
            checkpoints = checkpoints.saturating_add(sub.checkpoint_count);
            if sub.max_checkpoint_uncached_tokens > max_cp_uncached {
                max_cp_uncached = sub.max_checkpoint_uncached_tokens;
            }
            if sub.max_consecutive_errors > max_err_streak {
                max_err_streak = sub.max_consecutive_errors;
            }
            if sub.peak_context_tokens > peak_ctx {
                peak_ctx = sub.peak_context_tokens;
            }
            if sub.context_limit_tokens > ctx_limit {
                ctx_limit = sub.context_limit_tokens;
            }
            if sub.turns_over_context_threshold > max_turns_over {
                max_turns_over = sub.turns_over_context_threshold;
            }
            if sub.last_modified_epoch > eff_mod {
                eff_mod = sub.last_modified_epoch;
            }
            if sub.is_running {
                any_running = true;
            }
            signals.cache_breaks_idle = signals
                .cache_breaks_idle
                .saturating_add(sub.signals.cache_breaks_idle);
            signals.cache_breaks_model_switch = signals
                .cache_breaks_model_switch
                .saturating_add(sub.signals.cache_breaks_model_switch);
            signals.cache_breaks_compaction = signals
                .cache_breaks_compaction
                .saturating_add(sub.signals.cache_breaks_compaction);
            signals.cache_breaks_other = signals
                .cache_breaks_other
                .saturating_add(sub.signals.cache_breaks_other);
            signals.wasted_cache_miss_tokens = signals
                .wasted_cache_miss_tokens
                .saturating_add(sub.signals.wasted_cache_miss_tokens);
            signals.wasted_bloat_replay_tokens = signals
                .wasted_bloat_replay_tokens
                .saturating_add(sub.signals.wasted_bloat_replay_tokens);
            signals.wasted_error_loop_tokens = signals
                .wasted_error_loop_tokens
                .saturating_add(sub.signals.wasted_error_loop_tokens);
            signals.model_switches = signals
                .model_switches
                .saturating_add(sub.signals.model_switches);
            if sub.signals.max_idle_gap_secs > signals.max_idle_gap_secs {
                signals.max_idle_gap_secs = sub.signals.max_idle_gap_secs;
            }
            signals.late_constraint_turns = signals
                .late_constraint_turns
                .saturating_add(sub.signals.late_constraint_turns);
            signals.raw_error_paste_turns = signals
                .raw_error_paste_turns
                .saturating_add(sub.signals.raw_error_paste_turns);
        }

        let prompt_denom = in_tok.saturating_add(cread_tok);
        let cache_ratio = if prompt_denom == 0 {
            0.0
        } else {
            (cread_tok as f64 / prompt_denom as f64).clamp(0.0, 1.0)
        };
        let sub_count = subagents.len();

        let mut entry = RolledUpSession {
            root,
            subagents,
            subagent_count: sub_count,
            combined_input_tokens: in_tok,
            combined_cache_read_tokens: cread_tok,
            combined_output_tokens: out_tok,
            combined_thinking_tokens: think_tok,
            thinking_tokens_exact: all_exact,
            combined_total_tokens: prompt_denom.saturating_add(out_tok),
            combined_cache_hit_ratio: cache_ratio,
            combined_planner_turns: planner_turns,
            combined_tool_calls: tool_calls,
            combined_tool_errors: tool_errors,
            combined_error_messages: err_msgs,
            combined_checkpoints: checkpoints,
            max_checkpoint_uncached_tokens: max_cp_uncached,
            max_consecutive_errors: max_err_streak,
            peak_context_tokens: peak_ctx,
            context_limit_tokens: ctx_limit,
            max_turns_over_context_threshold: max_turns_over,
            effective_last_modified_epoch: eff_mod,
            is_any_running: any_running,
            combined_signals: signals,
            evaluation: SessionEvaluation {
                overall_score: 0,
                grade: 'F',
                sub_scores: SubScores {
                    cache: 0,
                    context: 0,
                    tools: 0,
                    model_fit: 0,
                    prompt: 0,
                },
                flags: Vec::new(),
            },
        };
        entry.evaluation = evaluate_session_with_thresholds(&entry, thresholds);
        rolled.push(entry);
    }

    rolled.sort_by(|a, b| {
        b.effective_last_modified_epoch
            .total_cmp(&a.effective_last_modified_epoch)
    });
    rolled
}

pub fn filter_sessions<'a>(
    sessions: &'a [RolledUpSession],
    window: TimeWindow,
    profile_filter: Option<&str>,
    project_filter: Option<&str>,
    flagged_only: bool,
    now_epoch: f64,
) -> Vec<&'a RolledUpSession> {
    let cutoff = window.cutoff_epoch(now_epoch);
    let proj_kw = project_filter.map(|p| p.trim().to_ascii_lowercase());
    sessions
        .iter()
        .filter(|s| {
            if s.effective_last_modified_epoch < cutoff {
                return false;
            }
            if let Some(pf) = profile_filter {
                if !s.root.profile_id.eq_ignore_ascii_case(pf.trim()) {
                    return false;
                }
            }
            if let Some(ref pk) = proj_kw {
                if !s.root.project_name.to_ascii_lowercase().contains(pk)
                    && !s.root.workspace_display.to_ascii_lowercase().contains(pk)
                {
                    return false;
                }
            }
            if flagged_only && !s.is_flagged() {
                return false;
            }
            true
        })
        .collect()
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct GroupTotals {
    pub key: String,
    pub sessions: usize,
    pub turns: u32,
    pub input_tokens: u64,
    pub cache_read_tokens: u64,
    pub output_tokens: u64,
    pub thinking_tokens: u64,
    pub total_tokens: u64,
    pub cache_hit_pct: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DailyBucket {
    pub date: String,
    pub sessions: usize,
    pub total_tokens: u64,
    pub cache_hit_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlagCount {
    pub code: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SlashCount {
    pub command: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnalyticsOverview {
    pub window: String,
    pub root_sessions: usize,
    pub subagent_sessions: usize,
    pub total_planner_turns: u32,
    pub input_tokens: u64,
    pub cache_read_tokens: u64,
    pub output_tokens: u64,
    pub thinking_tokens: u64,
    pub total_tokens: u64,
    pub cache_hit_pct: f64,
    pub tool_calls_total: u32,
    pub tool_errors_total: u32,
    pub checkpoints_total: u32,
    pub avg_score: u8,
    pub avg_grade: char,
    pub flagged_sessions: usize,
    pub by_model: Vec<GroupTotals>,
    pub by_project: Vec<GroupTotals>,
    pub by_profile: Vec<GroupTotals>,
    pub daily: Vec<DailyBucket>,
    pub top_flags: Vec<FlagCount>,
    pub top_slash_commands: Vec<SlashCount>,
    // Deep local waste & prompting habit metrics
    pub cache_breaks_idle: u32,
    pub cache_breaks_model_switch: u32,
    pub cache_breaks_compaction: u32,
    pub cache_breaks_other: u32,
    pub wasted_cache_miss_tokens: u64,
    pub wasted_bloat_replay_tokens: u64,
    pub wasted_error_loop_tokens: u64,
    pub total_estimated_waste_tokens: u64,
    pub avg_first_prompt_chars: u32,
    pub vague_opening_sessions: usize,
    pub prompt_churn_sessions: usize,
    pub late_constraint_sessions: usize,
    pub raw_error_paste_sessions: usize,
    pub model_switch_sessions: usize,
    pub idle_break_sessions: usize,
}

#[derive(Default)]
struct GroupAcc {
    sessions: usize,
    turns: u32,
    input_tokens: u64,
    cache_read_tokens: u64,
    output_tokens: u64,
    thinking_tokens: u64,
}

fn finalize_group_totals(map: BTreeMap<&str, GroupAcc>) -> Vec<GroupTotals> {
    let mut list: Vec<GroupTotals> = map
        .into_iter()
        .map(|(key, g)| {
            let prompt = g.input_tokens.saturating_add(g.cache_read_tokens);
            GroupTotals {
                key: key.to_string(),
                sessions: g.sessions,
                turns: g.turns,
                input_tokens: g.input_tokens,
                cache_read_tokens: g.cache_read_tokens,
                output_tokens: g.output_tokens,
                thinking_tokens: g.thinking_tokens,
                total_tokens: prompt.saturating_add(g.output_tokens),
                cache_hit_pct: if prompt == 0 {
                    0.0
                } else {
                    (g.cache_read_tokens as f64 / prompt as f64) * 100.0
                },
            }
        })
        .collect();
    list.sort_by_key(|g| std::cmp::Reverse(g.total_tokens));
    list
}

fn epoch_to_local_date(epoch: f64) -> String {
    let secs = epoch.trunc() as i64;
    DateTime::<Utc>::from_timestamp(secs, 0).map_or_else(
        || "unknown".to_string(),
        |dt| dt.with_timezone(&Local).format("%Y-%m-%d").to_string(),
    )
}

pub fn compute_overview(
    sessions: &[&RolledUpSession],
    window: TimeWindow,
) -> AnalyticsOverview {
    let mut subagent_sessions = 0usize;
    let mut total_turns = 0u32;
    let mut in_tok = 0u64;
    let mut cread_tok = 0u64;
    let mut out_tok = 0u64;
    let mut think_tok = 0u64;
    let mut tool_calls = 0u32;
    let mut tool_errors = 0u32;
    let mut checkpoints = 0u32;
    let mut score_sum = 0u64;
    let mut flagged = 0usize;
    let mut cb_idle = 0u32;
    let mut cb_switch = 0u32;
    let mut cb_compact = 0u32;
    let mut cb_other = 0u32;
    let mut w_cache = 0u64;
    let mut w_bloat = 0u64;
    let mut w_err = 0u64;
    let mut first_prompt_sum = 0u64;
    let mut first_prompt_cnt = 0usize;
    let mut vague_sessions = 0usize;
    let mut churn_sessions = 0usize;
    let mut late_sessions = 0usize;
    let mut raw_err_sessions = 0usize;
    let mut switch_sessions = 0usize;
    let mut idle_sessions = 0usize;

    let mut model_map: BTreeMap<&str, GroupAcc> = BTreeMap::new();
    let mut project_map: BTreeMap<&str, GroupAcc> = BTreeMap::new();
    let mut profile_map: BTreeMap<&str, GroupAcc> = BTreeMap::new();
    let mut daily_acc: BTreeMap<String, (usize, u64, u64, u64)> = BTreeMap::new();
    let mut flag_map: BTreeMap<&str, usize> = BTreeMap::new();
    let mut slash_map: BTreeMap<&str, usize> = BTreeMap::new();

    for s in sessions {
        subagent_sessions += s.subagent_count;
        total_turns = total_turns.saturating_add(s.combined_planner_turns);
        in_tok = in_tok.saturating_add(s.combined_input_tokens);
        cread_tok = cread_tok.saturating_add(s.combined_cache_read_tokens);
        out_tok = out_tok.saturating_add(s.combined_output_tokens);
        think_tok = think_tok.saturating_add(s.combined_thinking_tokens);
        tool_calls = tool_calls.saturating_add(s.combined_tool_calls);
        tool_errors = tool_errors.saturating_add(s.combined_tool_errors);
        checkpoints = checkpoints.saturating_add(s.combined_checkpoints);
        score_sum += u64::from(s.evaluation.overall_score);
        if s.is_flagged() {
            flagged += 1;
        }
        let sig = &s.combined_signals;
        cb_idle = cb_idle.saturating_add(sig.cache_breaks_idle);
        cb_switch = cb_switch.saturating_add(sig.cache_breaks_model_switch);
        cb_compact = cb_compact.saturating_add(sig.cache_breaks_compaction);
        cb_other = cb_other.saturating_add(sig.cache_breaks_other);
        w_cache = w_cache.saturating_add(sig.wasted_cache_miss_tokens);
        w_bloat = w_bloat.saturating_add(sig.wasted_bloat_replay_tokens);
        w_err = w_err.saturating_add(sig.wasted_error_loop_tokens);
        if s.root.first_prompt_chars > 0 {
            first_prompt_sum = first_prompt_sum.saturating_add(u64::from(s.root.first_prompt_chars));
            first_prompt_cnt += 1;
        }
        if sig.vague_opening {
            vague_sessions += 1;
        }
        if s.evaluation.flags.iter().any(|f| f.code == "PROMPT_CHURN") {
            churn_sessions += 1;
        }
        if sig.late_constraint_turns > 0 {
            late_sessions += 1;
        }
        if sig.raw_error_paste_turns > 0 {
            raw_err_sessions += 1;
        }
        if sig.cache_breaks_model_switch > 0 {
            switch_sessions += 1;
        }
        if sig.cache_breaks_idle > 0 {
            idle_sessions += 1;
        }

        for fl in &s.evaluation.flags {
            *flag_map.entry(fl.code).or_insert(0) += 1;
        }
        for cmd in &s.root.slash_commands {
            *slash_map.entry(cmd.as_str()).or_insert(0) += 1;
        }

        let p_entry = project_map.entry(s.root.project_name.as_str()).or_default();
        p_entry.sessions += 1;
        p_entry.turns = p_entry.turns.saturating_add(s.combined_planner_turns);
        p_entry.input_tokens = p_entry.input_tokens.saturating_add(s.combined_input_tokens);
        p_entry.cache_read_tokens = p_entry
            .cache_read_tokens
            .saturating_add(s.combined_cache_read_tokens);
        p_entry.output_tokens = p_entry.output_tokens.saturating_add(s.combined_output_tokens);
        p_entry.thinking_tokens = p_entry
            .thinking_tokens
            .saturating_add(s.combined_thinking_tokens);

        let prof_entry = profile_map.entry(s.root.profile_id.as_str()).or_default();
        prof_entry.sessions += 1;
        prof_entry.turns = prof_entry.turns.saturating_add(s.combined_planner_turns);
        prof_entry.input_tokens = prof_entry
            .input_tokens
            .saturating_add(s.combined_input_tokens);
        prof_entry.cache_read_tokens = prof_entry
            .cache_read_tokens
            .saturating_add(s.combined_cache_read_tokens);
        prof_entry.output_tokens = prof_entry
            .output_tokens
            .saturating_add(s.combined_output_tokens);
        prof_entry.thinking_tokens = prof_entry
            .thinking_tokens
            .saturating_add(s.combined_thinking_tokens);

        let date_key = epoch_to_local_date(s.effective_last_modified_epoch);
        let d_entry = daily_acc.entry(date_key).or_insert((0, 0, 0, 0));
        d_entry.0 += 1;
        d_entry.1 = d_entry.1.saturating_add(s.combined_input_tokens);
        d_entry.2 = d_entry.2.saturating_add(s.combined_cache_read_tokens);
        d_entry.3 = d_entry.3.saturating_add(s.combined_output_tokens);

        let mut seen_models_in_session: BTreeSet<&str> = BTreeSet::new();
        for unit in std::iter::once(&s.root).chain(s.subagents.iter()) {
            for (m_name, mb) in &unit.models {
                let m_key = m_name.as_str();
                let m_entry = model_map.entry(m_key).or_default();
                if seen_models_in_session.insert(m_key) {
                    m_entry.sessions += 1;
                }
                m_entry.turns = m_entry.turns.saturating_add(mb.turns);
                m_entry.input_tokens = m_entry.input_tokens.saturating_add(mb.input_tokens);
                m_entry.cache_read_tokens = m_entry
                    .cache_read_tokens
                    .saturating_add(mb.cache_read_tokens);
                m_entry.output_tokens = m_entry.output_tokens.saturating_add(mb.output_tokens);
                m_entry.thinking_tokens = m_entry.thinking_tokens.saturating_add(mb.thinking_tokens);
            }
        }
    }

    let prompt_total = in_tok.saturating_add(cread_tok);
    let cache_hit_pct = if prompt_total == 0 {
        0.0
    } else {
        (cread_tok as f64 / prompt_total as f64) * 100.0
    };
    let avg_score = if sessions.is_empty() {
        0
    } else {
        (score_sum / sessions.len() as u64).min(100) as u8
    };

    let daily: Vec<DailyBucket> = daily_acc
        .into_iter()
        .map(|(date, (cnt, inp, cread, outp))| {
            let p = inp.saturating_add(cread);
            DailyBucket {
                date,
                sessions: cnt,
                total_tokens: p.saturating_add(outp),
                cache_hit_pct: if p == 0 {
                    0.0
                } else {
                    (cread as f64 / p as f64) * 100.0
                },
            }
        })
        .collect();

    let mut top_flags: Vec<FlagCount> = flag_map
        .into_iter()
        .map(|(code, count)| FlagCount {
            code: code.to_string(),
            count,
        })
        .collect();
    top_flags.sort_by_key(|f| std::cmp::Reverse(f.count));

    let mut top_slash_commands: Vec<SlashCount> = slash_map
        .into_iter()
        .map(|(command, count)| SlashCount {
            command: command.to_string(),
            count,
        })
        .collect();
    top_slash_commands.sort_by_key(|c| std::cmp::Reverse(c.count));
    top_slash_commands.truncate(10);

    AnalyticsOverview {
        window: window.as_str().to_string(),
        root_sessions: sessions.len(),
        subagent_sessions,
        total_planner_turns: total_turns,
        input_tokens: in_tok,
        cache_read_tokens: cread_tok,
        output_tokens: out_tok,
        thinking_tokens: think_tok,
        total_tokens: prompt_total.saturating_add(out_tok),
        cache_hit_pct,
        tool_calls_total: tool_calls,
        tool_errors_total: tool_errors,
        checkpoints_total: checkpoints,
        avg_score,
        avg_grade: score_to_grade(avg_score),
        flagged_sessions: flagged,
        by_model: finalize_group_totals(model_map),
        by_project: finalize_group_totals(project_map),
        by_profile: finalize_group_totals(profile_map),
        daily,
        top_flags,
        top_slash_commands,
        cache_breaks_idle: cb_idle,
        cache_breaks_model_switch: cb_switch,
        cache_breaks_compaction: cb_compact,
        cache_breaks_other: cb_other,
        wasted_cache_miss_tokens: w_cache,
        wasted_bloat_replay_tokens: w_bloat,
        wasted_error_loop_tokens: w_err,
        total_estimated_waste_tokens: w_cache.saturating_add(w_bloat).saturating_add(w_err),
        avg_first_prompt_chars: if first_prompt_cnt == 0 {
            0
        } else {
            (first_prompt_sum / first_prompt_cnt as u64).min(u32::MAX as u64) as u32
        },
        vague_opening_sessions: vague_sessions,
        prompt_churn_sessions: churn_sessions,
        late_constraint_sessions: late_sessions,
        raw_error_paste_sessions: raw_err_sessions,
        model_switch_sessions: switch_sessions,
        idle_break_sessions: idle_sessions,
    }
}

/// Downsample values into `width` sparkline glyphs (`▁`..`█`).
/// Use `use_min = true` for cache-hit series so dips (`0%`, `7%`) remain visible.
pub fn build_sparkline_chars_mode(
    values: &[u64],
    max_val: u64,
    width: usize,
    use_min: bool,
) -> Vec<(char, f64)> {
    const GLYPHS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if values.is_empty() || width == 0 {
        return Vec::new();
    }
    let peak = max_val.max(1);
    let bins = width.min(values.len());
    let mut out = Vec::with_capacity(bins);
    for b in 0..bins {
        let start = b * values.len() / bins;
        let end = ((b + 1) * values.len() / bins).max(start + 1).min(values.len());
        let val = if use_min {
            values[start..end].iter().copied().min().unwrap_or(0)
        } else {
            values[start..end].iter().copied().max().unwrap_or(0)
        };
        let frac = (val as f64 / peak as f64).clamp(0.0, 1.0);
        let idx = ((frac * 7.0).round() as usize).min(7);
        out.push((GLYPHS[idx], frac));
    }
    out
}

/// Downsample a slice of values into `width` sparkline glyphs (`▁`..`█`) using bucket max.
pub fn build_sparkline_chars(values: &[u64], max_val: u64, width: usize) -> Vec<(char, f64)> {
    build_sparkline_chars_mode(values, max_val, width, false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulePriority {
    High,
    Med,
    Low,
    Ok,
}

/// A single quantified, plain-English coaching recommendation (0 tokens, 100% local).
#[derive(Debug, Clone)]
pub struct CoachingRule {
    pub priority: RulePriority,
    pub headline: String,
    pub action: String,
}

/// Return up to 3 waste-ranked plain-English coaching rules with separate headline & action lines.
pub fn compute_structured_coaching_rules(overview: &AnalyticsOverview) -> Vec<CoachingRule> {
    if overview.root_sessions == 0 {
        return vec![CoachingRule {
            priority: RulePriority::Ok,
            headline: "No sessions in this window yet".to_string(),
            action: "Start a session or widen window (w / -w all)".to_string(),
        }];
    }
    let mut ranked: Vec<(u64, CoachingRule)> = Vec::new();
    if overview.wasted_bloat_replay_tokens > 0 {
        ranked.push((
            overview.wasted_bloat_replay_tokens,
            CoachingRule {
                priority: if overview.wasted_bloat_replay_tokens >= 5_000_000 {
                    RulePriority::High
                } else {
                    RulePriority::Med
                },
                headline: format!(
                    "Long threads (>200K) re-sent +{} extra",
                    format_tokens(overview.wasted_bloat_replay_tokens)
                ),
                action: "Run /compact around ~200K, or /clear between tasks".to_string(),
            },
        ));
    }
    if overview.cache_breaks_idle > 0 {
        let est = overview.wasted_cache_miss_tokens;
        ranked.push((
            est / 2 + u64::from(overview.cache_breaks_idle) * 100_000,
            CoachingRule {
                priority: if overview.cache_breaks_idle >= 20 {
                    RulePriority::High
                } else {
                    RulePriority::Med
                },
                headline: format!(
                    "{} idle pauses (>5m) expired cache ({} sess)",
                    overview.cache_breaks_idle, overview.idle_break_sessions
                ),
                action: "Run /clear when returning after a break".to_string(),
            },
        ));
    }
    if overview.cache_breaks_model_switch > 0 {
        ranked.push((
            u64::from(overview.cache_breaks_model_switch) * 250_000,
            CoachingRule {
                priority: if overview.cache_breaks_model_switch >= 15 {
                    RulePriority::High
                } else {
                    RulePriority::Med
                },
                headline: format!(
                    "{} model switches wiped cache ({} sess)",
                    overview.cache_breaks_model_switch, overview.model_switch_sessions
                ),
                action: "Stick to 1 model per phase; /clear before switching".to_string(),
            },
        ));
    }
    if overview.wasted_error_loop_tokens > 0 {
        ranked.push((
            overview.wasted_error_loop_tokens,
            CoachingRule {
                priority: RulePriority::Med,
                headline: format!(
                    "Tool retry loops burned {}",
                    format_tokens(overview.wasted_error_loop_tokens)
                ),
                action: "Run a fast targeted check before full build/test".to_string(),
            },
        ));
    }
    if overview.vague_opening_sessions > 0 {
        ranked.push((
            (overview.vague_opening_sessions as u64) * 120_000,
            CoachingRule {
                priority: RulePriority::Low,
                headline: format!(
                    "Short vague Turn-1 prompts in {}/{} sessions",
                    overview.vague_opening_sessions, overview.root_sessions
                ),
                action: "Include target file, goal, and verify command in Turn 1".to_string(),
            },
        ));
    }
    if overview.prompt_churn_sessions > 0 {
        ranked.push((
            (overview.prompt_churn_sessions as u64) * 100_000,
            CoachingRule {
                priority: RulePriority::Low,
                headline: format!(
                    "Short follow-up loops in {} sessions",
                    overview.prompt_churn_sessions
                ),
                action: "Batch fixes and constraints into one clear message".to_string(),
            },
        ));
    }
    if overview.late_constraint_sessions > 0 {
        ranked.push((
            (overview.late_constraint_sessions as u64) * 80_000,
            CoachingRule {
                priority: RulePriority::Low,
                headline: format!(
                    "Late large prompts (>220K ctx) in {} sessions",
                    overview.late_constraint_sessions
                ),
                action: "Front-load constraints in Turn 1 or /compact first".to_string(),
            },
        ));
    }
    if overview.raw_error_paste_sessions > 0 {
        ranked.push((
            (overview.raw_error_paste_sessions as u64) * 60_000,
            CoachingRule {
                priority: RulePriority::Low,
                headline: format!(
                    "Raw error dumps pasted in {} sessions",
                    overview.raw_error_paste_sessions
                ),
                action: "Paste only the key error line + file + expected behavior".to_string(),
            },
        ));
    }
    ranked.sort_by_key(|(w, _)| std::cmp::Reverse(*w));
    let mut rules: Vec<CoachingRule> = ranked.into_iter().take(3).map(|(_, r)| r).collect();
    if rules.is_empty() {
        if let Some(top) = overview.top_flags.first() {
            rules.push(CoachingRule {
                priority: RulePriority::Med,
                headline: format!("{} hit {} session(s)", top.code, top.count),
                action: "Run /compact around ~200K or scope prompts up front".to_string(),
            });
        } else {
            rules.push(CoachingRule {
                priority: RulePriority::Ok,
                headline: format!(
                    "Healthy workflow (score {} · {:.1}% cache)",
                    overview.avg_score, overview.cache_hit_pct
                ),
                action: "Keep scoping tasks and compacting early".to_string(),
            });
        }
    }
    rules
}

/// Return up to 3 quantified, waste-ranked personal coaching rules as single strings.
pub fn compute_top_coaching_rules(overview: &AnalyticsOverview) -> Vec<String> {
    compute_structured_coaching_rules(overview)
        .into_iter()
        .map(|r| format!("{} — {}.", r.headline, r.action))
        .collect()
}

/// Instant 0-token local coaching tip highlighting the single highest-impact efficiency win.
pub fn compute_coaching_tip(overview: &AnalyticsOverview) -> String {
    compute_top_coaching_rules(overview)
        .into_iter()
        .next()
        .unwrap_or_default()
}

pub fn format_tokens(n: u64) -> String {
    if n >= 1_000_000_000 {
        format!("{:.2}B", n as f64 / 1_000_000_000.0)
    } else if n >= 1_000_000 {
        format!("{:.2}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}K", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

fn pad_right(s: &str, width: usize) -> String {
    let count = s.chars().count();
    if count >= width {
        if width > 1 && count > width {
            let mut out: String = s.chars().take(width - 1).collect();
            out.push('…');
            out
        } else {
            s.chars().take(width).collect()
        }
    } else {
        format!("{s}{}", " ".repeat(width - count))
    }
}

fn render_pct_bar(pct: f64, width: usize, pal: &AnsiPalette) -> String {
    let frac = (pct / 100.0).clamp(0.0, 1.0);
    let filled = ((frac * width as f64).round() as usize).min(width);
    let empty = width.saturating_sub(filled);
    let col = if pct >= 70.0 {
        &pal.green
    } else if pct >= 50.0 {
        &pal.amber
    } else {
        &pal.red
    };
    format!(
        "{BOLD}{col}{}{RESET}{DIM}{}{}{RESET}",
        "━".repeat(filled),
        pal.bar_bg,
        "╌".repeat(empty)
    )
}

pub fn format_age(epoch: f64, now_epoch: f64) -> String {
    if epoch <= 0.0 {
        return "—".to_string();
    }
    let diff = (now_epoch - epoch).max(0.0) as i64;
    if diff < 60 {
        "<1m".to_string()
    } else if diff < 3600 {
        format!("{}m", diff / 60)
    } else if diff < 86_400 {
        format!("{}h", diff / 3600)
    } else {
        format!("{}d", diff / 86_400)
    }
}

/// Compact display name for verbose model slugs/titles (e.g. `gemini-4-hydrogen-xhigh` -> `hydrogen-xhigh`,
/// `gemini 3.8 flash (high)` -> `3.8-flash (high)`).
pub fn short_model_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("gemini-4-") {
        rest.to_string()
    } else if let Some(rest) = lower.strip_prefix("gemini 4 ") {
        rest.replace(' ', "-")
    } else if let Some(rest) = lower.strip_prefix("gemini-") {
        rest.to_string()
    } else if let Some(rest) = lower.strip_prefix("gemini ") {
        rest.replace(" (", "\u{0000}").replace(' ', "-").replace('\u{0000}', " (")
    } else {
        trimmed.to_string()
    }
}

fn render_thin_bar(ratio: f64, width: usize, filled_col: &str, empty_col: &str, min_one: bool) -> String {
    let raw = (ratio.clamp(0.0, 1.0) * width as f64).round() as usize;
    let filled = if min_one && ratio > 0.0 {
        raw.max(1).min(width)
    } else {
        raw.min(width)
    };
    let empty = width.saturating_sub(filled);
    format!(
        "{filled_col}{}{RESET}{DIM}{empty_col}{}{RESET}",
        "━".repeat(filled),
        "╌".repeat(empty)
    )
}

pub fn render_stats_to_stdout(overview: &AnalyticsOverview, theme: &str) {
    let pal = AnsiPalette::for_theme(theme);
    let blue = &pal.blue;
    let text = &pal.text;
    let muted = &pal.muted;
    let cyan = &pal.cyan;
    let green = &pal.green;
    let amber = &pal.amber;
    let red = &pal.red;
    let purple = &pal.purple;

    let score_col = score_color(overview.avg_score, &pal);

    println!(
        "{BOLD}{blue}╭─ AGY LOCAL TELEMETRY & EFFICIENCY STATS · window: {} ─────────────────────────────────╮{RESET}",
        overview.window
    );
    println!(
        "{BOLD}{blue}│{RESET} {text}Sessions:{RESET} {BOLD}{cyan}{}{RESET} root (+{} subagents)   {text}Turns:{RESET} {BOLD}{}{RESET}   {text}Score:{RESET} {BOLD}{score_col}{}{RESET}   {text}Flagged:{RESET} {BOLD}{amber}{}{RESET}",
        overview.root_sessions,
        overview.subagent_sessions,
        overview.total_planner_turns,
        overview.avg_score,
        overview.flagged_sessions
    );
    let cache_bar = render_pct_bar(overview.cache_hit_pct, 12, &pal);
    println!(
        "{BOLD}{blue}│{RESET} {text}Tokens:{RESET}   {BOLD}{}{RESET} total  ({text}in:{RESET} {} · {text}cache:{RESET} {} · {text}out:{RESET} {} · {text}think:{RESET} {})",
        format_tokens(overview.total_tokens),
        format_tokens(overview.input_tokens),
        format_tokens(overview.cache_read_tokens),
        format_tokens(overview.output_tokens),
        format_tokens(overview.thinking_tokens),
    );
    println!(
        "{BOLD}{blue}│{RESET} {text}CacheHit:{RESET} {cache_bar} {BOLD}{:5.1}%{RESET}   {text}Tools:{RESET} {} calls ({} errs)   {text}Checkpoints:{RESET} {}",
        overview.cache_hit_pct,
        overview.tool_calls_total,
        overview.tool_errors_total,
        overview.checkpoints_total,
    );

    if !overview.by_profile.is_empty() {
        println!("{BOLD}{blue}│{RESET} {BOLD}{purple}BY PROFILE{RESET}");
        for g in overview.by_profile.iter().take(6) {
            println!(
                "{BOLD}{blue}│{RESET}   {text}{}{RESET}  {:>4} sess  {:>9} tok  cache {:>5.1}%  out {:>8}",
                pad_right(&g.key, 12),
                g.sessions,
                format_tokens(g.total_tokens),
                g.cache_hit_pct,
                format_tokens(g.output_tokens),
            );
        }
    }

    if !overview.by_model.is_empty() {
        println!("{BOLD}{blue}│{RESET} {BOLD}{purple}BY MODEL (Top 8){RESET}");
        for g in overview.by_model.iter().take(8) {
            println!(
                "{BOLD}{blue}│{RESET}   {text}{}{RESET}  {:>5} turn  {:>9} tok  cache {:>5.1}%  think {:>8}",
                pad_right(&short_model_name(&g.key), 22),
                g.turns,
                format_tokens(g.total_tokens),
                g.cache_hit_pct,
                format_tokens(g.thinking_tokens),
            );
        }
    }

    if !overview.by_project.is_empty() {
        println!("{BOLD}{blue}│{RESET} {BOLD}{purple}BY PROJECT (Top 8){RESET}");
        for g in overview.by_project.iter().take(8) {
            println!(
                "{BOLD}{blue}│{RESET}   {text}{}{RESET}  {:>4} sess  {:>9} tok  cache {:>5.1}%  out {:>8}",
                pad_right(&g.key, 26),
                g.sessions,
                format_tokens(g.total_tokens),
                g.cache_hit_pct,
                format_tokens(g.output_tokens),
            );
        }
    }

    if !overview.top_flags.is_empty() {
        println!("{BOLD}{blue}│{RESET} {BOLD}{amber}ANTI-PATTERN FLAGS{RESET}");
        let summary = overview
            .top_flags
            .iter()
            .take(7)
            .map(|f| format!("{}: {}", f.code, f.count))
            .collect::<Vec<_>>()
            .join("  ·  ");
        println!("{BOLD}{blue}│{RESET}   {text}{summary}{RESET}");
    }

    if !overview.top_slash_commands.is_empty() {
        println!("{BOLD}{blue}│{RESET} {BOLD}{cyan}TOP SLASH COMMANDS{RESET}");
        let summary = overview
            .top_slash_commands
            .iter()
            .take(8)
            .map(|c| format!("{} ({})", c.command, c.count))
            .collect::<Vec<_>>()
            .join("  ·  ");
        println!("{BOLD}{blue}│{RESET}   {muted}{summary}{RESET}");
    }

    if !overview.daily.is_empty() {
        println!("{BOLD}{blue}│{RESET} {BOLD}{cyan}DAILY TREND (Last 7 days shown){RESET}");
        let start = overview.daily.len().saturating_sub(7);
        let max_tok = overview.daily[start..]
            .iter()
            .map(|d| d.total_tokens)
            .max()
            .unwrap_or(1)
            .max(1);
        for d in &overview.daily[start..] {
            let bar = render_thin_bar(d.total_tokens as f64 / max_tok as f64, 18, green, &pal.bar_bg, true);
            println!(
                "{BOLD}{blue}│{RESET}   {muted}{}{RESET}  {:>3}s  {:>9}  {bar}  {muted}cache {:>4.0}%{RESET}",
                d.date,
                d.sessions,
                format_tokens(d.total_tokens),
                d.cache_hit_pct
            );
        }
    }

    let total_cb = overview
        .cache_breaks_idle
        .saturating_add(overview.cache_breaks_model_switch)
        .saturating_add(overview.cache_breaks_compaction)
        .saturating_add(overview.cache_breaks_other);
    if total_cb > 0 || overview.total_estimated_waste_tokens > 0 {
        let waste_pct = if overview.total_tokens == 0 {
            0.0
        } else {
            (overview.total_estimated_waste_tokens as f64 / overview.total_tokens as f64) * 100.0
        };
        println!(
            "{BOLD}{blue}│{RESET} {BOLD}{amber}WHY CACHE DROPPED{RESET} {muted}({total_cb} breaks · est. waste {} / {:.1}%){RESET}",
            format_tokens(overview.total_estimated_waste_tokens),
            waste_pct
        );
        let max_cb = overview
            .cache_breaks_idle
            .max(overview.cache_breaks_model_switch)
            .max(overview.cache_breaks_compaction)
            .max(overview.cache_breaks_other)
            .max(1);
        let denom_cb = total_cb.max(1) as f64;
        for (lbl, cnt, hint) in [
            ("Idle >5m", overview.cache_breaks_idle, "fix: /clear after breaks"),
            ("Model switch", overview.cache_breaks_model_switch, "fix: 1 model per phase"),
            ("Auto-compact", overview.cache_breaks_compaction, "normal"),
            ("Server / TTL", overview.cache_breaks_other, "provider side"),
        ] {
            let amber_bold = format!("{BOLD}{amber}");
            let bar = render_thin_bar(cnt as f64 / max_cb as f64, 14, &amber_bold, &pal.bar_bg, cnt > 0);
            let share = (cnt as f64 / denom_cb) * 100.0;
            println!(
                "{BOLD}{blue}│{RESET}   {text}{}{RESET}  {bar}  {:>4}x {muted}({:>2.0}%)  {hint}{RESET}",
                pad_right(lbl, 14),
                cnt,
                share
            );
        }
        println!(
            "{BOLD}{blue}│{RESET}   {muted}Waste split: >200K {} · cache miss {} · error loops {}{RESET}",
            format_tokens(overview.wasted_bloat_replay_tokens),
            format_tokens(overview.wasted_cache_miss_tokens),
            format_tokens(overview.wasted_error_loop_tokens),
        );
    }

    println!("{BOLD}{blue}│{RESET} {BOLD}{cyan}WHAT TO FIX FIRST{RESET}");
    for rule in compute_structured_coaching_rules(overview) {
        let (dot, col) = match rule.priority {
            RulePriority::High => ("●", red),
            RulePriority::Med => ("▲", amber),
            RulePriority::Low => ("·", cyan),
            RulePriority::Ok => ("✓", green),
        };
        println!(
            "{BOLD}{blue}│{RESET}   {BOLD}{col}{dot}{RESET} {BOLD}{text}{}{RESET}",
            rule.headline
        );
        println!(
            "{BOLD}{blue}│{RESET}     {green}→ {}{RESET}",
            rule.action
        );
    }

    println!("{BOLD}{blue}{BOX_FOOTER}{RESET}");
}

/// Render deep, visual 24-bit TrueColor local diagnostics for one session (`agy-top inspect`).
pub fn render_inspect_to_stdout(
    session: &RolledUpSession,
    diag: &SessionDiagnostics,
    theme: &str,
) {
    let pal = AnsiPalette::for_theme(theme);
    let blue = &pal.blue;
    let text = &pal.text;
    let muted = &pal.muted;
    let cyan = &pal.cyan;
    let green = &pal.green;
    let amber = &pal.amber;
    let red = &pal.red;

    let sc = session.evaluation.overall_score;
    let sc_col = score_color(sc, &pal);
    let total_breaks = diag.total_cache_breaks.max(diag.cache_breaks.len());
    let waste_total = diag
        .wasted_cache_tokens
        .saturating_add(diag.wasted_bloat_tokens)
        .saturating_add(diag.wasted_error_tokens);

    println!(
        "{BOLD}{blue}╭─ SESSION DIAGNOSTICS · {} · {} ({}) ─────────────────────────────────╮{RESET}",
        session.short_id(),
        session.root.profile_id,
        session.root.project_name
    );
    println!(
        "{BOLD}{blue}│{RESET} {BOLD}{text}{}{RESET}",
        pad_right(&session.root.title, 86)
    );
    println!(
        "{BOLD}{blue}│{RESET} {text}Score:{RESET} {BOLD}{sc_col}{sc}{RESET}  {text}Tokens:{RESET} {}  {text}Cache:{RESET} {:.1}%  {text}Waste:{RESET} {BOLD}{amber}{}{RESET}",
        format_tokens(session.combined_total_tokens),
        session.combined_cache_hit_ratio * 100.0,
        format_tokens(waste_total),
    );
    println!(
        "{BOLD}{blue}│{RESET} {muted}Sub-scores: Cache {} · Ctx {} · Tools {} · ModelFit {} · Prompt {} (+{} sub){RESET}",
        session.evaluation.sub_scores.cache,
        session.evaluation.sub_scores.context,
        session.evaluation.sub_scores.tools,
        session.evaluation.sub_scores.model_fit,
        session.evaluation.sub_scores.prompt,
        session.subagent_count,
    );

    if !diag.turn_points.is_empty() {
        let ctx_vals: Vec<u64> = diag.turn_points.iter().map(|t| t.context_tokens).collect();
        let cache_vals: Vec<u64> = diag
            .turn_points
            .iter()
            .map(|t| u64::from(t.cache_hit_pct))
            .collect();
        let max_ctx = ctx_vals
            .iter()
            .copied()
            .max()
            .unwrap_or(1)
            .max(session.context_limit_tokens / 2)
            .max(1);
        let ctx_spark: String = build_sparkline_chars_mode(&ctx_vals, max_ctx, 36, false)
            .into_iter()
            .map(|(ch, frac)| {
                let col = if frac >= 0.72 {
                    red
                } else if frac >= 0.48 {
                    amber
                } else {
                    green
                };
                format!("{col}{ch}{RESET}")
            })
            .collect();
        let cache_spark: String = build_sparkline_chars_mode(&cache_vals, 100, 36, true)
            .into_iter()
            .map(|(ch, frac)| {
                let col = if frac >= 0.75 {
                    green
                } else if frac >= 0.45 {
                    amber
                } else {
                    red
                };
                format!("{col}{ch}{RESET}")
            })
            .collect();
        println!(
            "{BOLD}{blue}│{RESET} {text}Ctx  {RESET} {ctx_spark}  {muted}peak {}/{} (cp:{}){RESET}",
            format_tokens(session.peak_context_tokens),
            format_tokens(session.context_limit_tokens),
            session.combined_checkpoints
        );
        println!(
            "{BOLD}{blue}│{RESET} {text}Cache{RESET} {cache_spark}  {muted}{:.1}% · {} break(s){RESET}",
            session.combined_cache_hit_ratio * 100.0,
            total_breaks
        );
    }

    if waste_total > 0 {
        let width = 28usize;
        let bloat_w = ((diag.wasted_bloat_tokens as f64 / waste_total as f64) * width as f64).round() as usize;
        let cache_w = ((diag.wasted_cache_tokens as f64 / waste_total as f64) * width as f64).round() as usize;
        let bloat_n = if diag.wasted_bloat_tokens > 0 { bloat_w.max(1).min(width) } else { 0 };
        let cache_n = if diag.wasted_cache_tokens > 0 {
            cache_w.max(1).min(width.saturating_sub(bloat_n))
        } else {
            0
        };
        let err_n = width.saturating_sub(bloat_n + cache_n);
        let pct_of_tok = if session.combined_total_tokens == 0 {
            0.0
        } else {
            (waste_total as f64 / session.combined_total_tokens as f64) * 100.0
        };
        println!(
            "{BOLD}{blue}│{RESET} {BOLD}{text}Waste{RESET} {red}{}{RESET}{amber}{}{RESET}{purple}{}{RESET}  {BOLD}{red}{}{RESET} {muted}({pct_of_tok:.0}% of {}){RESET}",
            "━".repeat(bloat_n),
            "━".repeat(cache_n),
            if diag.wasted_error_tokens > 0 { "━".repeat(err_n.max(1)) } else { "╌".repeat(err_n) },
            format_tokens(waste_total),
            format_tokens(session.combined_total_tokens),
            purple = pal.purple,
        );
        let fmt_share = |part: u64, tot: u64| -> String {
            let p = (part as f64 / tot.max(1) as f64) * 100.0;
            if p > 0.0 && p < 1.0 {
                "<1%".to_string()
            } else {
                format!("{p:.0}%")
            }
        };
        let mut legend = Vec::new();
        if diag.wasted_bloat_tokens > 0 {
            legend.push(format!(
                "{red}■{RESET} Ctx>200K {} ({})",
                format_tokens(diag.wasted_bloat_tokens),
                fmt_share(diag.wasted_bloat_tokens, waste_total)
            ));
        }
        if diag.wasted_cache_tokens > 0 {
            legend.push(format!(
                "{amber}■{RESET} Cache {} ({})",
                format_tokens(diag.wasted_cache_tokens),
                fmt_share(diag.wasted_cache_tokens, waste_total)
            ));
        }
        if diag.wasted_error_tokens > 0 {
            legend.push(format!(
                "{}■{RESET} Err {} ({})",
                pal.purple,
                format_tokens(diag.wasted_error_tokens),
                fmt_share(diag.wasted_error_tokens, waste_total)
            ));
        }
        println!("{BOLD}{blue}│{RESET}       {muted}{}{RESET}", legend.join("   "));
    }

    if !diag.cache_breaks.is_empty() {
        println!(
            "{BOLD}{blue}│{RESET} {BOLD}{amber}CACHE BREAKS{RESET} {muted}({}x · -{}){RESET}",
            total_breaks,
            format_tokens(diag.wasted_cache_tokens)
        );
        for br in diag.cache_breaks.iter().take(6) {
            let pct_move = format!("{}%→{}%", br.prev_cache_pct, br.new_cache_pct);
            println!(
                "{BOLD}{blue}│{RESET}   {amber}T#{:<3} {:<7}{RESET} {:<9} {red}-{:<8}{RESET} {muted}{}{RESET}",
                br.turn_index,
                br.cause.label(),
                pct_move,
                format_tokens(br.uncached_tokens),
                br.detail
            );
        }
    }

    println!("{BOLD}{blue}│{RESET} {BOLD}{cyan}TOP ISSUES & FIXES{RESET}");
    if diag.prompt_issues.is_empty() {
        println!("{BOLD}{blue}│{RESET}   {green}Clean session — no major prompting/cache mistakes detected.{RESET}");
    } else {
        for iss in diag.prompt_issues.iter().take(6) {
            let (dot, col) = match iss.severity {
                IssueSeverity::Crit => ("●", red),
                IssueSeverity::Warn => ("▲", amber),
                IssueSeverity::Info => ("·", cyan),
            };
            println!(
                "{BOLD}{blue}│{RESET}   {BOLD}{col}{dot}{RESET} {BOLD}{text}{}{RESET}  {muted}({}){RESET}",
                iss.title, iss.detail
            );
            println!(
                "{BOLD}{blue}│{RESET}     {green}→ {}{RESET}",
                iss.fix
            );
        }
    }

    if !diag.top_failing_tools.is_empty() || !diag.tool_errors.is_empty() {
        println!("{BOLD}{blue}│{RESET} {BOLD}{cyan}TOP FAILING TOOLS & CLEANED ERRORS{RESET}");
        if !diag.top_failing_tools.is_empty() {
            let line = diag
                .top_failing_tools
                .iter()
                .map(|(name, calls, errs)| format!("{name} ({errs}/{calls} err)"))
                .collect::<Vec<_>>()
                .join("  ·  ");
            println!("{BOLD}{blue}│{RESET}   {amber}{line}{RESET}");
        }
        for err in diag.tool_errors.iter().take(6) {
            let code = err
                .exit_code
                .map(|c| format!("({c})"))
                .unwrap_or_default();
            println!(
                "{BOLD}{blue}│{RESET}   {muted}#{:<3}{RESET} {amber}{}{code}{RESET}: {text}{}{RESET}",
                err.step_index,
                err.tool,
                pad_right(&err.summary, 84)
            );
        }
    }

    println!("{BOLD}{blue}{BOX_FOOTER}{RESET}");
}

pub fn render_sessions_to_stdout(sessions: &[&RolledUpSession], theme: &str) {
    let pal = AnsiPalette::for_theme(theme);
    let now_epoch = now_epoch_secs();
    let blue = &pal.blue;
    let cyan = &pal.cyan;
    let text = &pal.text;
    let amber = &pal.amber;
    let muted = &pal.muted;

    println!(
        "{BOLD}{blue}╭─ AGY SESSION EFFICIENCY AUDIT ({} sessions) ──────────────────────────────────────────────╮{RESET}",
        sessions.len()
    );
    println!(
        "{BOLD}{blue}│{RESET} {BOLD}{cyan}CID       Age  Prof   Project          Score  Cache    Tokens Sub  Flags                  Title{RESET}"
    );
    for s in sessions {
        let sc = s.evaluation.overall_score;
        let sc_col = score_color(sc, &pal);
        let flag_str = if s.evaluation.flags.is_empty() {
            "—".to_string()
        } else {
            s.evaluation
                .flags
                .iter()
                .map(|f| f.code)
                .collect::<Vec<_>>()
                .join(",")
        };
        println!(
            "{BOLD}{blue}│{RESET} {muted}{}{RESET} {:>4} {:<6} {} {BOLD}{sc_col}{:>3}{RESET}  {:>5.1}% {:>9} {:>3}  {amber}{}{RESET}  {text}{}{RESET}",
            pad_right(s.short_id(), 8),
            format_age(s.effective_last_modified_epoch, now_epoch),
            pad_right(&s.root.profile_id, 6),
            pad_right(&s.root.project_name, 16),
            sc,
            s.combined_cache_hit_ratio * 100.0,
            format_tokens(s.combined_total_tokens),
            s.subagent_count,
            pad_right(&flag_str, 22),
            pad_right(&s.root.title, 30),
        );
    }
    println!("{BOLD}{blue}{BOX_FOOTER}{RESET}");
}
