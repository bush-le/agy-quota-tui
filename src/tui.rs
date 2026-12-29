//! Interactive `ratatui` + `crossterm` 3-Tab Minimalist Live TUI (`agy-top`).
//!
//! Tabs (switch with `[` / `]` or `F1`-`F3`):
//! 1. `Quota` — Multi-account quota cards with early weekly reset badges, inline cues, 7d strip & recent sessions.
//! 2. `Analytics` — Token/cache/score KPIs, model/project/profile breakdowns, flags, and 7d trend.
//! 3. `Sessions` — Filterable audit table (`All` / `Flagged` / `Live`) with inline split-pane inspector.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, Write};
use std::path::Path;
use std::sync::mpsc;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};

use chrono::{DateTime, Local};
use crossterm::{
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Paragraph, Wrap},
    Frame, Terminal,
};

use crate::analytics::{
    build_sparkline_chars_mode, compute_overview, compute_structured_coaching_rules,
    filter_sessions, format_age, format_tokens, rollup_sessions_with_thresholds, short_model_name,
    AnalyticsOverview, CoachingRule, RolledUpSession, RulePriority, TimeWindow,
};
use crate::collector::{compute_recommendations, QuotaCollector};
use crate::models::{
    format_delta_pct, format_epoch_hms, format_local_epoch, format_strip_when, now_epoch_secs,
    pad_right, safe_fraction, truncate_chars, AccountSnapshot, BestAccountRecommendation,
    BucketQuota, ProfileSpec, SessionSummary,
};
use crate::profiles::{save_user_preferences, AppConfig, ALLOWED_THEMES};
use crate::resets::{
    correlate_global_resets, count_bonus_waves, format_relative_ago, BaselineKey,
    GlobalClusterInfo, ResetEvent,
};
use crate::security::{
    copy_to_clipboard, format_resume_command_string, redact_sensitive_text,
    spawn_ptyxis_session_tab,
};
use crate::telemetry::{
    analyze_session_diagnostics, collect_all_profile_sessions_with_store,
    load_analytics_cache_store, AnalyticsCacheStore, IssueSeverity, SessionDiagnostics,
};
use crate::SessionSort;

pub const POLL_INTERVAL_CHOICES: [u64; 3] = [120, 300, 900];
const LIVE_RECENT_WINDOW_SECS: f64 = 900.0; // 15 minutes
const INSPECTOR_MAX_ERRORS: usize = 5;
const RESET_BADGE_48H_SECS: f64 = 2.0 * 86_400.0;
const RESET_STRIP_7D_SECS: f64 = 7.0 * 86_400.0;
const RESET_STRIP_MAX_ROWS: usize = 3;
const TOAST_MAX_CHARS: usize = 72;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiTab {
    Quota,
    Analytics,
    Sessions,
}

impl TuiTab {
    pub const ALL: [TuiTab; 3] = [Self::Quota, Self::Analytics, Self::Sessions];

    pub fn label(self) -> &'static str {
        match self {
            Self::Quota => "Quota",
            Self::Analytics => "Analytics",
            Self::Sessions => "Sessions",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Quota => Self::Analytics,
            Self::Analytics => Self::Sessions,
            Self::Sessions => Self::Quota,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Quota => Self::Sessions,
            Self::Analytics => Self::Quota,
            Self::Sessions => Self::Analytics,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastKind {
    Info,
    ResetEarly,
    ResetGlobal,
}

impl ToastKind {
    pub fn default_ttl(self) -> Duration {
        match self {
            Self::Info => Duration::from_secs(3),
            Self::ResetEarly => Duration::from_secs(8),
            Self::ResetGlobal => Duration::from_secs(8),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ToastMessage {
    pub text: String,
    pub created_at: Instant,
    pub ttl: Duration,
    pub kind: ToastKind,
}

impl ToastMessage {
    pub fn new(text: impl Into<String>, kind: ToastKind) -> Self {
        Self {
            text: text.into(),
            created_at: Instant::now(),
            ttl: kind.default_ttl(),
            kind,
        }
    }

    pub fn info(text: impl Into<String>) -> Self {
        Self::new(text, ToastKind::Info)
    }

    pub fn is_expired(&self) -> bool {
        self.created_at.elapsed() >= self.ttl
    }

    pub fn is_alert(&self) -> bool {
        matches!(self.kind, ToastKind::ResetEarly | ToastKind::ResetGlobal)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionFilter {
    All,
    Flagged,
    Live,
}

impl SessionFilter {
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Flagged => "Flagged",
            Self::Live => "Live",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::All => Self::Flagged,
            Self::Flagged => Self::Live,
            Self::Live => Self::All,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub bg: Color,
    pub panel_bg: Color,
    pub fg: Color,
    pub muted: Color,
    pub accent: Color,
    pub purple: Color,
    pub cyan: Color,
    pub ok: Color,
    pub best: Color,
    pub warn: Color,
    pub crit: Color,
    pub bar_empty: Color,
}

pub fn palette_for_theme(name: &str) -> ThemePalette {
    match name {
        "catppuccin-mocha" => ThemePalette {
            bg: Color::Rgb(30, 30, 46),
            panel_bg: Color::Rgb(24, 24, 37),
            fg: Color::Rgb(205, 214, 244),
            muted: Color::Rgb(108, 112, 134),
            accent: Color::Rgb(137, 180, 250),
            purple: Color::Rgb(203, 166, 247),
            cyan: Color::Rgb(137, 220, 235),
            ok: Color::Rgb(148, 226, 213),
            best: Color::Rgb(166, 227, 161),
            warn: Color::Rgb(249, 226, 175),
            crit: Color::Rgb(243, 139, 168),
            bar_empty: Color::Rgb(69, 71, 90),
        },
        "dracula" => ThemePalette {
            bg: Color::Rgb(40, 42, 54),
            panel_bg: Color::Rgb(33, 34, 44),
            fg: Color::Rgb(248, 248, 242),
            muted: Color::Rgb(98, 114, 164),
            accent: Color::Rgb(189, 147, 249),
            purple: Color::Rgb(255, 121, 198),
            cyan: Color::Rgb(139, 233, 253),
            ok: Color::Rgb(80, 250, 123),
            best: Color::Rgb(80, 250, 123),
            warn: Color::Rgb(241, 250, 140),
            crit: Color::Rgb(255, 85, 85),
            bar_empty: Color::Rgb(68, 71, 90),
        },
        "nord" => ThemePalette {
            bg: Color::Rgb(46, 52, 64),
            panel_bg: Color::Rgb(59, 66, 82),
            fg: Color::Rgb(236, 239, 244),
            muted: Color::Rgb(143, 188, 187),
            accent: Color::Rgb(136, 192, 208),
            purple: Color::Rgb(180, 142, 173),
            cyan: Color::Rgb(129, 161, 193),
            ok: Color::Rgb(163, 190, 140),
            best: Color::Rgb(163, 190, 140),
            warn: Color::Rgb(235, 203, 139),
            crit: Color::Rgb(191, 97, 106),
            bar_empty: Color::Rgb(76, 86, 106),
        },
        "gruvbox" => ThemePalette {
            bg: Color::Rgb(40, 40, 40),
            panel_bg: Color::Rgb(29, 32, 33),
            fg: Color::Rgb(235, 219, 178),
            muted: Color::Rgb(146, 131, 116),
            accent: Color::Rgb(131, 165, 152),
            purple: Color::Rgb(211, 134, 155),
            cyan: Color::Rgb(142, 192, 124),
            ok: Color::Rgb(184, 187, 38),
            best: Color::Rgb(184, 187, 38),
            warn: Color::Rgb(250, 189, 47),
            crit: Color::Rgb(251, 73, 52),
            bar_empty: Color::Rgb(80, 73, 69),
        },
        "github-light-high-contrast" => ThemePalette {
            bg: Color::Rgb(255, 255, 255),
            panel_bg: Color::Rgb(246, 248, 250),
            fg: Color::Rgb(1, 4, 9),
            muted: Color::Rgb(75, 83, 93),
            accent: Color::Rgb(5, 80, 174),
            purple: Color::Rgb(102, 57, 186),
            cyan: Color::Rgb(9, 105, 218),
            ok: Color::Rgb(17, 99, 41),
            best: Color::Rgb(17, 99, 41),
            warn: Color::Rgb(122, 76, 0),
            crit: Color::Rgb(164, 14, 38),
            bar_empty: Color::Rgb(208, 215, 222),
        },
        "catppuccin-latte" => ThemePalette {
            bg: Color::Rgb(239, 241, 245),
            panel_bg: Color::Rgb(230, 233, 239),
            fg: Color::Rgb(76, 79, 105),
            muted: Color::Rgb(140, 143, 161),
            accent: Color::Rgb(30, 102, 245),
            purple: Color::Rgb(136, 57, 239),
            cyan: Color::Rgb(4, 165, 229),
            ok: Color::Rgb(23, 146, 153),
            best: Color::Rgb(64, 160, 43),
            warn: Color::Rgb(223, 142, 29),
            crit: Color::Rgb(210, 15, 57),
            bar_empty: Color::Rgb(188, 192, 204),
        },
        _ => ThemePalette {
            // tokyo-night (default)
            bg: Color::Rgb(26, 27, 38),
            panel_bg: Color::Rgb(22, 22, 30),
            fg: Color::Rgb(192, 202, 245),
            muted: Color::Rgb(120, 124, 153),
            accent: Color::Rgb(122, 162, 247),
            purple: Color::Rgb(187, 154, 247),
            cyan: Color::Rgb(125, 207, 255),
            ok: Color::Rgb(115, 218, 202),
            best: Color::Rgb(158, 206, 106),
            warn: Color::Rgb(224, 175, 104),
            crit: Color::Rgb(247, 118, 142),
            bar_empty: Color::Rgb(65, 72, 104),
        },
    }
}


const DIAG_CACHE_CAP: usize = 32;
const SEARCH_QUERY_MAX_CHARS: usize = 48;

pub struct DashboardState {
    pub profiles: Vec<ProfileSpec>,
    pub config: AppConfig,
    pub snapshots: BTreeMap<String, AccountSnapshot>,
    pub is_syncing: bool,
    pub last_sync_epoch: f64,
    pub next_poll_epoch: f64,
    pub toast: Option<ToastMessage>,
    pub expired_triggered: BTreeSet<(String, String, i64)>,
    pub selected_profile_idx: usize,
    pub selected_session_idx: BTreeMap<String, usize>,

    // Local zero-token telemetry state
    pub active_tab: TuiTab,
    pub analytics_window: TimeWindow,
    pub analytics_profile_filter: Option<String>,
    pub sessions_filter: SessionFilter,
    pub sessions_sort: SessionSort,
    pub sessions_selected_idx: usize,
    pub sessions_search_query: String,
    pub sessions_search_active: bool,
    pub rolled_sessions: Vec<RolledUpSession>,
    pub analytics_syncing: bool,
    pub last_analytics_epoch: f64,
    pub next_analytics_epoch: f64,
    pub inspector_diag: Option<(String, SessionDiagnostics)>,
    inspector_diag_profile: String,
    inspector_diag_size: u64,
    inspector_diag_mtime: u64,
    pub diag_cache: BTreeMap<String, (u64, SessionDiagnostics)>,
    diag_cache_meta: BTreeMap<String, (String, u64)>,
    diag_cache_order: VecDeque<String>,
    pub inspector_scroll: u16,
    pub inspector_expanded: bool,

    // Persistent early weekly quota reset state
    pub reset_events: Vec<ResetEvent>,

    // Memoized derived views (recomputed only on data/filter change, never per frame)
    pub cached_recommendations: Vec<BestAccountRecommendation>,
    pub cached_top_profile_ids: BTreeSet<String>,
    pub cached_profile_7d_badges: BTreeMap<String, (String, bool)>,
    pub cached_overview: AnalyticsOverview,
    pub cached_coaching_rules: Vec<CoachingRule>,
    pub cached_audit_indices: Vec<usize>,
    pub cached_live_count: usize,
    pub cached_global_clusters: BTreeMap<String, GlobalClusterInfo>,
    pub cached_early_48h_count: usize,
    pub cached_early_48h_global: Option<GlobalClusterInfo>,
    pub cached_bucket_resets_48h: BTreeMap<BaselineKey, ResetEvent>,
    pub cached_profile_early_48h: BTreeMap<String, Option<GlobalClusterInfo>>,
    pub cached_early_7d_indices: Vec<usize>,
    pub cached_bonus_waves_7d: usize,
    last_reset_cache_min: i64,
}

impl DashboardState {
    pub fn new(profiles: Vec<ProfileSpec>, config: AppConfig, cached: Vec<AccountSnapshot>) -> Self {
        let now = now_epoch_secs();
        let mut snapshots = BTreeMap::new();
        let mut last_sync: f64 = 0.0;
        for snap in cached {
            if snap.fetched_at_epoch > last_sync {
                last_sync = snap.fetched_at_epoch;
            }
            snapshots.insert(snap.profile_id.clone(), snap);
        }
        let cached_overview = compute_overview(&[], TimeWindow::D7);
        let cached_coaching_rules = compute_structured_coaching_rules(&cached_overview);
        let mut state = Self {
            profiles,
            next_poll_epoch: now + config.poll_interval as f64,
            next_analytics_epoch: now,
            config,
            snapshots,
            is_syncing: false,
            last_sync_epoch: last_sync,
            toast: None,
            expired_triggered: BTreeSet::new(),
            selected_profile_idx: 0,
            selected_session_idx: BTreeMap::new(),
            active_tab: TuiTab::Quota,
            analytics_window: TimeWindow::D7,
            analytics_profile_filter: None,
            sessions_filter: SessionFilter::All,
            sessions_sort: SessionSort::Recent,
            sessions_selected_idx: 0,
            sessions_search_query: String::new(),
            sessions_search_active: false,
            rolled_sessions: Vec::new(),
            analytics_syncing: false,
            last_analytics_epoch: 0.0,
            inspector_diag: None,
            inspector_diag_profile: String::new(),
            inspector_diag_size: 0,
            inspector_diag_mtime: 0,
            diag_cache: BTreeMap::new(),
            diag_cache_meta: BTreeMap::new(),
            diag_cache_order: VecDeque::new(),
            inspector_scroll: 0,
            inspector_expanded: false,
            reset_events: Vec::new(),
            cached_recommendations: Vec::new(),
            cached_top_profile_ids: BTreeSet::new(),
            cached_profile_7d_badges: BTreeMap::new(),
            cached_overview,
            cached_coaching_rules,
            cached_audit_indices: Vec::new(),
            cached_live_count: 0,
            cached_global_clusters: BTreeMap::new(),
            cached_early_48h_count: 0,
            cached_early_48h_global: None,
            cached_bucket_resets_48h: BTreeMap::new(),
            cached_profile_early_48h: BTreeMap::new(),
            cached_early_7d_indices: Vec::new(),
            cached_bonus_waves_7d: 0,
            last_reset_cache_min: (now.max(0.0) / 60.0) as i64,
        };
        state.recompute_quota_views();
        state
    }

    pub fn set_info_toast(&mut self, text: impl Into<String>) {
        if self
            .toast
            .as_ref()
            .is_some_and(|t| t.is_alert() && !t.is_expired())
        {
            return;
        }
        self.toast = Some(ToastMessage::info(text));
    }

    pub fn update_reset_events(&mut self, events: Vec<ResetEvent>) {
        self.update_reset_events_at(events, now_epoch_secs());
    }

    pub fn update_reset_events_at(&mut self, events: Vec<ResetEvent>, now_epoch: f64) {
        self.reset_events = events;
        self.recompute_reset_caches(now_epoch);
    }

    /// Recompute memoized reset views if the wall-clock minute has rolled over
    /// so relative ages and 24h/48h badges stay honest in long-running sessions.
    pub fn refresh_reset_caches_if_stale(&mut self, now_epoch: f64) -> bool {
        let now_min = (now_epoch.max(0.0) / 60.0) as i64;
        if now_min != self.last_reset_cache_min {
            self.recompute_reset_caches(now_epoch);
            true
        } else {
            false
        }
    }

    /// Recompute memoized reset caches (correlations, 48h badges/cues, 7d strip & bonus wave count).
    pub fn recompute_reset_caches(&mut self, now_epoch: f64) {
        self.last_reset_cache_min = (now_epoch.max(0.0) / 60.0) as i64;
        self.cached_global_clusters =
            correlate_global_resets(&self.reset_events, self.profiles.len());

        let cutoff_7d = (now_epoch - RESET_STRIP_7D_SECS).max(0.0);
        let mut early_48h_count = 0usize;
        let mut early_48h_global: Option<GlobalClusterInfo> = None;
        let mut profile_early_48h: BTreeMap<String, Option<GlobalClusterInfo>> = BTreeMap::new();
        let mut bucket_early_48h: BTreeMap<BaselineKey, ResetEvent> = BTreeMap::new();
        let mut recent_7d: Vec<usize> = Vec::new();

        for (idx, ev) in self.reset_events.iter().enumerate() {
            let age_secs = now_epoch - ev.detected_at_epoch;
            if ev.detected_at_epoch >= cutoff_7d {
                recent_7d.push(idx);
            }
            if !age_secs.is_finite() || age_secs > RESET_BADGE_48H_SECS {
                continue;
            }
            early_48h_count += 1;
            let cl = self.cached_global_clusters.get(&ev.event_id).copied();
            if let Some(info) = cl {
                early_48h_global = match early_48h_global {
                    Some(cur)
                        if (cur.distinct_profiles, cur.total_profiles)
                            >= (info.distinct_profiles, info.total_profiles) =>
                    {
                        Some(cur)
                    }
                    _ => Some(info),
                };
            }
            profile_early_48h
                .entry(ev.profile_id.clone())
                .and_modify(|existing| {
                    if let Some(info) = cl {
                        let replace = match existing {
                            Some(cur) => {
                                (info.distinct_profiles, info.total_profiles)
                                    > (cur.distinct_profiles, cur.total_profiles)
                            }
                            None => true,
                        };
                        if replace {
                            *existing = Some(info);
                        }
                    }
                })
                .or_insert(cl);
            let key = (
                ev.profile_id.clone(),
                ev.group_name.clone(),
                ev.bucket_id.clone(),
            );
            insert_newest_event(&mut bucket_early_48h, key, ev);
        }

        recent_7d.sort_by(|&a, &b| {
            let ea = &self.reset_events[a];
            let eb = &self.reset_events[b];
            eb.detected_at_epoch
                .total_cmp(&ea.detected_at_epoch)
                .then_with(|| eb.event_id.cmp(&ea.event_id))
        });
        let recent_7d_refs: Vec<&ResetEvent> =
            recent_7d.iter().map(|&i| &self.reset_events[i]).collect();
        self.cached_bonus_waves_7d = count_bonus_waves(&recent_7d_refs);
        self.cached_early_7d_indices = recent_7d;
        self.cached_early_48h_count = early_48h_count;
        self.cached_early_48h_global = early_48h_global;
        self.cached_profile_early_48h = profile_early_48h;
        self.cached_bucket_resets_48h = bucket_early_48h;
    }

    pub fn recompute_quota_views(&mut self) {
        let ordered = self.ordered_snapshots();
        let recs = compute_recommendations(&ordered);
        self.cached_top_profile_ids = recs.iter().map(|r| r.profile_id.clone()).collect();
        self.cached_recommendations = recs;
    }

    pub fn update_quota_snapshots(&mut self, results: Vec<AccountSnapshot>) {
        for snap in results {
            self.snapshots.insert(snap.profile_id.clone(), snap);
        }
        self.recompute_quota_views();
    }

    /// Recompute derived view caches once after analytics data or filter state changes.
    pub fn recompute_derived_views(&mut self, now_epoch: f64) {
        // 1. Per-profile 7d telemetry badges + live session counter
        let cutoff_7d = TimeWindow::D7.cutoff_epoch(now_epoch);
        let live_cutoff = (now_epoch - LIVE_RECENT_WINDOW_SECS).max(0.0);
        let mut acc: BTreeMap<String, (u64, u64, u64, bool, usize)> = BTreeMap::new();
        let mut live_count = 0usize;
        for s in &self.rolled_sessions {
            let is_live = s.is_any_running || s.effective_last_modified_epoch >= live_cutoff;
            if is_live {
                live_count += 1;
            }
            let entry = acc
                .entry(s.root.profile_id.clone())
                .or_insert((0, 0, 0, false, 0));
            if s.is_any_running {
                entry.3 = true;
            }
            if s.effective_last_modified_epoch >= cutoff_7d {
                entry.0 = entry.0.saturating_add(s.combined_input_tokens);
                entry.1 = entry.1.saturating_add(s.combined_cache_read_tokens);
                entry.2 = entry.2.saturating_add(s.combined_output_tokens);
                entry.4 += 1;
            }
        }
        let mut badges = BTreeMap::new();
        for (pid, (in_tok, cread_tok, out_tok, any_running, count)) in acc {
            if count == 0 && !any_running {
                continue;
            }
            let prompt = in_tok.saturating_add(cread_tok);
            let total = prompt.saturating_add(out_tok);
            let cache_pct = if prompt == 0 {
                0.0
            } else {
                (cread_tok as f64 / prompt as f64) * 100.0
            };
            let badge = if any_running {
                format!("LIVE · 7d: {} · {:.0}% cache", format_tokens(total), cache_pct)
            } else {
                format!("7d: {} · {:.0}% cache", format_tokens(total), cache_pct)
            };
            badges.insert(pid, (badge, any_running));
        }
        self.cached_profile_7d_badges = badges;
        self.cached_live_count = live_count;

        // 2. Analytics overview
        let ov_sessions = filter_sessions(
            &self.rolled_sessions,
            self.analytics_window,
            self.analytics_profile_filter.as_deref(),
            None,
            false,
            now_epoch,
        );
        self.cached_overview = compute_overview(&ov_sessions, self.analytics_window);
        self.cached_coaching_rules = compute_structured_coaching_rules(&self.cached_overview);

        // 3. Sorted/filtered Sessions indices (All / Flagged / Live + optional live `/` search)
        let cutoff = self.analytics_window.cutoff_epoch(now_epoch);
        let search_needle = self.sessions_search_query.trim().to_ascii_lowercase();
        let mut audit_idx: Vec<usize> = self
            .rolled_sessions
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                if let Some(ref pf) = self.analytics_profile_filter {
                    if !s.root.profile_id.eq_ignore_ascii_case(pf.trim()) {
                        return false;
                    }
                }
                let pass_filter = match self.sessions_filter {
                    SessionFilter::Live => {
                        s.is_any_running || s.effective_last_modified_epoch >= live_cutoff
                    }
                    SessionFilter::Flagged => {
                        s.effective_last_modified_epoch >= cutoff && s.is_flagged()
                    }
                    SessionFilter::All => s.effective_last_modified_epoch >= cutoff,
                };
                if !pass_filter {
                    return false;
                }
                if search_needle.is_empty() {
                    return true;
                }
                s.root.title.to_ascii_lowercase().contains(&search_needle)
                    || s.root
                        .project_name
                        .to_ascii_lowercase()
                        .contains(&search_needle)
                    || s.root
                        .profile_id
                        .to_ascii_lowercase()
                        .contains(&search_needle)
                    || s.root
                        .conversation_id
                        .to_ascii_lowercase()
                        .starts_with(&search_needle)
            })
            .map(|(i, _)| i)
            .collect();

        match self.sessions_sort {
            SessionSort::Recent => {
                audit_idx.sort_by(|&a, &b| {
                    let sa = &self.rolled_sessions[a];
                    let sb = &self.rolled_sessions[b];
                    let live_cmp = if self.sessions_filter == SessionFilter::Live {
                        sb.is_any_running.cmp(&sa.is_any_running)
                    } else {
                        std::cmp::Ordering::Equal
                    };
                    live_cmp.then_with(|| {
                        sb.effective_last_modified_epoch
                            .total_cmp(&sa.effective_last_modified_epoch)
                    })
                });
            }
            SessionSort::Score => {
                audit_idx.sort_by_key(|&i| {
                    let s = &self.rolled_sessions[i];
                    (
                        s.evaluation.overall_score,
                        std::cmp::Reverse(s.combined_total_tokens),
                    )
                });
            }
            SessionSort::Tokens => {
                audit_idx.sort_by_key(|&i| {
                    std::cmp::Reverse(self.rolled_sessions[i].combined_total_tokens)
                });
            }
        }
        self.cached_audit_indices = audit_idx;
        if !self.cached_audit_indices.is_empty() {
            self.sessions_selected_idx = self
                .sessions_selected_idx
                .min(self.cached_audit_indices.len() - 1);
        } else {
            self.sessions_selected_idx = 0;
        }
    }

    pub fn reset_inspector(&mut self) {
        self.inspector_diag = None;
        self.inspector_diag_profile.clear();
        self.inspector_diag_size = 0;
        self.inspector_diag_mtime = 0;
        self.inspector_scroll = 0;
    }

    pub fn set_tab(&mut self, tab: TuiTab) {
        self.active_tab = tab;
        if tab != TuiTab::Sessions {
            self.inspector_expanded = false;
            self.sessions_search_active = false;
        }
    }

    pub fn next_tab(&mut self) {
        self.set_tab(self.active_tab.next());
    }

    pub fn prev_tab(&mut self) {
        self.set_tab(self.active_tab.prev());
    }

    pub fn cycle_analytics_window(&mut self) {
        self.analytics_window = match self.analytics_window {
            TimeWindow::H24 => TimeWindow::D7,
            TimeWindow::D7 => TimeWindow::D30,
            TimeWindow::D30 => TimeWindow::All,
            TimeWindow::All => TimeWindow::H24,
        };
        let now = now_epoch_secs();
        self.sessions_selected_idx = 0;
        self.reset_inspector();
        self.recompute_derived_views(now);
        self.set_info_toast(format!("Window: {}", self.analytics_window.as_str()));
    }

    pub fn cycle_analytics_profile_filter(&mut self) {
        if self.profiles.is_empty() {
            return;
        }
        self.analytics_profile_filter = match &self.analytics_profile_filter {
            None => Some(self.profiles[0].id.clone()),
            Some(cur) => {
                let idx = self.profiles.iter().position(|p| &p.id == cur);
                match idx {
                    Some(i) if i + 1 < self.profiles.len() => Some(self.profiles[i + 1].id.clone()),
                    _ => None,
                }
            }
        };
        let now = now_epoch_secs();
        self.sessions_selected_idx = 0;
        self.reset_inspector();
        self.recompute_derived_views(now);
        let label = self
            .analytics_profile_filter
            .as_deref()
            .unwrap_or("All Profiles");
        self.set_info_toast(format!("Profile filter: {label}"));
    }

    pub fn cycle_sessions_filter(&mut self) {
        self.sessions_filter = self.sessions_filter.next();
        self.sessions_selected_idx = 0;
        self.reset_inspector();
        self.recompute_derived_views(now_epoch_secs());
        self.set_info_toast(format!("Sessions filter: {}", self.sessions_filter.label()));
    }

    pub fn cycle_sessions_sort(&mut self) {
        self.sessions_sort = match self.sessions_sort {
            SessionSort::Recent => SessionSort::Score,
            SessionSort::Score => SessionSort::Tokens,
            SessionSort::Tokens => SessionSort::Recent,
        };
        self.sessions_selected_idx = 0;
        self.reset_inspector();
        self.recompute_derived_views(now_epoch_secs());
    }

    pub fn selected_audit_session(&self) -> Option<&RolledUpSession> {
        let idx = self.cached_audit_indices.get(self.sessions_selected_idx)?;
        self.rolled_sessions.get(*idx)
    }

    pub fn ensure_selected_diagnostics(&mut self) {
        let Some(sess) = self.selected_audit_session() else {
            self.inspector_diag = None;
            self.inspector_diag_profile.clear();
            self.inspector_diag_size = 0;
            self.inspector_diag_mtime = 0;
            return;
        };
        let mtime = sess.root.transcript_mtime;
        let size = sess.root.transcript_size;
        let same_cid = self
            .inspector_diag
            .as_ref()
            .is_some_and(|(cur_cid, _)| cur_cid == &sess.root.conversation_id);
        if same_cid
            && self.inspector_diag_profile == sess.root.profile_id
            && self.inspector_diag_size == size
            && self.inspector_diag_mtime == mtime
        {
            return;
        }
        let cid = sess.root.conversation_id.clone();
        let profile_id = sess.root.profile_id.clone();
        let meta_matches = match self.diag_cache_meta.get(&cid) {
            Some((cached_prof, cached_size)) => {
                cached_prof == &profile_id && *cached_size == size
            }
            None => true,
        };
        let cache_hit = meta_matches
            && self
                .diag_cache
                .get(&cid)
                .is_some_and(|(cached_mtime, _)| *cached_mtime == mtime);
        if cache_hit {
            self.promote_diag_cache_lru(&cid);
            if let Some((_, cached_diag)) = self.diag_cache.get(&cid) {
                self.inspector_diag = Some((cid, cached_diag.clone()));
            }
            self.inspector_diag_profile = profile_id;
            self.inspector_diag_size = size;
            self.inspector_diag_mtime = mtime;
            if !same_cid {
                self.inspector_scroll = 0;
            }
            return;
        }
        let diag = self
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .map(|p| {
                analyze_session_diagnostics(
                    Path::new(&p.home_dir),
                    &cid,
                    INSPECTOR_MAX_ERRORS,
                    None,
                )
            })
            .unwrap_or_default();
        self.store_diag_cache_with_meta(
            cid.clone(),
            Some((profile_id.clone(), size)),
            mtime,
            diag.clone(),
        );
        self.inspector_diag = Some((cid, diag));
        self.inspector_diag_profile = profile_id;
        self.inspector_diag_size = size;
        self.inspector_diag_mtime = mtime;
        if !same_cid {
            self.inspector_scroll = 0;
        }
    }

    fn promote_diag_cache_lru(&mut self, cid: &str) {
        self.diag_cache_order.retain(|k| k != cid);
        self.diag_cache_order.push_back(cid.to_string());
    }

    fn store_diag_cache_with_meta(
        &mut self,
        cid: String,
        meta: Option<(String, u64)>,
        mtime: u64,
        diag: SessionDiagnostics,
    ) {
        if !self.diag_cache.contains_key(&cid) && self.diag_cache.len() >= DIAG_CACHE_CAP {
            while let Some(oldest) = self.diag_cache_order.pop_front() {
                if self.diag_cache.remove(&oldest).is_some() {
                    self.diag_cache_meta.remove(&oldest);
                    break;
                }
            }
        }
        self.diag_cache_order.retain(|k| k != &cid);
        self.diag_cache_order.push_back(cid.clone());
        match meta {
            Some(m) => {
                self.diag_cache_meta.insert(cid.clone(), m);
            }
            None => {
                self.diag_cache_meta.remove(&cid);
            }
        }
        self.diag_cache.insert(cid, (mtime, diag));
    }

    pub fn store_diag_cache(&mut self, cid: String, mtime: u64, diag: SessionDiagnostics) {
        self.store_diag_cache_with_meta(cid, None, mtime, diag);
    }

    pub fn update_analytics_data(&mut self, sessions: Vec<RolledUpSession>) {
        let now = now_epoch_secs();
        self.rolled_sessions = sessions;
        self.last_analytics_epoch = now;
        self.next_analytics_epoch = now + self.config.analytics_refresh_secs as f64;
        self.recompute_derived_views(now);
    }

    pub fn ordered_snapshots(&self) -> Vec<AccountSnapshot> {
        self.profiles
            .iter()
            .filter_map(|p| self.snapshots.get(&p.id).cloned())
            .collect()
    }

    pub fn select_next_profile(&mut self) {
        if !self.profiles.is_empty() {
            self.selected_profile_idx = (self.selected_profile_idx + 1) % self.profiles.len();
        }
    }

    pub fn select_prev_profile(&mut self) {
        if !self.profiles.is_empty() {
            self.selected_profile_idx = if self.selected_profile_idx == 0 {
                self.profiles.len() - 1
            } else {
                self.selected_profile_idx - 1
            };
        }
    }

    pub fn select_profile_by_number(&mut self, one_based: usize) {
        if one_based >= 1 && one_based <= self.profiles.len() {
            self.selected_profile_idx = one_based - 1;
        }
    }

    fn shift_selected_session(&mut self, forward: bool) {
        let Some(prof) = self.profiles.get(self.selected_profile_idx) else {
            return;
        };
        let Some(snap) = self.snapshots.get(&prof.id) else {
            return;
        };
        let len = snap.recent_sessions.len();
        if len == 0 {
            return;
        }
        let cur = self
            .selected_session_idx
            .get(&prof.id)
            .copied()
            .unwrap_or(0)
            .min(len - 1);
        let next = if forward {
            (cur + 1) % len
        } else if cur == 0 {
            len - 1
        } else {
            cur - 1
        };
        self.selected_session_idx.insert(prof.id.clone(), next);
    }

    pub fn select_next_session(&mut self) {
        self.shift_selected_session(true);
    }

    pub fn select_prev_session(&mut self) {
        self.shift_selected_session(false);
    }

    pub fn selected_session(&self) -> Option<(&ProfileSpec, &SessionSummary)> {
        let prof = self.profiles.get(self.selected_profile_idx)?;
        let snap = self.snapshots.get(&prof.id)?;
        if snap.recent_sessions.is_empty() {
            return None;
        }
        let idx = self
            .selected_session_idx
            .get(&prof.id)
            .copied()
            .unwrap_or(0)
            .min(snap.recent_sessions.len() - 1);
        Some((prof, &snap.recent_sessions[idx]))
    }

    pub fn toggle_filter(&mut self) {
        self.config.filter_mode = if self.config.filter_mode == "all" {
            "5h".to_string()
        } else {
            "all".to_string()
        };
        let label = if self.config.filter_mode == "5h" {
            "5-Hour Limits Only"
        } else {
            "All Limits (5h + Weekly)"
        };
        self.set_info_toast(label);
    }

    pub fn cycle_interval(&mut self) {
        let cur = self.config.poll_interval;
        let idx = POLL_INTERVAL_CHOICES
            .iter()
            .position(|&x| x == cur)
            .unwrap_or(1);
        let next = POLL_INTERVAL_CHOICES[(idx + 1) % POLL_INTERVAL_CHOICES.len()];
        self.config.poll_interval = next;
        self.next_poll_epoch = now_epoch_secs() + next as f64;
        self.set_info_toast(format!("Auto-refresh interval: {}m", next / 60));
    }

    pub fn cycle_theme(&mut self) {
        let cur = self.config.theme.as_str();
        let idx = ALLOWED_THEMES.iter().position(|&t| t == cur).unwrap_or(0);
        let next = ALLOWED_THEMES[(idx + 1) % ALLOWED_THEMES.len()];
        self.config.theme = next.to_string();
        self.set_info_toast(format!("Theme: {next}"));
    }
}

fn color_for_frac(frac: f64, pal: &ThemePalette) -> Color {
    let clamped = safe_fraction(frac);
    if clamped < 0.25 {
        pal.crit
    } else if clamped < 0.60 {
        pal.warn
    } else {
        pal.ok
    }
}

fn color_for_score(score: u8, pal: &ThemePalette) -> Color {
    if score >= 80 {
        pal.best
    } else if score >= 65 {
        pal.warn
    } else {
        pal.crit
    }
}

fn build_bar_spans(frac: f64, width: usize, pal: &ThemePalette) -> Vec<Span<'static>> {
    let clamped = safe_fraction(frac);
    let filled = ((clamped * width as f64).round() as usize).min(width);
    let empty = width.saturating_sub(filled);
    let col = color_for_frac(clamped, pal);
    vec![
        Span::styled(
            "█".repeat(filled),
            Style::default().fg(col).add_modifier(Modifier::BOLD),
        ),
        Span::styled("░".repeat(empty), Style::default().fg(pal.bar_empty)),
    ]
}

fn insert_newest_event(
    map: &mut BTreeMap<BaselineKey, ResetEvent>,
    key: BaselineKey,
    ev: &ResetEvent,
) {
    let replace = match map.get(&key) {
        Some(existing) => {
            (ev.detected_at_epoch, ev.event_id.as_str())
                > (existing.detected_at_epoch, existing.event_id.as_str())
        }
        None => true,
    };
    if replace {
        map.insert(key, ev.clone());
    }
}

fn short_group_toast(group_name: &str) -> &str {
    let lower = group_name.trim().to_ascii_lowercase();
    if lower.contains("argon") {
        "Argon"
    } else if lower.contains("gemini") {
        "Gemini"
    } else if lower.contains("claude") || lower.contains("gpt") {
        "Claude & GPT"
    } else {
        group_name.trim()
    }
}

fn format_pct_change(ev: &ResetEvent) -> String {
    let prev = (safe_fraction(ev.prev_fraction) * 100.0).round() as i32;
    let next = (safe_fraction(ev.new_fraction) * 100.0).round() as i32;
    format!("{prev}%→{next}%")
}

fn format_countdown_no_minutes(bucket: &BucketQuota, now_epoch: f64) -> String {
    let Some(secs) = bucket.seconds_until_reset(now_epoch) else {
        return "—".to_string();
    };
    let total = secs as i64;
    if total <= 0 {
        return "Resetting...".to_string();
    }
    let days = total / 86_400;
    let hours = (total % 86_400) / 3_600;
    let mins = (total % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours:02}h")
    } else if hours > 0 {
        format!("{hours}h {mins:02}m")
    } else if mins > 0 {
        format!("{mins}m")
    } else {
        "<1m".to_string()
    }
}

fn build_reset_burst_alert(
    new_events: &[ResetEvent],
    global_clusters: &BTreeMap<String, GlobalClusterInfo>,
    total_profiles: usize,
) -> Option<ToastMessage> {
    if new_events.is_empty() {
        return None;
    }

    let mut max_global: Option<GlobalClusterInfo> = None;
    for ev in new_events {
        if let Some(&info) = global_clusters.get(&ev.event_id) {
            max_global = match max_global {
                Some(cur)
                    if (cur.distinct_profiles, cur.total_profiles)
                        >= (info.distinct_profiles, info.total_profiles) =>
                {
                    Some(cur)
                }
                _ => Some(info),
            };
        }
    }

    if new_events.len() == 1 {
        let ev = &new_events[0];
        let gshort = short_group_toast(&ev.group_name);
        let chg = format_pct_change(ev);
        if let Some(g) = global_clusters.get(&ev.event_id) {
            let body = format!(
                "{} · {} {} ({}/{} profiles)",
                ev.label, gshort, chg, g.distinct_profiles, g.total_profiles
            );
            let text = truncate_chars(&format!("[ GLOBAL RESET ] {body}"), TOAST_MAX_CHARS);
            return Some(ToastMessage::new(text, ToastKind::ResetGlobal));
        }
        let early_suffix = match ev.prev_reset_epoch {
            Some(rep) if rep > ev.detected_at_epoch => {
                format!(" ({} early)", format_relative_ago(ev.detected_at_epoch, rep))
            }
            _ => String::new(),
        };
        let body = format!("{} · {} {}{}", ev.label, gshort, chg, early_suffix);
        let text = truncate_chars(&format!("[ EARLY RESET ] {body}"), TOAST_MAX_CHARS);
        return Some(ToastMessage::new(text, ToastKind::ResetEarly));
    }

    let count = new_events.len();
    let distinct_profiles: BTreeSet<&str> =
        new_events.iter().map(|e| e.profile_id.as_str()).collect();
    let m = distinct_profiles.len();

    if let Some(g) = max_global {
        let k = g.distinct_profiles;
        let n = g.total_profiles.max(total_profiles).max(k);
        let text = truncate_chars(
            &format!("GLOBAL ({k}/{n}): {count} weekly resets ({m} profiles)"),
            TOAST_MAX_CHARS,
        );
        return Some(ToastMessage::new(text, ToastKind::ResetGlobal));
    }

    let text = if m == 1 {
        let label = &new_events[0].label;
        let mut groups: Vec<&str> = Vec::new();
        for ev in new_events {
            let g = short_group_toast(&ev.group_name);
            if !groups.contains(&g) {
                groups.push(g);
            }
        }
        let with_groups = format!(
            "EARLY: {count} resets on {label} ({})",
            groups.join(", ")
        );
        if with_groups.chars().count() <= TOAST_MAX_CHARS {
            with_groups
        } else {
            truncate_chars(&format!("EARLY: {count} resets on {label}"), TOAST_MAX_CHARS)
        }
    } else {
        truncate_chars(
            &format!("EARLY: {count} resets across {m} profiles"),
            TOAST_MAX_CHARS,
        )
    };
    Some(ToastMessage::new(text, ToastKind::ResetEarly))
}

fn spans_width(spans: &[Span<'_>]) -> usize {
    spans.iter().map(|s| s.content.chars().count()).sum()
}

fn build_toast_spans(toast: &ToastMessage, pal: &ThemePalette) -> Vec<Span<'static>> {
    match toast.kind {
        ToastKind::ResetGlobal => {
            if let Some(rest) = toast.text.strip_prefix("[ GLOBAL RESET ]") {
                let body = rest.trim_start();
                vec![
                    Span::styled(
                        " GLOBAL RESET ",
                        Style::default()
                            .fg(pal.bg)
                            .bg(pal.accent)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(" {body}"),
                        Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
                    ),
                ]
            } else if let Some((prefix, rest)) = toast.text.split_once(':') {
                let body = rest.trim_start();
                vec![
                    Span::styled(
                        format!(" {} ", prefix.trim()),
                        Style::default()
                            .fg(pal.bg)
                            .bg(pal.accent)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(" {body}"),
                        Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
                    ),
                ]
            } else {
                vec![Span::styled(
                    toast.text.clone(),
                    Style::default()
                        .fg(pal.bg)
                        .bg(pal.accent)
                        .add_modifier(Modifier::BOLD),
                )]
            }
        }
        ToastKind::ResetEarly => {
            if let Some(rest) = toast.text.strip_prefix("[ EARLY RESET ]") {
                let body = rest.trim_start();
                vec![
                    Span::styled(
                        " EARLY RESET ",
                        Style::default()
                            .fg(pal.bg)
                            .bg(pal.purple)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(" {body}"),
                        Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
                    ),
                ]
            } else if let Some(rest) = toast.text.strip_prefix("EARLY:") {
                let body = rest.trim_start();
                vec![
                    Span::styled(
                        " EARLY ",
                        Style::default()
                            .fg(pal.bg)
                            .bg(pal.purple)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(" {body}"),
                        Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
                    ),
                ]
            } else {
                vec![Span::styled(
                    toast.text.clone(),
                    Style::default()
                        .fg(pal.bg)
                        .bg(pal.purple)
                        .add_modifier(Modifier::BOLD),
                )]
            }
        }
        ToastKind::Info => vec![Span::styled(
            toast.text.clone(),
            Style::default().fg(pal.best).add_modifier(Modifier::BOLD),
        )],
    }
}

fn build_reset_line(
    bucket: &BucketQuota,
    now_epoch: f64,
    now_local: DateTime<Local>,
    inner_w: usize,
    early_ev: Option<&ResetEvent>,
    is_global: bool,
    pal: &ThemePalette,
) -> Line<'static> {
    if bucket.window == "5h" && bucket.is_full() {
        return Line::from(vec![
            Span::raw("    "),
            Span::styled("Ready (5h)", Style::default().fg(pal.best)),
        ]);
    }

    let raw_cd = bucket.format_countdown(now_epoch, false);
    let cd = if raw_cd == "Resetting..." && inner_w < 34 {
        "Due".to_string()
    } else {
        raw_cd
    };
    let raw_cd_short = format_countdown_no_minutes(bucket, now_epoch);
    let cd_short = if raw_cd_short == "Resetting..." && inner_w < 34 {
        "Due".to_string()
    } else {
        raw_cd_short
    };
    let local = format_local_epoch(bucket.reset_epoch, now_local);
    let local_part = if local.is_empty() {
        String::new()
    } else {
        format!(" ({local})")
    };

    if let Some(ev) = early_ev {
        let ago = format_relative_ago(ev.detected_at_epoch, now_epoch);
        let raw_delta = format_delta_pct(ev.prev_fraction, ev.new_fraction);
        let delta_str = if raw_delta.starts_with('+') {
            raw_delta
        } else {
            String::new()
        };
        let (title_tag, upper_tag, short_tag, col) = if is_global {
            ("Global", "GLOBAL", "G", pal.accent)
        } else {
            ("Early", "EARLY", "E", pal.purple)
        };
        let rich_cue = if delta_str.is_empty() {
            format!(" · {title_tag} {ago} ago")
        } else {
            format!(" · {title_tag} {delta_str} {ago} ago")
        };
        let compact_delta_cue = if delta_str.is_empty() {
            format!(" · {upper_tag} {ago}")
        } else {
            format!(" · {short_tag}:{delta_str} {ago}")
        };
        let med_cue = format!(" · {upper_tag} {ago}");
        let tiny_cue = format!(" · {short_tag}:{ago}");

        let (base_text, show_local, cue) = if inner_w >= 58 {
            let full_len =
                11 + cd.chars().count() + local_part.chars().count() + rich_cue.chars().count();
            if full_len <= inner_w {
                (format!("Reset: {cd}"), !local_part.is_empty(), rich_cue)
            } else if 11 + cd.chars().count() + rich_cue.chars().count() <= inner_w {
                (format!("Reset: {cd}"), false, rich_cue)
            } else {
                (format!("Reset: {cd}"), false, compact_delta_cue)
            }
        } else if inner_w >= 34 {
            if 11 + cd.chars().count() + compact_delta_cue.chars().count() <= inner_w {
                (format!("Reset: {cd}"), false, compact_delta_cue)
            } else if 11 + cd.chars().count() + med_cue.chars().count() <= inner_w {
                (format!("Reset: {cd}"), false, med_cue)
            } else {
                (format!("Reset: {cd}"), false, tiny_cue)
            }
        } else if 11 + cd.chars().count() + tiny_cue.chars().count() <= inner_w {
            (format!("Reset: {cd}"), false, tiny_cue)
        } else if 11 + cd_short.chars().count() + tiny_cue.chars().count() <= inner_w {
            (format!("Reset: {cd_short}"), false, tiny_cue)
        } else {
            (
                format!("Reset: {cd_short}"),
                false,
                truncate_chars(&tiny_cue, inner_w.saturating_sub(11 + cd_short.chars().count())),
            )
        };

        let mut spans = vec![
            Span::raw("    "),
            Span::styled(base_text, Style::default().fg(pal.cyan)),
        ];
        if show_local {
            spans.push(Span::styled(local_part, Style::default().fg(pal.muted)));
        }
        if !cue.is_empty() {
            spans.push(Span::styled(
                cue,
                Style::default().fg(col).add_modifier(Modifier::BOLD),
            ));
        }
        return Line::from(spans);
    }

    let mut spans = vec![
        Span::raw("    "),
        Span::styled(format!("Reset: {cd}"), Style::default().fg(pal.cyan)),
    ];
    if !local_part.is_empty()
        && inner_w >= 36
        && 11 + cd.chars().count() + local_part.chars().count() <= inner_w
    {
        spans.push(Span::styled(local_part, Style::default().fg(pal.muted)));
    }
    Line::from(spans)
}

#[allow(clippy::too_many_arguments)]
fn render_account_card(
    frame: &mut Frame,
    area: Rect,
    idx: usize,
    prof: &ProfileSpec,
    snap_opt: Option<&AccountSnapshot>,
    telemetry_badge: Option<&(String, bool)>,
    early_48h_badge: Option<&Option<GlobalClusterInfo>>,
    global_clusters: &BTreeMap<String, GlobalClusterInfo>,
    bucket_resets_48h: &BTreeMap<BaselineKey, ResetEvent>,
    now_epoch: f64,
    now_local: DateTime<Local>,
    only_5h: bool,
    is_best: bool,
    is_syncing: bool,
    is_focused: bool,
    selected_session_idx: usize,
    pal: &ThemePalette,
) {
    let sync_mark = if is_syncing { " [SYNC]" } else { "" };
    let focus_prefix = if is_focused { "▸ " } else { "" };

    let Some(snap) = snap_opt else {
        let border_col = if is_focused { pal.cyan } else { pal.muted };
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(border_col))
            .style(Style::default().bg(pal.panel_bg).fg(pal.fg))
            .title(Span::styled(
                format!(" {focus_prefix}[{idx}] {} · Loading... ", prof.label),
                Style::default()
                    .fg(if is_focused { pal.cyan } else { pal.fg })
                    .add_modifier(Modifier::BOLD),
            ));
        let p = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "  Querying quota data...",
                Style::default().fg(pal.muted),
            )),
        ])
        .block(block);
        frame.render_widget(p, area);
        return;
    };

    let state = snap.health_state();
    let (badge, base_border_color) = if !snap.ok {
        ("ERR", pal.crit)
    } else if is_best && state == "ok" {
        ("BEST", pal.best)
    } else if state == "crit" {
        ("LOW", pal.crit)
    } else if state == "warn" {
        ("WARN", pal.warn)
    } else {
        ("OK", pal.accent)
    };
    let border_color = if is_focused {
        pal.cyan
    } else {
        base_border_color
    };

    let effective_sync_mark = if early_48h_badge.is_some() && area.width < 48 {
        ""
    } else {
        sync_mark
    };
    let badge_part = format!("{badge}{effective_sync_mark} ");
    let early_pill = early_48h_badge.map(|maybe_global| {
        if maybe_global.is_some() {
            (" GLOBAL ", pal.accent)
        } else {
            (" EARLY ", pal.purple)
        }
    });
    let early_reserved = early_pill.map_or(0, |(txt, _)| txt.chars().count() + 1);
    let prefix_str = format!(" {focus_prefix}[{idx}] ");
    let sep_str = " · ";
    let usable_title_w = area.width.saturating_sub(2) as usize;
    let fixed_w = prefix_str.chars().count()
        + sep_str.chars().count()
        + badge_part.chars().count()
        + early_reserved;
    let label_budget = usable_title_w.saturating_sub(fixed_w);
    let shown_label = truncate_chars(&snap.label, label_budget);

    let mut title_spans = vec![
        Span::styled(
            format!("{prefix_str}{shown_label}{sep_str}"),
            Style::default()
                .fg(if is_focused { pal.cyan } else { pal.fg })
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            badge_part,
            Style::default()
                .fg(base_border_color)
                .add_modifier(Modifier::BOLD),
        ),
    ];
    if let Some((pill_txt, pill_bg)) = early_pill {
        title_spans.push(Span::styled(
            pill_txt,
            Style::default()
                .fg(pal.bg)
                .bg(pill_bg)
                .add_modifier(Modifier::BOLD),
        ));
        title_spans.push(Span::raw(" "));
    }
    let title_line = Line::from(title_spans);

    let mut block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(pal.panel_bg).fg(pal.fg))
        .title(title_line)
        .title_bottom(
            Line::from(Span::styled(
                format!(" cmd: {} ", snap.command_hint),
                Style::default().fg(pal.muted),
            ))
            .alignment(Alignment::Right),
        );

    if let Some((t_badge, is_live)) = telemetry_badge {
        let badge_col = if *is_live { pal.best } else { pal.cyan };
        block = block.title_bottom(
            Line::from(Span::styled(
                format!(" {t_badge} "),
                Style::default().fg(badge_col),
            ))
            .alignment(Alignment::Left),
        );
    }

    if !snap.ok {
        let err_msg = if snap.error.is_empty() {
            "Not logged in or connection error."
        } else {
            &snap.error
        };
        let lines = vec![
            Line::from(Span::styled(
                " [ERROR] Failed to fetch quota data:",
                Style::default().fg(pal.crit).add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                format!(" {err_msg}"),
                Style::default().fg(pal.fg),
            )),
            Line::from(""),
            Line::from(Span::styled(
                format!(" Run `{}` in terminal to diagnose.", snap.command_hint),
                Style::default().fg(pal.muted),
            )),
        ];
        let p = Paragraph::new(lines).block(block).wrap(Wrap { trim: false });
        frame.render_widget(p, area);
        return;
    }

    let inner_width = area.width.saturating_sub(2) as usize;
    let name_width = if area.width >= 42 { 16 } else { 13 };
    let bar_width = if area.width >= 44 { 10 } else { 8 };
    let mut lines: Vec<Line<'static>> = Vec::with_capacity(24);

    let mut has_5h = false;
    for g in &snap.groups {
        let g_short = if g.buckets.iter().any(|b| b.window == "5h") {
            g.short_name()
        } else {
            continue;
        };
        for b in g.buckets.iter().filter(|b| b.window == "5h") {
            if !has_5h {
                has_5h = true;
                lines.push(Line::from(Span::styled(
                    " 5-HOUR LIMIT",
                    Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
                )));
            }
            let mut row_spans = vec![Span::styled(
                format!("  {} ", pad_right(&g_short, name_width)),
                Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
            )];
            row_spans.extend(build_bar_spans(b.remaining_fraction, bar_width, pal));
            let pct_col = color_for_frac(b.remaining_fraction, pal);
            row_spans.push(Span::styled(
                format!(" {:3}%", b.remaining_pct()),
                Style::default().fg(pct_col).add_modifier(Modifier::BOLD),
            ));
            lines.push(Line::from(row_spans));
            lines.push(build_reset_line(
                b,
                now_epoch,
                now_local,
                inner_width,
                None,
                false,
                pal,
            ));
        }
    }

    if !only_5h {
        let mut has_wk = false;
        for g in &snap.groups {
            let g_short = if g.buckets.iter().any(|b| b.window != "5h") {
                g.short_name()
            } else {
                continue;
            };
            for b in g.buckets.iter().filter(|b| b.window != "5h") {
                if !has_wk {
                    has_wk = true;
                    if has_5h {
                        lines.push(Line::from(""));
                    }
                    lines.push(Line::from(Span::styled(
                        " WEEKLY LIMIT",
                        Style::default().fg(pal.purple).add_modifier(Modifier::BOLD),
                    )));
                }
                let mut row_spans = vec![Span::styled(
                    format!("  {} ", pad_right(&g_short, name_width)),
                    Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
                )];
                row_spans.extend(build_bar_spans(b.remaining_fraction, bar_width, pal));
                let pct_col = color_for_frac(b.remaining_fraction, pal);
                row_spans.push(Span::styled(
                    format!(" {:3}%", b.remaining_pct()),
                    Style::default().fg(pct_col).add_modifier(Modifier::BOLD),
                ));
                lines.push(Line::from(row_spans));
                let early_ev = if bucket_resets_48h.is_empty() {
                    None
                } else {
                    bucket_resets_48h
                        .iter()
                        .find(|((pid, gn, bid), _)| {
                            pid == &snap.profile_id && gn == &g.name && bid == &b.id
                        })
                        .map(|(_, ev)| ev)
                };
                let is_global =
                    early_ev.is_some_and(|ev| global_clusters.contains_key(&ev.event_id));
                lines.push(build_reset_line(
                    b,
                    now_epoch,
                    now_local,
                    inner_width,
                    early_ev,
                    is_global,
                    pal,
                ));
            }
        }
    }

    // Quota-First Layout Invariant: only render RECENT SESSIONS in remaining vertical space
    let inner_height = area.height.saturating_sub(2) as usize;
    let remaining_lines = inner_height.saturating_sub(lines.len());

    if remaining_lines >= 3 {
        lines.push(Line::from(""));
        let mut hdr_spans = vec![
            Span::styled(
                " RECENT SESSIONS",
                Style::default().fg(pal.cyan).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" ({})", snap.recent_sessions.len()),
                Style::default().fg(pal.muted),
            ),
        ];
        if is_focused && !snap.recent_sessions.is_empty() && inner_width >= 36 {
            hdr_spans.push(Span::styled(
                " · Enter:Open c:Copy",
                Style::default().fg(pal.muted),
            ));
        }
        lines.push(Line::from(hdr_spans));

        let avail_rows = remaining_lines.saturating_sub(2);
        if snap.recent_sessions.is_empty() {
            lines.push(Line::from(Span::styled(
                "  No recent sessions",
                Style::default().fg(pal.muted),
            )));
        } else {
            let lines_per_item = if avail_rows >= 6 { 2 } else { 1 };
            let max_visible = (avail_rows / lines_per_item).max(1);
            let clamped_sel =
                selected_session_idx.min(snap.recent_sessions.len().saturating_sub(1));
            let start_item = if clamped_sel >= max_visible {
                clamped_sel + 1 - max_visible
            } else {
                0
            };

            for (s_idx, sess) in snap
                .recent_sessions
                .iter()
                .enumerate()
                .skip(start_item)
                .take(max_visible)
            {
                let is_sel = is_focused && s_idx == clamped_sel;
                let age = sess.format_relative_age(now_epoch);
                let prefix = if is_sel { " ▸ " } else { "   " };
                let age_suffix = format!(" {age}");
                let max_title_chars = inner_width
                    .saturating_sub(3 + age_suffix.chars().count() + 1)
                    .max(4);
                let title_trunc = truncate_chars(&sess.title, max_title_chars);

                let title_style = if is_sel {
                    Style::default()
                        .fg(pal.bg)
                        .bg(pal.cyan)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(pal.fg)
                };
                let prefix_style = if is_sel {
                    Style::default().fg(pal.cyan).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(pal.muted)
                };

                lines.push(Line::from(vec![
                    Span::styled(prefix, prefix_style),
                    Span::styled(title_trunc, title_style),
                    Span::styled(age_suffix, Style::default().fg(pal.muted)),
                ]));

                if lines_per_item == 2 {
                    let meta_raw = format!(
                        "     {} · {}st · {}",
                        sess.display_workspace(None),
                        sess.step_count,
                        sess.short_id()
                    );
                    let meta_trunc = truncate_chars(&meta_raw, inner_width.max(4));
                    let meta_style = if is_sel {
                        Style::default().fg(pal.cyan)
                    } else {
                        Style::default().fg(pal.muted)
                    };
                    lines.push(Line::from(Span::styled(meta_trunc, meta_style)));
                }
            }
        }
    }

    let p = Paragraph::new(lines).block(block);
    frame.render_widget(p, area);
}

fn render_early_resets_strip(
    frame: &mut Frame,
    area: Rect,
    state: &DashboardState,
    shown: usize,
    now_epoch: f64,
    now_local: DateTime<Local>,
    pal: &ThemePalette,
) {
    let total = state.cached_early_7d_indices.len();
    let waves = state.cached_bonus_waves_7d;
    let strip_title = if waves == total || area.width < 60 {
        format!(" EARLY RESETS (7d: {waves} bonus) ")
    } else if total > shown {
        format!(" EARLY RESETS (7d: {waves} bonus · {shown}/{total} events) ")
    } else {
        format!(" EARLY RESETS (7d: {waves} bonus · {total} events) ")
    };
    let has_global = state
        .cached_early_7d_indices
        .iter()
        .take(shown)
        .any(|&idx| {
            state
                .cached_global_clusters
                .contains_key(&state.reset_events[idx].event_id)
        });
    let border_col = if has_global { pal.accent } else { pal.purple };
    let block = card_block(
        Span::styled(
            strip_title,
            Style::default().fg(border_col).add_modifier(Modifier::BOLD),
        ),
        border_col,
        pal,
    );

    let inner_w = area.width.saturating_sub(2) as usize;
    let mut lines: Vec<Line<'static>> = Vec::with_capacity(shown);
    for &idx in state.cached_early_7d_indices.iter().take(shown) {
        let ev = &state.reset_events[idx];
        let ago = format!("{} ago", format_relative_ago(ev.detected_at_epoch, now_epoch));
        let (tag_raw, tag_col) = match state.cached_global_clusters.get(&ev.event_id) {
            Some(g) => (
                format!("[GLOBAL {}/{}]", g.distinct_profiles, g.total_profiles),
                pal.accent,
            ),
            None => ("[EARLY]".to_string(), pal.purple),
        };
        let prof_grp = format!(
            "{} · {}",
            truncate_chars(&ev.profile_id, 10),
            short_group_toast(&ev.group_name)
        );
        let chg = format_pct_change(ev);
        let delta = format!("({})", format_delta_pct(ev.prev_fraction, ev.new_fraction));
        let when = format_strip_when(ev.prev_fetched_at_epoch, ev.detected_at_epoch, now_local);
        let plain = format!("  {ago:<7} {tag_raw}  {prof_grp}  {chg} {delta}  {when}");
        if plain.chars().count() <= inner_w {
            lines.push(Line::from(vec![
                Span::styled(format!("  {ago:<7} "), Style::default().fg(pal.muted)),
                Span::styled(
                    tag_raw,
                    Style::default().fg(tag_col).add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("  {prof_grp}  "), Style::default().fg(pal.fg)),
                Span::styled(
                    format!("{chg} {delta}"),
                    Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("  {when}"), Style::default().fg(pal.muted)),
            ]));
        } else {
            lines.push(Line::from(Span::styled(
                truncate_chars(&plain, inner_w),
                Style::default().fg(pal.fg),
            )));
        }
    }

    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_quota_tab(
    frame: &mut Frame,
    area: Rect,
    state: &DashboardState,
    now_epoch: f64,
    now_local: DateTime<Local>,
    pal: &ThemePalette,
) {
    let total_7d = state.cached_early_7d_indices.len();
    let shown_7d = if total_7d > 0 && area.height >= 24 {
        total_7d.min(RESET_STRIP_MAX_ROWS)
    } else {
        0
    };
    let constraints = if shown_7d > 0 {
        vec![
            Constraint::Length(3),
            Constraint::Min(6),
            Constraint::Length((shown_7d as u16 + 2).min(5)),
        ]
    } else {
        vec![Constraint::Length(3), Constraint::Min(6)]
    };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    let recs = &state.cached_recommendations;
    let top_ids = &state.cached_top_profile_ids;

    let interval_min = state.config.poll_interval / 60;
    let rem_poll = (state.next_poll_epoch - now_epoch).max(0.0) as u64;
    let pm = rem_poll / 60;
    let ps = rem_poll % 60;
    let filter_label = if state.config.filter_mode == "5h" {
        "5h Only"
    } else {
        "All (5h + Weekly)"
    };
    let short_filter = if state.config.filter_mode == "5h" {
        "5h"
    } else {
        "All"
    };
    let updated_str = format_epoch_hms(state.last_sync_epoch);
    let waves_7d = state.cached_bonus_waves_7d;
    let badge_col = if state.cached_early_48h_global.is_some() {
        pal.accent
    } else {
        pal.purple
    };
    let badge_opt = if state.cached_early_48h_count > 0 || waves_7d > 0 {
        let txt = if area.width < 100 {
            if state.cached_early_48h_count > 0 && waves_7d > 0 {
                format!(
                    " │ EARLY:{} · 7d:{}x",
                    state.cached_early_48h_count, waves_7d
                )
            } else if state.cached_early_48h_count > 0 {
                format!(" │ EARLY:{}", state.cached_early_48h_count)
            } else {
                format!(" │ 7d:{}x", waves_7d)
            }
        } else {
            let mut parts = Vec::new();
            if let Some(g) = state.cached_early_48h_global {
                parts.push(format!(
                    "GLOBAL: {}/{} (48h)",
                    g.distinct_profiles, g.total_profiles
                ));
            } else if state.cached_early_48h_count > 0 {
                parts.push(format!("EARLY: {} (48h)", state.cached_early_48h_count));
            }
            if waves_7d > 0 {
                parts.push(format!("BONUS 7d: {waves_7d}x"));
            }
            format!("  │  {}", parts.join("  │  "))
        };
        Some((txt, badge_col))
    } else {
        None
    };

    let usable_banner_w = area.width.saturating_sub(2) as usize;
    let badge_w = badge_opt
        .as_ref()
        .map_or(0, |(txt, _)| txt.chars().count());
    let full_prefix = " AGY MULTI-ACCOUNT QUOTA  │  ";
    let compact_prefix = " AGY QUOTA │ ";
    let full_status = if state.is_syncing {
        format!("Syncing {} accounts...", state.profiles.len())
    } else {
        format!(
            "Interval: {interval_min}m ({pm:02}:{ps:02}) · Filter: {filter_label} · Updated: {updated_str}"
        )
    };
    let compact_status = if state.is_syncing {
        format!("Syncing {}...", state.profiles.len())
    } else {
        format!("{interval_min}m ({pm:02}:{ps:02}) · {short_filter} · {updated_str}")
    };

    let (banner_prefix, sync_status) = if area.width >= 128
        && full_prefix.chars().count() + full_status.chars().count() + badge_w < usable_banner_w
    {
        (full_prefix, full_status)
    } else if full_prefix.chars().count() + compact_status.chars().count() + badge_w
        < usable_banner_w
    {
        (full_prefix, compact_status)
    } else {
        let status_budget =
            usable_banner_w.saturating_sub(compact_prefix.chars().count() + badge_w + 1);
        (compact_prefix, truncate_chars(&compact_status, status_budget))
    };

    let mut banner_title_spans = vec![Span::styled(
        format!("{banner_prefix}{sync_status}"),
        Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
    )];
    if let Some((badge_text, badge_col)) = badge_opt {
        banner_title_spans.push(Span::styled(
            badge_text,
            Style::default().fg(badge_col).add_modifier(Modifier::BOLD),
        ));
    }
    banner_title_spans.push(Span::raw(" "));
    let banner_block = card_block(Line::from(banner_title_spans), pal.accent, pal);

    let mut rec_spans = vec![Span::styled(
        " BEST ACCOUNT  >  ",
        Style::default().fg(pal.warn).add_modifier(Modifier::BOLD),
    )];
    if recs.is_empty() {
        rec_spans.push(Span::styled(
            "Analyzing quota data...",
            Style::default().fg(pal.muted),
        ));
    } else {
        for (idx, rec) in recs.iter().enumerate() {
            if idx > 0 {
                rec_spans.push(Span::styled("   │   ", Style::default().fg(pal.muted)));
            }
            rec_spans.push(Span::styled(
                format!("{}: ", rec.family),
                Style::default().fg(pal.fg),
            ));
            rec_spans.push(Span::styled(
                rec.command_hint.clone(),
                Style::default().fg(pal.ok).add_modifier(Modifier::BOLD),
            ));
            rec_spans.push(Span::styled(
                format!(" ({})", rec.reason),
                Style::default().fg(pal.muted),
            ));
        }
    }
    frame.render_widget(
        Paragraph::new(Line::from(rec_spans)).block(banner_block),
        chunks[0],
    );

    let cards_area = chunks[1];
    let num_profiles = state.profiles.len().max(1);
    let cols = if cards_area.width >= 122 && num_profiles >= 3 {
        3
    } else if cards_area.width >= 82 && num_profiles >= 2 {
        2
    } else {
        1
    };

    let rows = num_profiles.div_ceil(cols);
    let row_constraints: Vec<Constraint> = (0..rows)
        .map(|_| Constraint::Ratio(1, rows as u32))
        .collect();
    let row_rects = Layout::default()
        .direction(Direction::Vertical)
        .constraints(row_constraints)
        .split(cards_area);

    let only_5h = state.config.filter_mode == "5h";
    let focused_idx = state
        .selected_profile_idx
        .min(state.profiles.len().saturating_sub(1));
    for r in 0..rows {
        let start_idx = r * cols;
        let end_idx = (start_idx + cols).min(state.profiles.len());
        let slice = &state.profiles[start_idx..end_idx];
        let col_constraints: Vec<Constraint> = (0..cols)
            .map(|_| Constraint::Ratio(1, cols as u32))
            .collect();
        let col_rects = Layout::default()
            .direction(Direction::Horizontal)
            .constraints(col_constraints)
            .split(row_rects[r]);

        for (c_idx, prof) in slice.iter().enumerate() {
            let flat_idx = start_idx + c_idx;
            let snap_opt = state.snapshots.get(&prof.id);
            let t_badge = state.cached_profile_7d_badges.get(&prof.id);
            let early_48h_badge = state.cached_profile_early_48h.get(&prof.id);
            let is_best = top_ids.contains(&prof.id);
            let is_focused = flat_idx == focused_idx;
            let sel_sess_idx = state
                .selected_session_idx
                .get(&prof.id)
                .copied()
                .unwrap_or(0);
            render_account_card(
                frame,
                col_rects[c_idx],
                flat_idx + 1,
                prof,
                snap_opt,
                t_badge,
                early_48h_badge,
                &state.cached_global_clusters,
                &state.cached_bucket_resets_48h,
                now_epoch,
                now_local,
                only_5h,
                is_best,
                state.is_syncing,
                is_focused,
                sel_sess_idx,
                pal,
            );
        }
    }

    if shown_7d > 0 {
        render_early_resets_strip(frame, chunks[2], state, shown_7d, now_epoch, now_local, pal);
    }
}

fn build_segmented_token_spans(
    in_tok: u64,
    cache_tok: u64,
    out_tok: u64,
    width: usize,
    pal: &ThemePalette,
) -> Vec<Span<'static>> {
    let total = in_tok.saturating_add(cache_tok).saturating_add(out_tok);
    if total == 0 || width == 0 {
        return vec![Span::styled(
            "╌".repeat(width),
            Style::default().fg(pal.bar_empty),
        )];
    }
    let w = width as f64;
    let in_w = ((in_tok as f64 / total as f64) * w).round() as usize;
    let out_w = ((out_tok as f64 / total as f64) * w).round() as usize;
    let c_w = width.saturating_sub(in_w.saturating_add(out_w));
    let mut spans = Vec::with_capacity(3);
    if in_w > 0 {
        spans.push(Span::styled("━".repeat(in_w), Style::default().fg(pal.warn)));
    }
    if c_w > 0 {
        spans.push(Span::styled("━".repeat(c_w), Style::default().fg(pal.ok)));
    }
    if out_w > 0 {
        spans.push(Span::styled("━".repeat(out_w), Style::default().fg(pal.purple)));
    }
    spans
}

fn build_ratio_bar_spans(
    value: u64,
    max_val: u64,
    width: usize,
    color: Color,
    pal: &ThemePalette,
) -> Vec<Span<'static>> {
    let frac = if max_val == 0 {
        0.0
    } else {
        (value as f64 / max_val as f64).clamp(0.0, 1.0)
    };
    let filled = if value > 0 {
        ((frac * width as f64).round() as usize).max(1).min(width)
    } else {
        0
    };
    let empty = width.saturating_sub(filled);
    vec![
        Span::styled("━".repeat(filled), Style::default().fg(color)),
        Span::styled("╌".repeat(empty), Style::default().fg(pal.bar_empty)),
    ]
}

fn build_sparkline_spans(
    values: &[u64],
    max_val: u64,
    width: usize,
    invert_good: bool,
    use_min: bool,
    pal: &ThemePalette,
) -> Vec<Span<'static>> {
    const GLYPH_STRS: [&str; 8] = ["▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"];
    build_sparkline_chars_mode(values, max_val, width, use_min)
        .into_iter()
        .map(|(ch, frac)| {
            let col = if invert_good {
                if frac >= 0.75 {
                    pal.best
                } else if frac >= 0.45 {
                    pal.warn
                } else {
                    pal.crit
                }
            } else if frac >= 0.72 {
                pal.crit
            } else if frac >= 0.48 {
                pal.warn
            } else {
                pal.best
            };
            let glyph = match ch {
                '▁' => GLYPH_STRS[0],
                '▂' => GLYPH_STRS[1],
                '▃' => GLYPH_STRS[2],
                '▄' => GLYPH_STRS[3],
                '▅' => GLYPH_STRS[4],
                '▆' => GLYPH_STRS[5],
                '▇' => GLYPH_STRS[6],
                _ => GLYPH_STRS[7],
            };
            Span::styled(glyph, Style::default().fg(col))
        })
        .collect()
}

fn build_stacked_waste_spans(
    bloat: u64,
    cache: u64,
    err: u64,
    width: usize,
    pal: &ThemePalette,
) -> Vec<Span<'static>> {
    let total = bloat.saturating_add(cache).saturating_add(err);
    if total == 0 || width == 0 {
        return vec![Span::styled(
            "╌".repeat(width),
            Style::default().fg(pal.bar_empty),
        )];
    }
    let bloat_n = if bloat > 0 {
        (((bloat as f64 / total as f64) * width as f64).round() as usize)
            .max(1)
            .min(width)
    } else {
        0
    };
    let rem1 = width.saturating_sub(bloat_n);
    let cache_n = if cache > 0 {
        (((cache as f64 / total as f64) * width as f64).round() as usize)
            .max(1)
            .min(rem1)
    } else {
        0
    };
    let rem2 = rem1.saturating_sub(cache_n);
    let err_n = if err > 0 { rem2 } else { 0 };
    let empty_n = width.saturating_sub(bloat_n + cache_n + err_n);

    let mut spans = Vec::with_capacity(4);
    if bloat_n > 0 {
        spans.push(Span::styled("━".repeat(bloat_n), Style::default().fg(pal.crit)));
    }
    if cache_n > 0 {
        spans.push(Span::styled("━".repeat(cache_n), Style::default().fg(pal.warn)));
    }
    if err_n > 0 {
        spans.push(Span::styled("━".repeat(err_n), Style::default().fg(pal.purple)));
    }
    if empty_n > 0 {
        spans.push(Span::styled(
            "╌".repeat(empty_n),
            Style::default().fg(pal.bar_empty),
        ));
    }
    spans
}

fn format_share_pct(part: u64, total: u64) -> String {
    if part == 0 || total == 0 {
        return "0%".to_string();
    }
    let pct = (part as f64 / total as f64) * 100.0;
    if pct < 1.0 {
        "<1%".to_string()
    } else {
        format!("{pct:.0}%")
    }
}

fn color_for_cache_pct(pct: f64, pal: &ThemePalette) -> Color {
    if pct >= 90.0 {
        pal.best
    } else if pct >= 75.0 {
        pal.warn
    } else {
        pal.crit
    }
}

fn build_waste_legend_line(
    bloat: u64,
    cache: u64,
    err: u64,
    indent: &str,
    pal: &ThemePalette,
) -> Line<'static> {
    let total = bloat.saturating_add(cache).saturating_add(err).max(1);
    let mut spans = vec![Span::raw(indent.to_string())];
    let mut first = true;
    for (lbl, tok, col) in [
        (">200K", bloat, pal.crit),
        ("Cache", cache, pal.warn),
        ("Errors", err, pal.purple),
    ] {
        if tok == 0 {
            continue;
        }
        if !first {
            spans.push(Span::raw("  "));
        }
        first = false;
        spans.push(Span::styled("■ ", Style::default().fg(col)));
        spans.push(Span::styled(
            format!("{lbl} {} ({})", format_tokens(tok), format_share_pct(tok, total)),
            Style::default().fg(pal.muted),
        ));
    }
    Line::from(spans)
}

fn render_analytics_tab(
    frame: &mut Frame,
    area: Rect,
    state: &DashboardState,
    _now_epoch: f64,
    pal: &ThemePalette,
) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(5), Constraint::Min(10)])
        .split(area);

    let ov = &state.cached_overview;
    let waste_pct = if ov.total_tokens == 0 {
        0.0
    } else {
        (ov.total_estimated_waste_tokens as f64 / ov.total_tokens as f64) * 100.0
    };
    render_analytics_kpi_banner(frame, chunks[0], state, waste_pct, pal);

    let (top_left, top_right, bot_left, bot_right) = if chunks[1].width >= 96 && chunks[1].height >= 18 {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(chunks[1]);
        let r0 = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(rows[0]);
        let r1 = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(rows[1]);
        (r0[0], r0[1], r1[0], r1[1])
    } else {
        let stacked = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Percentage(25),
                Constraint::Percentage(25),
                Constraint::Percentage(25),
                Constraint::Percentage(25),
            ])
            .split(chunks[1]);
        (stacked[0], stacked[1], stacked[2], stacked[3])
    };

    render_where_tokens_go_card(frame, top_left, ov, pal);
    render_what_to_fix_card(frame, top_right, &state.cached_coaching_rules, pal);
    render_waste_and_cache_card(frame, bot_left, ov, waste_pct, pal);
    render_habits_and_trend_card(frame, bot_right, ov, pal);
}

fn render_analytics_kpi_banner(
    frame: &mut Frame,
    area: Rect,
    state: &DashboardState,
    waste_pct: f64,
    pal: &ThemePalette,
) {
    let ov = &state.cached_overview;
    let prof_label = state.analytics_profile_filter.as_deref().unwrap_or("All");
    let sync_tag = if state.analytics_syncing {
        "Syncing..."
    } else {
        "100% Local · 0 Tokens"
    };
    let err_pct = if ov.tool_calls_total == 0 {
        0.0
    } else {
        (ov.tool_errors_total as f64 / ov.tool_calls_total as f64) * 100.0
    };
    let score_col = color_for_score(ov.avg_score, pal);
    let kpi_block = card_block(
        Span::styled(
            format!(" ANALYTICS · {} · {} · {sync_tag} ", ov.window, prof_label),
            Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
        ),
        pal.accent,
        pal,
    );

    let mut row2 = vec![Span::styled(" Cache Hit ", Style::default().fg(pal.muted))];
    row2.extend(build_bar_spans(ov.cache_hit_pct / 100.0, 12, pal));
    row2.push(Span::styled(
        format!(" {:4.1}%   │   Tokens ", ov.cache_hit_pct),
        Style::default().fg(pal.fg),
    ));
    row2.extend(build_segmented_token_spans(
        ov.input_tokens,
        ov.cache_read_tokens,
        ov.output_tokens,
        12,
        pal,
    ));
    row2.push(Span::styled(
        format!(
            "  in {} · cache {} · out {}",
            format_tokens(ov.input_tokens),
            format_tokens(ov.cache_read_tokens),
            format_tokens(ov.output_tokens)
        ),
        Style::default().fg(pal.muted),
    ));

    let kpi_lines = vec![
        Line::from(vec![
            Span::styled(
                format!(" {} ", ov.avg_score),
                Style::default()
                    .fg(pal.bg)
                    .bg(score_col)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("  Sessions: ", Style::default().fg(pal.muted)),
            Span::styled(
                format!("{}", ov.root_sessions),
                Style::default().fg(pal.cyan).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" (+{} sub)   Total: ", ov.subagent_sessions),
                Style::default().fg(pal.muted),
            ),
            Span::styled(
                format_tokens(ov.total_tokens),
                Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
            ),
            Span::styled("   Est. Waste: ", Style::default().fg(pal.muted)),
            Span::styled(
                format!(
                    "{} ({waste_pct:.0}%)",
                    format_tokens(ov.total_estimated_waste_tokens)
                ),
                Style::default()
                    .fg(if ov.total_estimated_waste_tokens > 0 {
                        pal.crit
                    } else {
                        pal.best
                    })
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(row2),
        Line::from(vec![
            Span::styled(" Tools: ", Style::default().fg(pal.muted)),
            Span::styled(
                format!("{} ({err_pct:.1}% err)", ov.tool_calls_total),
                Style::default().fg(pal.fg),
            ),
            Span::styled("   Auto-compacts: ", Style::default().fg(pal.muted)),
            Span::styled(format!("{}", ov.checkpoints_total), Style::default().fg(pal.fg)),
            Span::styled("   Flagged: ", Style::default().fg(pal.muted)),
            Span::styled(
                format!("{}", ov.flagged_sessions),
                Style::default()
                    .fg(if ov.flagged_sessions > 0 {
                        pal.warn
                    } else {
                        pal.best
                    })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("   Thinking: ", Style::default().fg(pal.muted)),
            Span::styled(
                format_tokens(ov.thinking_tokens),
                Style::default().fg(pal.muted),
            ),
        ]),
    ];
    frame.render_widget(Paragraph::new(kpi_lines).block(kpi_block), area);
}

fn render_where_tokens_go_card(
    frame: &mut Frame,
    area: Rect,
    ov: &AnalyticsOverview,
    pal: &ThemePalette,
) {
    let inner_w = area.width.saturating_sub(2) as usize;
    let bar_w = if inner_w >= 62 { 10 } else { 8 };
    let name_w = inner_w.saturating_sub(bar_w + 27).clamp(12, 28);
    let total_tok_denom = ov.total_tokens.max(1);
    let mut lines: Vec<Line<'static>> = vec![Line::from(vec![
        Span::styled(
            pad_right(" TOP MODELS", name_w + bar_w + 3),
            Style::default().fg(pal.purple).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("{:>7} {:>5}  {:>5}", "Tokens", "Share", "Cache"),
            Style::default().fg(pal.muted),
        ),
    ])];
    if ov.by_model.is_empty() {
        lines.push(Line::from(Span::styled(
            "  No model data in this window.",
            Style::default().fg(pal.muted),
        )));
    } else {
        let max_m = ov
            .by_model
            .iter()
            .take(4)
            .map(|g| g.total_tokens)
            .max()
            .unwrap_or(1)
            .max(1);
        for g in ov.by_model.iter().take(4) {
            let short = short_model_name(&g.key);
            let mut row = vec![Span::styled(
                format!(" {} ", pad_right(&short, name_w)),
                Style::default().fg(pal.fg),
            )];
            row.extend(build_ratio_bar_spans(
                g.total_tokens,
                max_m,
                bar_w,
                pal.cyan,
                pal,
            ));
            row.push(Span::styled(
                format!(
                    " {:>7} {:>5}  ",
                    format_tokens(g.total_tokens),
                    format_share_pct(g.total_tokens, total_tok_denom)
                ),
                Style::default().fg(pal.fg),
            ));
            row.push(Span::styled(
                format!("{:>4.0}%", g.cache_hit_pct),
                Style::default()
                    .fg(color_for_cache_pct(g.cache_hit_pct, pal))
                    .add_modifier(Modifier::BOLD),
            ));
            lines.push(Line::from(row));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(
            pad_right(" TOP PROJECTS", name_w + bar_w + 3),
            Style::default().fg(pal.purple).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("{:>7} {:>5}  {:>5}", "Tokens", "Share", "Sess"),
            Style::default().fg(pal.muted),
        ),
    ]));
    let max_p = ov
        .by_project
        .iter()
        .take(4)
        .map(|g| g.total_tokens)
        .max()
        .unwrap_or(1)
        .max(1);
    for g in ov.by_project.iter().take(4) {
        let mut row = vec![Span::styled(
            format!(" {} ", pad_right(&g.key, name_w)),
            Style::default().fg(pal.fg),
        )];
        row.extend(build_ratio_bar_spans(g.total_tokens, max_p, bar_w, pal.ok, pal));
        row.push(Span::styled(
            format!(
                " {:>7} {:>5}  {:>4}s",
                format_tokens(g.total_tokens),
                format_share_pct(g.total_tokens, total_tok_denom),
                g.sessions
            ),
            Style::default().fg(pal.muted),
        ));
        lines.push(Line::from(row));
    }
    if ov.by_profile.len() >= 2
        && area.height >= 13
        && lines.len() + 2 <= area.height.saturating_sub(2) as usize
    {
        lines.push(Line::from(""));
        let mut p_spans = vec![Span::styled(
            " PROFILES  ",
            Style::default().fg(pal.purple).add_modifier(Modifier::BOLD),
        )];
        for (idx, p) in ov.by_profile.iter().take(3).enumerate() {
            if idx > 0 {
                p_spans.push(Span::styled("  ·  ", Style::default().fg(pal.muted)));
            }
            p_spans.push(Span::styled(
                format!("{} {} ", p.key, format_tokens(p.total_tokens)),
                Style::default().fg(pal.fg),
            ));
            p_spans.push(Span::styled(
                format!("({:.0}%)", p.cache_hit_pct),
                Style::default().fg(color_for_cache_pct(p.cache_hit_pct, pal)),
            ));
        }
        lines.push(Line::from(p_spans));
    }
    let block = card_block(
        Span::styled(
            " Where Tokens Go ",
            Style::default().fg(pal.cyan).add_modifier(Modifier::BOLD),
        ),
        pal.muted,
        pal,
    );
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_what_to_fix_card(
    frame: &mut Frame,
    area: Rect,
    rules: &[CoachingRule],
    pal: &ThemePalette,
) {
    let mut lines: Vec<Line<'static>> = Vec::new();
    for (idx, rule) in rules.iter().enumerate() {
        if idx > 0 {
            lines.push(Line::from(""));
        }
        let (badge, b_col) = match rule.priority {
            RulePriority::High => (" ● HIGH ", pal.crit),
            RulePriority::Med => (" ▲ MED  ", pal.warn),
            RulePriority::Low => (" · LOW  ", pal.cyan),
            RulePriority::Ok => (" ✓ OK   ", pal.best),
        };
        lines.push(Line::from(vec![
            Span::raw(" "),
            Span::styled(
                badge,
                Style::default()
                    .fg(pal.bg)
                    .bg(b_col)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            Span::styled(
                rule.headline.clone(),
                Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("          → ", Style::default().fg(pal.best)),
            Span::styled(rule.action.clone(), Style::default().fg(pal.best)),
        ]));
    }
    let block = card_block(
        Span::styled(
            " What to Fix First ",
            Style::default().fg(pal.warn).add_modifier(Modifier::BOLD),
        ),
        pal.warn,
        pal,
    );
    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: false }),
        area,
    );
}

fn render_waste_and_cache_card(
    frame: &mut Frame,
    area: Rect,
    ov: &AnalyticsOverview,
    waste_pct: f64,
    pal: &ThemePalette,
) {
    let mut lines: Vec<Line<'static>> = Vec::new();
    let inner_w = area.width.saturating_sub(2) as usize;
    let bar_w = inner_w.saturating_sub(34).clamp(12, 28);
    if ov.total_estimated_waste_tokens > 0 {
        let mut w_row = vec![Span::styled(
            " Waste ",
            Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
        )];
        w_row.extend(build_stacked_waste_spans(
            ov.wasted_bloat_replay_tokens,
            ov.wasted_cache_miss_tokens,
            ov.wasted_error_loop_tokens,
            bar_w,
            pal,
        ));
        w_row.push(Span::styled(
            format!(
                "  {} ({waste_pct:.0}% of {})",
                format_tokens(ov.total_estimated_waste_tokens),
                format_tokens(ov.total_tokens)
            ),
            Style::default().fg(pal.crit).add_modifier(Modifier::BOLD),
        ));
        lines.push(Line::from(w_row));
        let w_tot = ov
            .wasted_bloat_replay_tokens
            .saturating_add(ov.wasted_cache_miss_tokens)
            .saturating_add(ov.wasted_error_loop_tokens)
            .max(1);
        let show_why = inner_w >= 62;
        for (lbl, tok, col, desc) in [
            ("Long threads (>200K)", ov.wasted_bloat_replay_tokens, pal.crit, "re-sending history"),
            ("Cache misses", ov.wasted_cache_miss_tokens, pal.warn, "evicted prefix"),
            ("Error retries", ov.wasted_error_loop_tokens, pal.purple, "failed tool loops"),
        ] {
            if tok == 0 {
                continue;
            }
            let mut spans = vec![
                Span::styled(" ■ ", Style::default().fg(col)),
                Span::styled(
                    format!("{} ", pad_right(lbl, 20)),
                    Style::default().fg(pal.fg),
                ),
                Span::styled(
                    format!("{:>7} ({:>3})", format_tokens(tok), format_share_pct(tok, w_tot)),
                    Style::default().fg(pal.fg),
                ),
            ];
            if show_why {
                spans.push(Span::styled(format!("  {desc}"), Style::default().fg(pal.muted)));
            }
            lines.push(Line::from(spans));
        }
    } else {
        lines.push(Line::from(Span::styled(
            " No significant waste detected in this window.",
            Style::default().fg(pal.best),
        )));
    }

    lines.push(Line::from(""));
    let total_cb = ov
        .cache_breaks_idle
        .saturating_add(ov.cache_breaks_model_switch)
        .saturating_add(ov.cache_breaks_compaction)
        .saturating_add(ov.cache_breaks_other);
    lines.push(Line::from(Span::styled(
        format!(
            " WHY CACHE DROPPED ({total_cb}x · -{} re-sent)",
            format_tokens(ov.wasted_cache_miss_tokens)
        ),
        Style::default().fg(pal.warn).add_modifier(Modifier::BOLD),
    )));
    let max_cb = ov
        .cache_breaks_idle
        .max(ov.cache_breaks_model_switch)
        .max(ov.cache_breaks_compaction)
        .max(ov.cache_breaks_other)
        .max(1);
    let denom_cb = total_cb.max(1) as f64;
    let show_fix = inner_w >= 54;
    for (lbl, cnt, col, fix_note, note_col) in [
        ("Idle >5m", ov.cache_breaks_idle, pal.warn, "fix: /clear", pal.warn),
        ("Model switch", ov.cache_breaks_model_switch, pal.crit, "fix: 1 model", pal.crit),
        ("Auto-compact", ov.cache_breaks_compaction, pal.purple, "normal", pal.muted),
        ("Server / TTL", ov.cache_breaks_other, pal.accent, "provider side", pal.muted),
    ] {
        let share = (cnt as f64 / denom_cb) * 100.0;
        let mut row = vec![Span::styled(
            format!(" {} ", pad_right(lbl, 13)),
            Style::default().fg(pal.fg),
        )];
        row.extend(build_ratio_bar_spans(
            u64::from(cnt),
            u64::from(max_cb),
            12,
            col,
            pal,
        ));
        row.push(Span::styled(
            format!(" {:>4}x ({:>2.0}%)", cnt, share),
            Style::default().fg(pal.fg),
        ));
        if show_fix {
            row.push(Span::styled(
                format!("  {fix_note}"),
                Style::default().fg(note_col),
            ));
        }
        lines.push(Line::from(row));
    }
    let block = card_block(
        Span::styled(
            " Waste & Why Cache Dropped ",
            Style::default().fg(pal.warn).add_modifier(Modifier::BOLD),
        ),
        pal.muted,
        pal,
    );
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_habits_and_trend_card(
    frame: &mut Frame,
    area: Rect,
    ov: &AnalyticsOverview,
    pal: &ThemePalette,
) {
    let inner_w = area.width.saturating_sub(2) as usize;
    let show_verdict = inner_w >= 58;
    let tot_s = ov.root_sessions.max(1) as f64;
    let mut lines: Vec<Line<'static>> = vec![Line::from(Span::styled(
        format!(" PROMPTING HEALTH ({} sessions)", ov.root_sessions),
        Style::default().fg(pal.purple).add_modifier(Modifier::BOLD),
    ))];
    let short_open = ov.avg_first_prompt_chars > 0 && ov.avg_first_prompt_chars < 60;
    let (open_icon, open_col) = if short_open || ov.vague_opening_sessions > 0 {
        ("▲", pal.warn)
    } else {
        ("✓", pal.best)
    };
    lines.push(Line::from(vec![
        Span::styled(
            format!(" {open_icon} "),
            Style::default().fg(open_col).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            pad_right(
                if short_open {
                    "Short openings"
                } else {
                    "Detailed openings"
                },
                19,
            ),
            Style::default().fg(pal.fg),
        ),
        Span::styled(
            format!(" avg {} chars", ov.avg_first_prompt_chars),
            Style::default().fg(pal.fg),
        ),
        if show_verdict {
            Span::styled(
                format!(" · {} vague", ov.vague_opening_sessions),
                Style::default().fg(pal.muted),
            )
        } else {
            Span::raw("")
        },
    ]));
    for (lbl, cnt, warn_pct, crit_pct, verdict) in [
        ("Late add-ons >220K", ov.late_constraint_sessions, 1, 40, "compact first"),
        ("Mid-thread swap", ov.model_switch_sessions, 1, 40, "wipes cache"),
        ("Raw error dumps", ov.raw_error_paste_sessions, 15, 35, "trim logs"),
    ] {
        let pct = (cnt as f64 / tot_s) * 100.0;
        let (icon, col) = if cnt == 0 || (pct as u32) < warn_pct {
            ("✓", pal.best)
        } else if (pct as u32) >= crit_pct {
            ("●", pal.crit)
        } else {
            ("▲", pal.warn)
        };
        let stat_txt = if cnt > 0 {
            format!(" {cnt:>2}/{} ({:>2.0}%)", ov.root_sessions, pct)
        } else {
            " none".to_string()
        };
        let mut row = vec![
            Span::styled(
                format!(" {icon} "),
                Style::default().fg(col).add_modifier(Modifier::BOLD),
            ),
            Span::styled(pad_right(lbl, 19), Style::default().fg(pal.fg)),
            Span::styled(stat_txt, Style::default().fg(if cnt > 0 { pal.fg } else { pal.muted })),
        ];
        if show_verdict && cnt > 0 {
            let note = if (pct as u32) < warn_pct {
                "mostly clean"
            } else {
                verdict
            };
            row.push(Span::styled(
                format!(" · {note}"),
                Style::default().fg(pal.muted),
            ));
        }
        lines.push(Line::from(row));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        " DAILY TREND (Last 7 days)",
        Style::default().fg(pal.cyan).add_modifier(Modifier::BOLD),
    )));
    let max_days = area.height.saturating_sub(9) as usize;
    let show_days = max_days.clamp(3, 7);
    let start = ov.daily.len().saturating_sub(show_days);
    let max_tok = ov.daily[start..]
        .iter()
        .map(|d| d.total_tokens)
        .max()
        .unwrap_or(1)
        .max(1);
    for d in &ov.daily[start..] {
        let short_date = d.date.get(5..).unwrap_or(&d.date);
        let blen = ((d.total_tokens as f64 / max_tok as f64) * 12.0)
            .round()
            .max(1.0) as usize;
        let b = blen.min(12);
        lines.push(Line::from(vec![
            Span::styled(
                format!(" {short_date}  {:>7} ", format_tokens(d.total_tokens)),
                Style::default().fg(pal.fg),
            ),
            Span::styled("━".repeat(b), Style::default().fg(pal.ok)),
            Span::styled(
                "╌".repeat(12usize.saturating_sub(b)),
                Style::default().fg(pal.bar_empty),
            ),
            Span::styled("  ", Style::default()),
            Span::styled(
                format!("{:>3.0}% cache", d.cache_hit_pct),
                Style::default().fg(color_for_cache_pct(d.cache_hit_pct, pal)),
            ),
            Span::styled(
                format!(" · {}s", d.sessions),
                Style::default().fg(pal.muted),
            ),
        ]));
    }
    let block = card_block(
        Span::styled(
            " Habits & 7-Day Trend ",
            Style::default().fg(pal.cyan).add_modifier(Modifier::BOLD),
        ),
        pal.muted,
        pal,
    );
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn build_cache_breaks_lines(
    diag: &SessionDiagnostics,
    limit: usize,
    max_w: usize,
    pal: &ThemePalette,
) -> (String, Vec<Line<'static>>) {
    if diag.cache_breaks.is_empty() {
        return (
            " Cache Breaks ".to_string(),
            vec![Line::from(Span::styled(
                " Clean — no sharp cache drops detected.",
                Style::default().fg(pal.best),
            ))],
        );
    }
    let (mut sw, mut sh, mut idl, mut cp) = (0usize, 0usize, 0usize, 0usize);
    for br in &diag.cache_breaks {
        match br.cause {
            crate::telemetry::CacheBreakCause::ModelSwitch => sw += 1,
            crate::telemetry::CacheBreakCause::PrefixBust => sh += 1,
            crate::telemetry::CacheBreakCause::IdleTtl => idl += 1,
            crate::telemetry::CacheBreakCause::CompactionReset => cp += 1,
        }
    }
    let mut parts = Vec::new();
    if sw > 0 {
        parts.push(format!("Switch:{sw}"));
    }
    if sh > 0 {
        parts.push(format!("Evict:{sh}"));
    }
    if idl > 0 {
        parts.push(format!("Idle:{idl}"));
    }
    if cp > 0 {
        parts.push(format!("Compact:{cp}"));
    }
    let title = format!(
        " Cache Breaks · {}x (-{}) · {} ",
        diag.total_cache_breaks.max(diag.cache_breaks.len()),
        format_tokens(diag.wasted_cache_tokens),
        parts.join(" · ")
    );
    let mut lines = Vec::new();
    for br in diag.cache_breaks.iter().take(limit) {
        let pct_move = pad_right(&format!("{}%→{}%", br.prev_cache_pct, br.new_cache_pct), 8);
        let mut row = vec![
            Span::styled(
                format!(" T#{:<3} ", br.turn_index),
                Style::default().fg(pal.muted),
            ),
            Span::styled(
                format!("{:<7} ", br.cause.label()),
                Style::default().fg(pal.warn).add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("{pct_move} "), Style::default().fg(pal.fg)),
            Span::styled(
                format!("-{:<7}", format_tokens(br.uncached_tokens)),
                Style::default().fg(pal.crit),
            ),
        ];
        if !br.detail.is_empty() && max_w > 34 {
            row.push(Span::styled(
                format!(" {}", truncate_chars(&br.detail, max_w.saturating_sub(31))),
                Style::default().fg(pal.muted),
            ));
        }
        lines.push(Line::from(row));
    }
    (title, lines)
}

fn build_issues_lines(
    diag: &SessionDiagnostics,
    limit: usize,
    max_w: usize,
    pal: &ThemePalette,
) -> Vec<Line<'static>> {
    if diag.prompt_issues.is_empty() {
        return vec![Line::from(Span::styled(
            " Clean — no major prompting or cache mistakes.",
            Style::default().fg(pal.best),
        ))];
    }
    let mut lines = Vec::new();
    for iss in diag.prompt_issues.iter().take(limit) {
        let (dot, col) = match iss.severity {
            IssueSeverity::Crit => ("●", pal.crit),
            IssueSeverity::Warn => ("▲", pal.warn),
            IssueSeverity::Info => ("·", pal.cyan),
        };
        // Only append `(detail)` when the FULL tag fits cleanly — never cut mid-parenthesis!
        let mut head_spans = vec![
            Span::styled(
                format!(" {dot} "),
                Style::default().fg(col).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                iss.title.clone(),
                Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
            ),
        ];
        if !iss.detail.is_empty() {
            let suffix = format!("  ({})", iss.detail);
            let used = 3 + iss.title.chars().count();
            if used + suffix.chars().count() <= max_w {
                head_spans.push(Span::styled(suffix, Style::default().fg(pal.muted)));
            }
        }
        lines.push(Line::from(head_spans));
        lines.push(Line::from(vec![
            Span::styled("   → ", Style::default().fg(pal.best)),
            Span::styled(iss.fix.clone(), Style::default().fg(pal.best)),
        ]));
    }
    lines
}

fn build_tools_error_lines(
    diag: &SessionDiagnostics,
    limit: usize,
    _max_w: usize,
    pal: &ThemePalette,
) -> (String, Vec<Line<'static>>) {
    let title = if diag.top_failing_tools.is_empty() {
        " Tool Errors ".to_string()
    } else {
        let summary = diag
            .top_failing_tools
            .iter()
            .take(3)
            .map(|(n, c, e)| format!("{n}:{e}/{c}"))
            .collect::<Vec<_>>()
            .join(" · ");
        format!(" Tool Errors · {summary} ")
    };
    let mut lines = Vec::new();
    for err in diag.tool_errors.iter().take(limit) {
        let tool_lbl = match err.exit_code {
            Some(c) => format!("{}({c})", err.tool),
            None => err.tool.clone(),
        };
        let tool_col = pad_right(&tool_lbl, 16);
        lines.push(Line::from(vec![
            Span::styled(
                format!(" #{:<3} ", err.step_index),
                Style::default().fg(pal.muted),
            ),
            Span::styled(format!("{tool_col} "), Style::default().fg(pal.warn)),
            Span::styled(
                truncate_chars(&err.summary, 220),
                Style::default().fg(pal.fg),
            ),
        ]));
    }
    (title, lines)
}

fn card_block<'a>(
    title: impl Into<Line<'a>>,
    border_color: Color,
    pal: &ThemePalette,
) -> Block<'a> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(pal.panel_bg).fg(pal.fg))
        .title(title.into())
}

fn footer_hints<'a>(items: &[(&'a str, &'a str, Color)], pal: &ThemePalette) -> Vec<Span<'a>> {
    let mut out = Vec::with_capacity(items.len() * 2);
    for &(key, label, bg) in items {
        out.push(Span::styled(
            format!(" {key} "),
            Style::default()
                .fg(pal.bg)
                .bg(bg)
                .add_modifier(Modifier::BOLD),
        ));
        out.push(Span::styled(
            format!(" {label} "),
            Style::default().fg(pal.fg),
        ));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn render_session_inspector_pane(
    frame: &mut Frame,
    area: Rect,
    s: &RolledUpSession,
    diag_opt: Option<&SessionDiagnostics>,
    is_live: bool,
    scroll: u16,
    expanded: bool,
    pal: &ThemePalette,
) {
    let sc = s.evaluation.overall_score;
    let sc_col = color_for_score(sc, pal);
    let mode_tag = if expanded { "FULL" } else { "SESSION" };
    let outer_block = card_block(
        Span::styled(
            format!(" {mode_tag} · {} ", s.short_id()),
            Style::default().fg(pal.cyan).add_modifier(Modifier::BOLD),
        ),
        pal.accent,
        pal,
    );
    let inner = outer_block.inner(area);
    frame.render_widget(outer_block, area);
    if inner.height < 6 || inner.width < 20 {
        return;
    }

    let (w_bloat, w_cache, w_err) = diag_opt
        .map(|d| (d.wasted_bloat_tokens, d.wasted_cache_tokens, d.wasted_error_tokens))
        .unwrap_or((
            s.combined_signals.wasted_bloat_replay_tokens,
            s.combined_signals.wasted_cache_miss_tokens,
            s.combined_signals.wasted_error_loop_tokens,
        ));
    let waste_total = w_bloat.saturating_add(w_cache).saturating_add(w_err);
    let waste_pct = if s.combined_total_tokens == 0 {
        0.0
    } else {
        (waste_total as f64 / s.combined_total_tokens as f64) * 100.0
    };

    let iw = inner.width as usize;

    // 1. Header summary strip (3 crisp lines, zero border noise)
    let mut h1 = vec![
        Span::styled(
            format!(" {sc} "),
            Style::default()
                .fg(pal.bg)
                .bg(sc_col)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(
            truncate_chars(&s.root.title, iw.saturating_sub(24)),
            Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
        ),
    ];
    if is_live {
        h1.push(Span::styled(
            "  ● LIVE",
            Style::default().fg(pal.best).add_modifier(Modifier::BOLD),
        ));
    }

    let mut h2 = vec![Span::styled(
        format!(
            " {} · {} · {} tok",
            s.root.profile_id,
            s.root.project_name,
            format_tokens(s.combined_total_tokens),
        ),
        Style::default().fg(pal.muted),
    )];
    if waste_total > 0 {
        h2.push(Span::styled("   │   Waste ", Style::default().fg(pal.muted)));
        h2.extend(build_stacked_waste_spans(w_bloat, w_cache, w_err, 14, pal));
        h2.push(Span::styled(
            format!("  {} ({waste_pct:.0}%)", format_tokens(waste_total)),
            Style::default().fg(pal.crit).add_modifier(Modifier::BOLD),
        ));
    }

    let mut h3 = vec![
        Span::styled(" Cache ", Style::default().fg(pal.muted)),
        Span::styled(
            format!("{}", s.evaluation.sub_scores.cache),
            Style::default()
                .fg(color_for_score(s.evaluation.sub_scores.cache, pal))
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" · Ctx ", Style::default().fg(pal.muted)),
        Span::styled(
            format!("{}", s.evaluation.sub_scores.context),
            Style::default()
                .fg(color_for_score(s.evaluation.sub_scores.context, pal))
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" · Tools ", Style::default().fg(pal.muted)),
        Span::styled(
            format!("{}", s.evaluation.sub_scores.tools),
            Style::default()
                .fg(color_for_score(s.evaluation.sub_scores.tools, pal))
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" · Model ", Style::default().fg(pal.muted)),
        Span::styled(
            format!("{}", s.evaluation.sub_scores.model_fit),
            Style::default()
                .fg(color_for_score(s.evaluation.sub_scores.model_fit, pal))
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" · Prompt ", Style::default().fg(pal.muted)),
        Span::styled(
            format!("{}", s.evaluation.sub_scores.prompt),
            Style::default()
                .fg(color_for_score(s.evaluation.sub_scores.prompt, pal))
                .add_modifier(Modifier::BOLD),
        ),
    ];
    if s.subagent_count > 0 {
        h3.push(Span::styled(
            format!("   (+{} sub)", s.subagent_count),
            Style::default().fg(pal.muted),
        ));
    }

    let mut header_lines = vec![Line::from(h1), Line::from(h2), Line::from(h3)];
    if waste_total > 0 {
        header_lines.push(build_waste_legend_line(w_bloat, w_cache, w_err, " ", pal));
    }

    let Some(diag) = diag_opt else {
        header_lines.push(Line::from(""));
        header_lines.push(Line::from(Span::styled(
            " Analyzing session transcript locally...",
            Style::default().fg(pal.muted),
        )));
        frame.render_widget(Paragraph::new(header_lines), inner);
        return;
    };

    let has_sparks = !diag.turn_points.is_empty();
    let spark_h: u16 = if !has_sparks {
        0
    } else if inner.width >= 58 {
        3
    } else {
        6
    };
    let head_h = (header_lines.len() as u16).min(inner.height.saturating_sub(spark_h + 3));
    let v_parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(head_h),
            Constraint::Length(spark_h),
            Constraint::Min(4),
        ])
        .split(inner);

    frame.render_widget(Paragraph::new(header_lines), v_parts[0]);

    // 2. Side-by-side sparkline cards (zero brick-wall collision!)
    if has_sparks && spark_h > 0 {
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
            .max(s.context_limit_tokens / 2)
            .max(1);

        let (ctx_area, cache_area) = if inner.width >= 58 {
            let pair = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
                .split(v_parts[1]);
            (pair[0], pair[1])
        } else {
            let pair = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(3), Constraint::Length(3)])
                .split(v_parts[1]);
            (pair[0], pair[1])
        };

        let ctx_block = card_block(
            Span::styled(
                format!(
                    " Context · {}/{} ",
                    format_tokens(s.peak_context_tokens),
                    format_tokens(s.context_limit_tokens)
                ),
                Style::default().fg(pal.cyan),
            ),
            pal.bar_empty,
            pal,
        );
        let ctx_sw = ctx_area.width.saturating_sub(4) as usize;
        let mut ctx_line = vec![Span::raw(" ")];
        ctx_line.extend(build_sparkline_spans(&ctx_vals, max_ctx, ctx_sw, false, false, pal));
        frame.render_widget(Paragraph::new(Line::from(ctx_line)).block(ctx_block), ctx_area);

        let cache_block = card_block(
            Span::styled(
                format!(
                    " Cache · {:.0}% · {} breaks ",
                    s.combined_cache_hit_ratio * 100.0,
                    diag.total_cache_breaks.max(diag.cache_breaks.len())
                ),
                Style::default().fg(pal.ok),
            ),
            pal.bar_empty,
            pal,
        );
        let cache_sw = cache_area.width.saturating_sub(4) as usize;
        let mut cache_line = vec![Span::raw(" ")];
        cache_line.extend(build_sparkline_spans(&cache_vals, 100, cache_sw, true, true, pal));
        frame.render_widget(
            Paragraph::new(Line::from(cache_line)).block(cache_block),
            cache_area,
        );
    }

    // 3. Structured Diagnostic Cards (2-col when zoomed wide, stacked cleanly otherwise)
    let diag_area = v_parts[2];
    let render_issues = |f: &mut Frame, rect: Rect, limit: usize| {
        let w = rect.width.saturating_sub(2) as usize;
        let b = card_block(
            Span::styled(
                " Issues & Fixes ",
                Style::default().fg(pal.cyan).add_modifier(Modifier::BOLD),
            ),
            pal.bar_empty,
            pal,
        );
        f.render_widget(
            Paragraph::new(build_issues_lines(diag, limit, w, pal))
                .block(b)
                .scroll((scroll, 0))
                .wrap(Wrap { trim: false }),
            rect,
        );
    };
    let render_breaks = |f: &mut Frame, rect: Rect, limit: usize, with_scroll: bool| {
        let (title, lines) =
            build_cache_breaks_lines(diag, limit, rect.width.saturating_sub(2) as usize, pal);
        let b = card_block(
            Span::styled(title, Style::default().fg(pal.warn).add_modifier(Modifier::BOLD)),
            pal.bar_empty,
            pal,
        );
        let p = Paragraph::new(lines).block(b);
        f.render_widget(if with_scroll { p.scroll((scroll, 0)) } else { p }, rect);
    };
    let render_errors = |f: &mut Frame, rect: Rect, limit: usize| {
        let (title, lines) =
            build_tools_error_lines(diag, limit, rect.width.saturating_sub(2) as usize, pal);
        let b = card_block(
            Span::styled(title, Style::default().fg(pal.cyan).add_modifier(Modifier::BOLD)),
            pal.bar_empty,
            pal,
        );
        f.render_widget(
            Paragraph::new(lines)
                .block(b)
                .scroll((scroll, 0))
                .wrap(Wrap { trim: false }),
            rect,
        );
    };

    let has_errs = !diag.tool_errors.is_empty() || !diag.top_failing_tools.is_empty();
    if expanded && diag_area.width >= 106 {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
            .split(diag_area);

        render_issues(frame, cols[0], 6);
        if has_errs {
            let r_rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
                .split(cols[1]);
            render_breaks(frame, r_rows[0], 6, true);
            render_errors(frame, r_rows[1], INSPECTOR_MAX_ERRORS);
        } else {
            render_breaks(frame, cols[1], 8, true);
        }
        return;
    }

    // Split-pane vertical cards: Top Issues & Fixes + Cache Breaks + Tool Errors
    let has_breaks = !diag.cache_breaks.is_empty();
    let iss_count = diag.prompt_issues.len().clamp(1, 4) as u16;
    let iss_h = (iss_count * 2 + 2).min(diag_area.height.saturating_sub(4));
    let cb_h: u16 = if has_breaks {
        (diag.cache_breaks.len().min(3) as u16 + 2).min(diag_area.height.saturating_sub(iss_h))
    } else {
        0
    };
    let mut constraints = vec![Constraint::Length(iss_h)];
    if has_breaks {
        constraints.push(Constraint::Length(cb_h));
    }
    if has_errs {
        constraints.push(Constraint::Min(3));
    }
    let cards = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(diag_area);

    let mut c_idx = 0usize;
    render_issues(frame, cards[c_idx], 4);
    c_idx += 1;
    if has_breaks && c_idx < cards.len() {
        render_breaks(frame, cards[c_idx], 3, false);
        c_idx += 1;
    }
    if has_errs && c_idx < cards.len() {
        let err_cap =
            cards[c_idx].height.saturating_sub(2).min(INSPECTOR_MAX_ERRORS as u16) as usize;
        render_errors(frame, cards[c_idx], err_cap.max(1));
    }
}

fn render_sessions_tab(
    frame: &mut Frame,
    area: Rect,
    state: &DashboardState,
    now_epoch: f64,
    pal: &ThemePalette,
) {
    let live_cutoff = (now_epoch - LIVE_RECENT_WINDOW_SECS).max(0.0);
    if state.inspector_expanded {
        if let Some(sess) = state.selected_audit_session() {
            let is_live = sess.is_any_running || sess.effective_last_modified_epoch >= live_cutoff;
            let diag_opt = state
                .inspector_diag
                .as_ref()
                .filter(|(cid, _)| cid == &sess.root.conversation_id)
                .map(|(_, d)| d);
            render_session_inspector_pane(
                frame,
                area,
                sess,
                diag_opt,
                is_live,
                state.inspector_scroll,
                true,
                pal,
            );
            return;
        }
    }

    let split_mode = area.width >= 104 && !state.cached_audit_indices.is_empty();
    let (list_area, insp_area) = if split_mode {
        let list_pct = if area.width >= 116 { 38 } else { 44 };
        let panes = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(list_pct), Constraint::Percentage(100 - list_pct)])
            .split(area);
        (panes[0], Some(panes[1]))
    } else {
        (area, None)
    };

    let list_len = state.cached_audit_indices.len();
    let sort_label = match state.sessions_sort {
        SessionSort::Recent => "Recent",
        SessionSort::Score => "Lowest Score",
        SessionSort::Tokens => "Highest Tokens",
    };
    let prof_label = state.analytics_profile_filter.as_deref().unwrap_or("All");

    let block = card_block(
        Span::styled(
            format!(
                " SESSIONS ({}) │ {} · {} · {} · {} ",
                list_len,
                state.analytics_window.as_str(),
                prof_label,
                state.sessions_filter.label(),
                sort_label
            ),
            Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
        ),
        pal.accent,
        pal,
    );

    let show_search = state.sessions_search_active || !state.sessions_search_query.is_empty();
    let mut lines: Vec<Line<'static>> = Vec::new();
    if show_search {
        let hint = if state.sessions_search_active {
            "  (Enter lock · Esc clear)"
        } else {
            "  (/ edit · Esc clear)"
        };
        let cursor = if state.sessions_search_active { "▏" } else { "" };
        lines.push(Line::from(vec![
            Span::styled(
                " / ",
                Style::default()
                    .fg(pal.bg)
                    .bg(if state.sessions_search_active {
                        pal.cyan
                    } else {
                        pal.accent
                    })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" {}{cursor}", state.sessions_search_query),
                Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
            ),
            Span::styled(hint, Style::default().fg(pal.muted)),
        ]));
    }
    let hdr = if split_mode {
        "   Score  Tokens  Age  Session"
    } else {
        "   CID      Age  Prof  Project          Score Cache    Tokens Flags              Title"
    };
    lines.push(Line::from(Span::styled(
        hdr,
        Style::default().fg(pal.cyan).add_modifier(Modifier::BOLD),
    )));

    let inner_h = list_area
        .height
        .saturating_sub(3 + u16::from(show_search)) as usize;
    let inner_w = list_area.width.saturating_sub(2) as usize;
    let mut selected_session: Option<&RolledUpSession> = None;

    if list_len == 0 {
        lines.push(Line::from(Span::styled(
            "   No sessions match current filter.",
            Style::default().fg(pal.muted),
        )));
    } else {
        let sel = state.sessions_selected_idx.min(list_len.saturating_sub(1));
        selected_session = Some(&state.rolled_sessions[state.cached_audit_indices[sel]]);
        let max_vis = inner_h.max(1);
        let start = if sel >= max_vis {
            sel + 1 - max_vis
        } else {
            0
        };
        for (idx, &r_idx) in state
            .cached_audit_indices
            .iter()
            .enumerate()
            .skip(start)
            .take(max_vis)
        {
            let s = &state.rolled_sessions[r_idx];
            let is_sel = idx == sel;
            let is_live = s.is_any_running || s.effective_last_modified_epoch >= live_cutoff;
            let sc = s.evaluation.overall_score;
            let sc_col = color_for_score(sc, pal);
            let row_bg = if is_sel { pal.bar_empty } else { pal.panel_bg };
            let prefix = match (is_sel, is_live) {
                (true, true) => Span::styled(
                    "▸● ",
                    Style::default()
                        .fg(pal.best)
                        .bg(row_bg)
                        .add_modifier(Modifier::BOLD),
                ),
                (true, false) => Span::styled(
                    " ▸ ",
                    Style::default()
                        .fg(pal.cyan)
                        .bg(row_bg)
                        .add_modifier(Modifier::BOLD),
                ),
                (false, true) => Span::styled(
                    " ● ",
                    Style::default()
                        .fg(pal.best)
                        .bg(row_bg)
                        .add_modifier(Modifier::BOLD),
                ),
                (false, false) => Span::styled("   ", Style::default().bg(row_bg)),
            };

            if split_mode {
                let title_budget = inner_w.saturating_sub(21).max(8);
                lines.push(Line::from(vec![
                    prefix,
                    Span::styled(
                        format!("{:>3}", sc),
                        Style::default()
                            .fg(sc_col)
                            .bg(row_bg)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(
                            " {:>7} {:>4}  ",
                            format_tokens(s.combined_total_tokens),
                            format_age(s.effective_last_modified_epoch, now_epoch),
                        ),
                        Style::default().fg(pal.fg).bg(row_bg),
                    ),
                    Span::styled(
                        truncate_chars(&s.root.title, title_budget),
                        Style::default()
                            .fg(if is_sel { pal.fg } else { pal.muted })
                            .bg(row_bg),
                    ),
                ]));
            } else {
                let flags = if s.evaluation.flags.is_empty() {
                    "—".to_string()
                } else {
                    s.evaluation
                        .flags
                        .iter()
                        .map(|f| f.code)
                        .collect::<Vec<_>>()
                        .join(",")
                };
                let title_budget = inner_w.saturating_sub(77).max(8);
                lines.push(Line::from(vec![
                    prefix,
                    Span::styled(
                        format!(
                            "{} {:>4} {} {} ",
                            pad_right(s.short_id(), 8),
                            format_age(s.effective_last_modified_epoch, now_epoch),
                            pad_right(&s.root.profile_id, 5),
                            pad_right(&s.root.project_name, 16),
                        ),
                        Style::default().fg(pal.fg).bg(row_bg),
                    ),
                    Span::styled(
                        format!("{:>3}", sc),
                        Style::default()
                            .fg(sc_col)
                            .bg(row_bg)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(
                            " {:>5.1}% {:>9} ",
                            s.combined_cache_hit_ratio * 100.0,
                            format_tokens(s.combined_total_tokens),
                        ),
                        Style::default().fg(pal.fg).bg(row_bg),
                    ),
                    Span::styled(
                        format!("{} ", pad_right(&flags, 18)),
                        Style::default().fg(pal.warn).bg(row_bg),
                    ),
                    Span::styled(
                        truncate_chars(&s.root.title, title_budget),
                        Style::default().fg(pal.muted).bg(row_bg),
                    ),
                ]));
            }
        }
    }

    frame.render_widget(Paragraph::new(lines).block(block), list_area);
    if let (Some(ia), Some(sess)) = (insp_area, selected_session) {
        let is_live = sess.is_any_running || sess.effective_last_modified_epoch >= live_cutoff;
        let diag_opt = state
            .inspector_diag
            .as_ref()
            .filter(|(cid, _)| cid == &sess.root.conversation_id)
            .map(|(_, d)| d);
        render_session_inspector_pane(
            frame,
            ia,
            sess,
            diag_opt,
            is_live,
            state.inspector_scroll,
            false,
            pal,
        );
    }
}

pub fn render_dashboard(frame: &mut Frame, state: &DashboardState) {
    let pal = palette_for_theme(&state.config.theme);
    let now_epoch = now_epoch_secs();
    let now_local = Local::now();
    let area = frame.area();

    frame.render_widget(
        Block::default().style(Style::default().bg(pal.bg).fg(pal.fg)),
        area,
    );

    let root_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(8),
            Constraint::Length(1),
        ])
        .split(area);

    // 1. Top Header Bar with 3 Tabs (left) & theme + live clock (right-aligned)
    let clock_str = now_local.format("%H:%M:%S").to_string();
    let tab_entries: Vec<(String, Style)> = TuiTab::ALL
        .iter()
        .map(|&tab| {
            let is_active = tab == state.active_tab;
            let label = if tab == TuiTab::Sessions && state.cached_live_count > 0 {
                format!(" {} ({}) ", tab.label(), state.cached_live_count)
            } else {
                format!(" {} ", tab.label())
            };
            let style = if is_active {
                Style::default()
                    .fg(pal.bg)
                    .bg(pal.cyan)
                    .add_modifier(Modifier::BOLD)
            } else if tab == TuiTab::Sessions && state.cached_live_count > 0 {
                Style::default().fg(pal.best).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(pal.muted)
            };
            (label, style)
        })
        .collect();
    let tabs_width: usize = tab_entries
        .iter()
        .map(|(lbl, _)| lbl.chars().count() + 1)
        .sum();
    let full_brand = " AGY Quota Monitor ";
    let short_brand = " AGY ";
    let full_right = format!("{} · {clock_str} ", state.config.theme);
    let short_right = format!("{clock_str} ");
    let full_right_w = full_right.chars().count() + 2;
    let short_right_w = short_right.chars().count() + 2;
    let total_w = area.width as usize;

    let (brand_label, right_text) =
        if full_brand.chars().count() + 1 + tabs_width + full_right_w <= total_w {
            (full_brand, full_right)
        } else if short_brand.chars().count() + 1 + tabs_width + full_right_w <= total_w {
            (short_brand, full_right)
        } else if full_brand.chars().count() + 1 + tabs_width + short_right_w <= total_w {
            (full_brand, short_right)
        } else {
            (short_brand, short_right)
        };

    let mut header_left = vec![
        Span::styled(
            brand_label,
            Style::default()
                .fg(pal.bg)
                .bg(pal.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
    ];
    for (label, style) in tab_entries {
        header_left.push(Span::styled(label, style));
        header_left.push(Span::raw(" "));
    }

    let sync_dot = if state.is_syncing || state.analytics_syncing {
        Span::styled("↻ ", Style::default().fg(pal.warn).add_modifier(Modifier::BOLD))
    } else {
        Span::styled("● ", Style::default().fg(pal.best))
    };
    let right_w = (right_text.chars().count() as u16 + 2).min(root_chunks[0].width / 2);
    let hdr_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(10), Constraint::Length(right_w)])
        .split(root_chunks[0]);

    frame.render_widget(
        Paragraph::new(Line::from(header_left)).style(Style::default().bg(pal.panel_bg)),
        hdr_cols[0],
    );
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            sync_dot,
            Span::styled(right_text, Style::default().fg(pal.muted)),
        ]))
        .alignment(Alignment::Right)
        .style(Style::default().bg(pal.panel_bg)),
        hdr_cols[1],
    );

    // 2. Active Tab
    match state.active_tab {
        TuiTab::Quota => render_quota_tab(frame, root_chunks[1], state, now_epoch, now_local, &pal),
        TuiTab::Analytics => render_analytics_tab(frame, root_chunks[1], state, now_epoch, &pal),
        TuiTab::Sessions => render_sessions_tab(frame, root_chunks[1], state, now_epoch, &pal),
    }

    // 3. Bottom Keybindings & Toast Footer
    let active_toast = state.toast.as_ref().filter(|t| !t.is_expired());
    let footer_spans = if let Some(toast) = active_toast {
        let toast_spans = build_toast_spans(toast, &pal);
        let hint_spans = build_tab_footer_hints(state.active_tab, &pal);
        if toast.is_alert()
            || area.width < 110
            || spans_width(&hint_spans) + 3 + spans_width(&toast_spans) > area.width as usize
        {
            toast_spans
        } else {
            let mut spans = hint_spans;
            spans.push(Span::styled(" │ ", Style::default().fg(pal.muted)));
            spans.extend(toast_spans);
            spans
        }
    } else {
        build_tab_footer_hints(state.active_tab, &pal)
    };

    frame.render_widget(
        Paragraph::new(Line::from(footer_spans)).style(Style::default().bg(pal.panel_bg)),
        root_chunks[2],
    );
}

fn build_tab_footer_hints(tab: TuiTab, pal: &ThemePalette) -> Vec<Span<'static>> {
    let mut footer_spans = footer_hints(&[("[/]", "Tab", pal.purple)], pal);
    match tab {
        TuiTab::Quota => {
            footer_spans.extend(footer_hints(
                &[
                    ("←/→/↑/↓", "Select", pal.cyan),
                    ("Enter", "Open", pal.best),
                    ("c", "Copy", pal.accent),
                    ("r", "Sync", pal.accent),
                    ("f", "5h/All", pal.accent),
                    ("i", "Intv", pal.accent),
                    ("t", "Theme", pal.accent),
                    ("q", "Quit", pal.crit),
                ],
                pal,
            ));
        }
        TuiTab::Analytics => {
            footer_spans.extend(footer_hints(
                &[
                    ("w", "Window", pal.accent),
                    ("p", "Profile", pal.accent),
                    ("r", "Refresh", pal.accent),
                    ("t", "Theme", pal.accent),
                    ("q", "Quit", pal.crit),
                ],
                pal,
            ));
        }
        TuiTab::Sessions => {
            footer_spans.extend(footer_hints(
                &[
                    ("↑/↓/g/G", "Move", pal.cyan),
                    ("/", "Search", pal.accent),
                    ("Space", "Zoom", pal.best),
                    ("f", "All/Flag/Live", pal.accent),
                    ("o/w/p", "Sort/Win/Prof", pal.accent),
                    ("r", "Refresh", pal.accent),
                    ("q", "Quit", pal.crit),
                ],
                pal,
            ));
        }
    }
    footer_spans
}

struct TerminalCleanupGuard;

impl Drop for TerminalCleanupGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen);
    }
}

fn spawn_sync_worker(
    collector: &Arc<QuotaCollector>,
    sync_flag: &Arc<AtomicBool>,
    tx: &mpsc::Sender<Vec<AccountSnapshot>>,
    force: bool,
) -> bool {
    if sync_flag
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return false;
    }
    let col = Arc::clone(collector);
    let flag = Arc::clone(sync_flag);
    let sender = tx.clone();
    thread::spawn(move || {
        let results = col.collect_all(force);
        flag.store(false, Ordering::SeqCst);
        let _ = sender.send(results);
    });
    true
}

fn spawn_analytics_worker(
    profiles: &[ProfileSpec],
    thresholds: crate::profiles::AlertThresholds,
    cache_store: &Arc<Mutex<AnalyticsCacheStore>>,
    flag: &Arc<AtomicBool>,
    tx: &mpsc::Sender<Vec<RolledUpSession>>,
) -> bool {
    if flag
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return false;
    }
    let profs = profiles.to_vec();
    let store_arc = Arc::clone(cache_store);
    let f = Arc::clone(flag);
    let sender = tx.clone();
    thread::spawn(move || {
        let raw = match store_arc.lock() {
            Ok(mut guard) => collect_all_profile_sessions_with_store(&profs, &mut guard, None),
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                collect_all_profile_sessions_with_store(&profs, &mut guard, None)
            }
        };
        let rolled = rollup_sessions_with_thresholds(raw, &thresholds);
        f.store(false, Ordering::SeqCst);
        let _ = sender.send(rolled);
    });
    true
}

enum KeyAction {
    Continue,
    Quit,
    RefreshQuota,
    RefreshAnalytics,
}

fn persist_prefs(state: &DashboardState) {
    save_user_preferences(
        state.config.poll_interval,
        &state.config.filter_mode,
        &state.config.theme,
        None,
    );
}

fn prune_expired_triggered(set: &mut BTreeSet<(String, String, i64)>, now_epoch: f64) {
    let cutoff = (now_epoch.trunc() as i64).saturating_sub(3_600);
    set.retain(|(_, _, rep_sec)| *rep_sec >= cutoff);
    if set.len() >= 256 {
        let mut by_ts: Vec<(i64, (String, String, i64))> = set
            .iter()
            .cloned()
            .map(|k| (k.2, k))
            .collect();
        by_ts.sort_by_key(|(ts, _)| *ts);
        let drop_n = by_ts.len().saturating_sub(128);
        for (_, k) in by_ts.into_iter().take(drop_n) {
            set.remove(&k);
        }
    }
}

fn handle_tui_key(state: &mut DashboardState, key: KeyEvent) -> KeyAction {
    if matches!(key.code, KeyCode::Char('c')) && key.modifiers.contains(KeyModifiers::CONTROL) {
        return KeyAction::Quit;
    }

    // Live `/` search typing mode captures printable input safely without triggering shortcuts.
    if state.active_tab == TuiTab::Sessions && state.sessions_search_active {
        match key.code {
            KeyCode::Esc => {
                state.sessions_search_active = false;
                state.sessions_search_query.clear();
                state.sessions_selected_idx = 0;
                state.reset_inspector();
                state.recompute_derived_views(now_epoch_secs());
            }
            KeyCode::Enter => {
                state.sessions_search_active = false;
            }
            KeyCode::Backspace => {
                state.sessions_search_query.pop();
                state.sessions_selected_idx = 0;
                state.reset_inspector();
                state.recompute_derived_views(now_epoch_secs());
            }
            KeyCode::Char(ch)
                if !ch.is_control()
                    && state.sessions_search_query.chars().count() < SEARCH_QUERY_MAX_CHARS =>
            {
                state.sessions_search_query.push(ch);
                state.sessions_selected_idx = 0;
                state.reset_inspector();
                state.recompute_derived_views(now_epoch_secs());
            }
            _ => {}
        }
        return KeyAction::Continue;
    }

    match key.code {
        KeyCode::Char('q') | KeyCode::Char('Q') => return KeyAction::Quit,
        KeyCode::Esc => {
            if state.active_tab == TuiTab::Sessions {
                if !state.sessions_search_query.is_empty() {
                    state.sessions_search_query.clear();
                    state.sessions_selected_idx = 0;
                    state.reset_inspector();
                    state.recompute_derived_views(now_epoch_secs());
                    return KeyAction::Continue;
                }
                if state.inspector_expanded {
                    state.inspector_expanded = false;
                    return KeyAction::Continue;
                }
            }
            return KeyAction::Quit;
        }
        KeyCode::Char('[') => {
            state.prev_tab();
            return KeyAction::Continue;
        }
        KeyCode::Char(']') => {
            state.next_tab();
            return KeyAction::Continue;
        }
        KeyCode::F(1) => {
            state.set_tab(TuiTab::Quota);
            return KeyAction::Continue;
        }
        KeyCode::F(2) => {
            state.set_tab(TuiTab::Analytics);
            return KeyAction::Continue;
        }
        KeyCode::F(3) => {
            state.set_tab(TuiTab::Sessions);
            return KeyAction::Continue;
        }
        KeyCode::Char('t') | KeyCode::Char('T') => {
            state.cycle_theme();
            persist_prefs(state);
            return KeyAction::Continue;
        }
        _ => {}
    }

    match state.active_tab {
        TuiTab::Quota => match key.code {
            KeyCode::Left | KeyCode::Char('h') | KeyCode::Char('H') | KeyCode::BackTab => {
                state.select_prev_profile();
            }
            KeyCode::Right | KeyCode::Char('l') | KeyCode::Char('L') | KeyCode::Tab => {
                state.select_next_profile();
            }
            KeyCode::Char(d @ '1'..='9') => {
                state.select_profile_by_number((d as usize) - ('0' as usize));
            }
            KeyCode::Up | KeyCode::Char('k') | KeyCode::Char('K') => {
                state.select_prev_session();
            }
            KeyCode::Down | KeyCode::Char('j') | KeyCode::Char('J') => {
                state.select_next_session();
            }
            KeyCode::Enter | KeyCode::Char('o') | KeyCode::Char('O') => {
                if let Some((prof, sess)) =
                    state.selected_session().map(|(p, s)| (p.clone(), s.clone()))
                {
                    match spawn_ptyxis_session_tab(&prof, &sess, None) {
                        Ok(()) => {
                            state.set_info_toast(format!(
                                "Opened {} ({}) in new Ptyxis tab",
                                sess.short_id(),
                                prof.command_hint
                            ));
                        }
                        Err(e) => {
                            state.set_info_toast(format!(
                                "Open failed: {}",
                                redact_sensitive_text(&e.to_string(), 80)
                            ));
                        }
                    }
                }
            }
            KeyCode::Char('c') | KeyCode::Char('C') | KeyCode::Char('y') | KeyCode::Char('Y') => {
                if let Some((prof, sess)) =
                    state.selected_session().map(|(p, s)| (p.clone(), s.clone()))
                {
                    let cmd_str = format_resume_command_string(&prof, &sess, None);
                    match copy_to_clipboard(&cmd_str, None) {
                        Ok(()) => {
                            state.set_info_toast(format!("Copied: {cmd_str}"));
                        }
                        Err(e) => {
                            state.set_info_toast(format!(
                                "Clipboard error: {}",
                                redact_sensitive_text(&e.to_string(), 80)
                            ));
                        }
                    }
                }
            }
            KeyCode::Char('r') | KeyCode::Char('R') => return KeyAction::RefreshQuota,
            KeyCode::Char('f') | KeyCode::Char('F') => {
                state.toggle_filter();
                persist_prefs(state);
            }
            KeyCode::Char('i') | KeyCode::Char('I') => {
                state.cycle_interval();
                persist_prefs(state);
            }
            _ => {}
        },
        TuiTab::Analytics => match key.code {
            KeyCode::Char('w') | KeyCode::Char('W') => state.cycle_analytics_window(),
            KeyCode::Char('p') | KeyCode::Char('P') => state.cycle_analytics_profile_filter(),
            KeyCode::Char('r') | KeyCode::Char('R') => return KeyAction::RefreshAnalytics,
            _ => {}
        },
        TuiTab::Sessions => {
            let list_len = state.cached_audit_indices.len();
            match key.code {
                KeyCode::Char('/') => {
                    state.inspector_expanded = false;
                    state.sessions_search_active = true;
                }
                KeyCode::Down | KeyCode::Char('j') if list_len > 0 => {
                    state.sessions_selected_idx = (state.sessions_selected_idx + 1) % list_len;
                    state.reset_inspector();
                }
                KeyCode::Up | KeyCode::Char('k') if list_len > 0 => {
                    state.sessions_selected_idx = if state.sessions_selected_idx == 0 {
                        list_len - 1
                    } else {
                        state.sessions_selected_idx - 1
                    };
                    state.reset_inspector();
                }
                KeyCode::Home | KeyCode::Char('g') if list_len > 0 => {
                    state.sessions_selected_idx = 0;
                    state.reset_inspector();
                }
                KeyCode::End | KeyCode::Char('G') if list_len > 0 => {
                    state.sessions_selected_idx = list_len - 1;
                    state.reset_inspector();
                }
                KeyCode::PageDown | KeyCode::Char('J') => {
                    state.inspector_scroll = state.inspector_scroll.saturating_add(4);
                }
                KeyCode::PageUp | KeyCode::Char('K') => {
                    state.inspector_scroll = state.inspector_scroll.saturating_sub(4);
                }
                KeyCode::Char(' ') | KeyCode::Enter => {
                    state.inspector_expanded = !state.inspector_expanded;
                    state.ensure_selected_diagnostics();
                }
                KeyCode::Char('f') | KeyCode::Char('F') => state.cycle_sessions_filter(),
                KeyCode::Char('o') | KeyCode::Char('O') => state.cycle_sessions_sort(),
                KeyCode::Char('w') | KeyCode::Char('W') => state.cycle_analytics_window(),
                KeyCode::Char('p') | KeyCode::Char('P') => state.cycle_analytics_profile_filter(),
                KeyCode::Char('r') | KeyCode::Char('R') => return KeyAction::RefreshAnalytics,
                _ => {}
            }
        }
    }

    KeyAction::Continue
}

pub fn run_live_tui(collector: &Arc<QuotaCollector>, config: AppConfig) -> io::Result<()> {
    let cached = collector.load_cached();
    let profiles = collector.profiles().to_vec();
    let mut state = DashboardState::new(profiles, config, cached);
    state.update_reset_events(collector.load_reset_events());

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let _guard = TerminalCleanupGuard;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let (quota_tx, quota_rx) = mpsc::channel::<Vec<AccountSnapshot>>();
    let quota_sync_flag = Arc::new(AtomicBool::new(false));
    let (analytics_tx, analytics_rx) = mpsc::channel::<Vec<RolledUpSession>>();
    let analytics_sync_flag = Arc::new(AtomicBool::new(false));
    let analytics_store = Arc::new(Mutex::new(load_analytics_cache_store(None)));

    if spawn_sync_worker(collector, &quota_sync_flag, &quota_tx, true) {
        state.is_syncing = true;
    }
    if spawn_analytics_worker(
        &state.profiles,
        state.config.alert_thresholds.clone(),
        &analytics_store,
        &analytics_sync_flag,
        &analytics_tx,
    ) {
        state.analytics_syncing = true;
    }

    let mut needs_redraw = true;
    let mut last_draw_sec: u64 = 0;

    loop {
        while let Ok(results) = quota_rx.try_recv() {
            state.update_quota_snapshots(results);
            let new_events = collector.drain_new_reset_events();
            state.update_reset_events(collector.load_reset_events());
            if let Some(toast) = build_reset_burst_alert(
                &new_events,
                &state.cached_global_clusters,
                state.profiles.len(),
            ) {
                state.toast = Some(toast);
                let mut bell_out = io::stdout();
                let _ = bell_out.write_all(b"\x07");
                let _ = bell_out.flush();
            }
            state.last_sync_epoch = now_epoch_secs();
            state.next_poll_epoch = state.last_sync_epoch + state.config.poll_interval as f64;
            state.is_syncing = quota_sync_flag.load(Ordering::SeqCst);
            needs_redraw = true;
        }

        while let Ok(rolled) = analytics_rx.try_recv() {
            state.update_analytics_data(rolled);
            state.analytics_syncing = analytics_sync_flag.load(Ordering::SeqCst);
            needs_redraw = true;
        }

        let now = now_epoch_secs();
        let now_sec = now.max(0.0) as u64;
        if now_sec != last_draw_sec {
            needs_redraw = true;
        }
        if state.refresh_reset_caches_if_stale(now) {
            needs_redraw = true;
        }
        if state.toast.as_ref().is_some_and(ToastMessage::is_expired) {
            state.toast = None;
            needs_redraw = true;
        }

        let mut should_poll_quota = now >= state.next_poll_epoch;
        for snap in state.snapshots.values() {
            if !snap.ok {
                continue;
            }
            for (_, bucket) in snap.all_buckets(false) {
                if let Some(rep) = bucket.reset_epoch {
                    if !bucket.is_full() {
                        let key = (
                            snap.profile_id.clone(),
                            bucket.id.clone(),
                            rep.trunc() as i64,
                        );
                        if now >= rep && !state.expired_triggered.contains(&key) {
                            if state.expired_triggered.len() >= 256 {
                                prune_expired_triggered(&mut state.expired_triggered, now);
                            }
                            state.expired_triggered.insert(key);
                            should_poll_quota = true;
                        }
                    }
                }
            }
        }

        if should_poll_quota && !state.is_syncing {
            state.next_poll_epoch = now + state.config.poll_interval as f64;
            if spawn_sync_worker(collector, &quota_sync_flag, &quota_tx, true) {
                state.is_syncing = true;
                needs_redraw = true;
            }
        }

        if now >= state.next_analytics_epoch && !state.analytics_syncing {
            state.next_analytics_epoch = now + state.config.analytics_refresh_secs as f64;
            if spawn_analytics_worker(
                &state.profiles,
                state.config.alert_thresholds.clone(),
                &analytics_store,
                &analytics_sync_flag,
                &analytics_tx,
            ) {
                state.analytics_syncing = true;
                needs_redraw = true;
            }
        }

        if state.active_tab == TuiTab::Sessions {
            state.ensure_selected_diagnostics();
        }
        if needs_redraw {
            terminal.draw(|frame| render_dashboard(frame, &state))?;
            needs_redraw = false;
            last_draw_sec = now_sec;
        }

        if event::poll(Duration::from_millis(250))? {
            match event::read()? {
                Event::Resize(_, _) => {
                    needs_redraw = true;
                }
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    needs_redraw = true;
                    match handle_tui_key(&mut state, key) {
                        KeyAction::Continue => {}
                        KeyAction::Quit => break,
                        KeyAction::RefreshQuota => {
                            if state.is_syncing {
                                state.set_info_toast("Syncing data, please wait...");
                            } else if spawn_sync_worker(
                                collector,
                                &quota_sync_flag,
                                &quota_tx,
                                false,
                            ) {
                                state.is_syncing = true;
                                state.set_info_toast("Refreshing quota...");
                            }
                        }
                        KeyAction::RefreshAnalytics => {
                            if spawn_analytics_worker(
                                &state.profiles,
                                state.config.alert_thresholds.clone(),
                                &analytics_store,
                                &analytics_sync_flag,
                                &analytics_tx,
                            ) {
                                state.analytics_syncing = true;
                                state.set_info_toast("Refreshing local telemetry...");
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::GroupQuota;
    use crate::resets::RESET_EVENTS_SCHEMA_VERSION;
    use ratatui::backend::TestBackend;

    fn sample_profiles() -> Vec<ProfileSpec> {
        vec![
            ProfileSpec {
                id: "work".to_string(),
                label: "Work".to_string(),
                command_hint: "agy-work".to_string(),
                mode: "host".to_string(),
                home_dir: "/tmp/work".to_string(),
                container: None,
            },
            ProfileSpec {
                id: "pro".to_string(),
                label: "Pro".to_string(),
                command_hint: "agy-pro".to_string(),
                mode: "isolated_home".to_string(),
                home_dir: "/tmp/pro".to_string(),
                container: None,
            },
            ProfileSpec {
                id: "alt".to_string(),
                label: "Alt".to_string(),
                command_hint: "agy-alt".to_string(),
                mode: "isolated_home".to_string(),
                home_dir: "/tmp/alt".to_string(),
                container: None,
            },
        ]
    }

    fn sample_snapshot(profile_id: &str, label: &str, now: f64) -> AccountSnapshot {
        AccountSnapshot {
            profile_id: profile_id.to_string(),
            label: label.to_string(),
            command_hint: format!("agy-{profile_id}"),
            mode: "isolated_home".to_string(),
            ok: true,
            fetched_at_epoch: now,
            groups: vec![
                GroupQuota {
                    name: "Gemini Models".to_string(),
                    buckets: vec![
                        BucketQuota {
                            id: "g-5h".to_string(),
                            name: "5h Limit".to_string(),
                            window: "5h".to_string(),
                            remaining_fraction: 1.0,
                            reset_time_iso: String::new(),
                            reset_epoch: Some(now + 10_800.0),
                        },
                        BucketQuota {
                            id: "g-wk".to_string(),
                            name: "Weekly Limit".to_string(),
                            window: "weekly".to_string(),
                            remaining_fraction: 0.99,
                            reset_time_iso: String::new(),
                            reset_epoch: Some(now + 4.0 * 86_400.0 + 18.0 * 3_600.0 + 22.0 * 60.0),
                        },
                    ],
                },
                GroupQuota {
                    name: "Gemini 4 Argon".to_string(),
                    buckets: vec![BucketQuota {
                        id: "a-wk".to_string(),
                        name: "Weekly Limit".to_string(),
                        window: "weekly".to_string(),
                        remaining_fraction: 0.88,
                        reset_time_iso: String::new(),
                        reset_epoch: Some(now + 4.0 * 86_400.0 + 18.0 * 3_600.0 + 22.0 * 60.0),
                    }],
                },
            ],
            error: String::new(),
            recent_sessions: Vec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_reset(
        id: &str,
        profile_id: &str,
        label: &str,
        group_name: &str,
        bucket_id: &str,
        prev_frac: f64,
        new_frac: f64,
        prev_reset: Option<f64>,
        new_reset: Option<f64>,
        prev_fetched: f64,
        detected_at: f64,
    ) -> ResetEvent {
        ResetEvent {
            schema_version: RESET_EVENTS_SCHEMA_VERSION,
            event_id: id.to_string(),
            profile_id: profile_id.to_string(),
            label: label.to_string(),
            group_name: group_name.to_string(),
            bucket_id: bucket_id.to_string(),
            prev_fraction: prev_frac,
            new_fraction: new_frac,
            prev_reset_epoch: prev_reset,
            new_reset_epoch: new_reset,
            prev_fetched_at_epoch: prev_fetched,
            detected_at_epoch: detected_at,
        }
    }

    fn buffer_to_lines(term: &Terminal<TestBackend>) -> Vec<String> {
        let buf = term.backend().buffer();
        (0..buf.area.height)
            .map(|y| {
                let mut line = String::with_capacity(buf.area.width as usize);
                for x in 0..buf.area.width {
                    if let Some(cell) = buf.cell((x, y)) {
                        line.push_str(cell.symbol());
                    }
                }
                line
            })
            .collect()
    }

    fn render_to_string(state: &DashboardState, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut term = Terminal::new(backend).expect("create test terminal");
        term.draw(|frame| render_dashboard(frame, state))
            .expect("draw dashboard");
        buffer_to_lines(&term).join("\n")
    }

    fn line_to_string(line: &Line<'_>) -> String {
        line.spans.iter().map(|s| s.content.as_ref()).collect()
    }

    #[test]
    fn test_quota_tab_zero_early_resets_has_no_strip_or_badges() {
        let now = now_epoch_secs();
        let profiles = sample_profiles();
        let snaps = vec![sample_snapshot("work", "Work", now)];
        let state = DashboardState::new(profiles, AppConfig::default(), snaps);
        for (w, h) in [(80, 24), (100, 30), (120, 36), (160, 45)] {
            let out = render_to_string(&state, w, h);
            assert!(!out.contains("EARLY RESETS"), "unexpected strip at {w}x{h}: {out}");
            assert!(!out.contains("BONUS 7d"), "unexpected bonus badge at {w}x{h}: {out}");
            assert!(!out.contains(" EARLY "), "unexpected card pill at {w}x{h}: {out}");
            assert!(!out.contains("Resets"), "4th tab should be gone at {w}x{h}: {out}");
        }
    }

    #[test]
    fn test_quota_tab_early_strip_cap_48h_badges_and_bonus_waves() {
        let now = now_epoch_secs();
        let profiles = sample_profiles();
        let snaps = vec![
            sample_snapshot("work", "Work", now),
            sample_snapshot("pro", "Pro", now),
            sample_snapshot("alt", "Alt", now),
        ];
        let mut state = DashboardState::new(profiles, AppConfig::default(), snaps);

        // 5 events in 7d forming 2 bonus waves:
        // Wave 1 (~2h ago): 3 accounts together (GLOBAL 3/3)
        // Wave 2 (~3d ago): 2 events (one 3d ago, one 3d+2m ago)
        let events = vec![
            make_reset("w1a", "work", "Work", "Gemini Models", "g-wk", 0.65, 1.0, Some(now + 3.0 * 86_400.0), Some(now + 3.0 * 86_400.0), now - 9_000.0, now - 7_200.0),
            make_reset("w1b", "pro", "Pro", "Gemini Models", "g-wk", 0.70, 1.0, Some(now + 3.0 * 86_400.0), Some(now + 3.0 * 86_400.0), now - 7_500.0, now - 7_100.0),
            make_reset("w1c", "alt", "Alt", "Gemini Models", "g-wk", 0.87, 1.0, Some(now + 3.0 * 86_400.0), Some(now + 3.0 * 86_400.0), now - 7_400.0, now - 7_000.0),
            make_reset("w2a", "work", "Work", "Gemini 4 Argon", "a-wk", 0.40, 0.99, Some(now + 86_400.0), Some(now + 5.0 * 86_400.0), now - 3.0 * 86_400.0 - 120.0, now - 3.0 * 86_400.0),
            make_reset("w2b", "pro", "Pro", "Gemini 4 Argon", "a-wk", 0.50, 0.99, Some(now + 86_400.0), Some(now + 5.0 * 86_400.0), now - 3.0 * 86_400.0 - 240.0, now - 3.0 * 86_400.0 - 120.0),
        ];
        state.update_reset_events_at(events, now);
        assert_eq!(state.cached_early_48h_count, 3);
        assert_eq!(state.cached_bonus_waves_7d, 2);
        assert_eq!(state.cached_early_7d_indices.len(), 5);

        // 80x24: banner badge compact, strip hidden so cards stay generous.
        let out_80 = render_to_string(&state, 80, 24);
        assert!(out_80.contains("EARLY:3 · 7d:2x"), "80x24 banner badge missing: {out_80}");
        assert!(!out_80.contains("EARLY RESETS ("), "80x24 should omit strip: {out_80}");

        // 100x30, 120x36, 160x45: full banner badge, card GLOBAL pill, inline % + age, max 3 strip rows.
        for (w, h) in [(100, 30), (120, 36), (160, 45)] {
            let out = render_to_string(&state, w, h);
            assert!(out.contains("GLOBAL: 3/3 (48h)"), "{w}x{h} missing GLOBAL banner: {out}");
            assert!(out.contains("BONUS 7d: 2x"), "{w}x{h} missing BONUS 7d: {out}");
            assert!(out.contains(" GLOBAL "), "{w}x{h} missing card pill: {out}");
            assert!(
                out.contains("EARLY RESETS (7d: 2 bonus · 3/5 events)"),
                "{w}x{h} missing strip title: {out}"
            );
            assert!(out.contains("[GLOBAL 3/3]"), "{w}x{h} missing strip GLOBAL tag: {out}");
            assert!(!out.contains("w2a"), "{w}x{h} exceeded 3 strip rows");
            assert!(
                out.contains("+35%") || out.contains("G:+35%"),
                "{w}x{h} missing inline delta cue: {out}"
            );
        }

        // 1 single solo early reset omits redundant "events" suffix when waves == total.
        let solo = vec![make_reset("solo1", "work", "Work", "Gemini Models", "g-wk", 0.65, 1.0, Some(now + 86_400.0), Some(now + 86_400.0), now - 300.0, now - 120.0)];
        state.update_reset_events_at(solo, now);
        let out_solo = render_to_string(&state, 120, 36);
        assert!(out_solo.contains("EARLY: 1 (48h)  │  BONUS 7d: 1x"), "missing solo banner: {out_solo}");
        assert!(out_solo.contains("EARLY RESETS (7d: 1 bonus)"), "unexpected events suffix: {out_solo}");
        assert!(out_solo.contains("[EARLY]"), "missing [EARLY] strip row: {out_solo}");
    }

    #[test]
    fn test_quota_inline_cue_breakpoints_and_card_title_fit() {
        let now = now_epoch_secs();
        let pal = palette_for_theme("tokyo-night");
        let bucket = BucketQuota {
            id: "a-wk".to_string(),
            name: "Weekly Limit".to_string(),
            window: "weekly".to_string(),
            remaining_fraction: 0.99,
            reset_time_iso: String::new(),
            reset_epoch: Some(now + 4.0 * 86_400.0 + 18.0 * 3_600.0 + 22.0 * 60.0),
        };
        let early = make_reset(
            "e1", "work", "Work", "Gemini 4 Argon", "a-wk",
            0.64, 0.99, Some(now + 3.0 * 86_400.0), bucket.reset_epoch,
            now - 7_500.0, now - 7_200.0,
        );

        let now_local = Local::now();
        for (inner_w, expect_sub) in [
            (30usize, "E:2h"),
            (38usize, "E:+35% 2h"),
            (46usize, "E:+35% 2h"),
            (62usize, "Early +35% 2h ago"),
        ] {
            let txt = line_to_string(&build_reset_line(&bucket, now, now_local, inner_w, Some(&early), false, &pal));
            assert!(txt.contains(expect_sub), "inner_w={inner_w}: expected {expect_sub:?} in {txt:?}");
            assert!(txt.chars().count() <= inner_w, "inner_w={inner_w}: wrapped: {txt:?}");
        }
        let g_wide = line_to_string(&build_reset_line(&bucket, now, now_local, 62, Some(&early), true, &pal));
        assert!(g_wide.contains("Global +35% 2h ago") && g_wide.chars().count() <= 62);

        // Regression: strip and inline card line must both round endpoints via format_delta_pct (+1%, never +2%).
        let bounce_ev = make_reset(
            "e-bounce", "work", "Work", "Gemini Models", "gemini-weekly",
            0.729_062_378_406_524_7, 0.744_313_716_888_427_7,
            bucket.reset_epoch, bucket.reset_epoch, now - 7_325.0, now - 7_200.0,
        );
        let mut bounce_state = DashboardState::new(sample_profiles(), AppConfig::default(), vec![sample_snapshot("work", "Work", now)]);
        bounce_state.update_reset_events_at(vec![bounce_ev.clone()], now);
        let strip_out = render_to_string(&bounce_state, 120, 30);
        assert!(strip_out.contains("73%→74% (+1%)") && !strip_out.contains("+2%"), "strip mismatch: {strip_out:?}");
        for (inner_w, expect_sub) in [(46usize, "E:+1% 2h"), (62usize, "Early +1% 2h ago")] {
            let line = line_to_string(&build_reset_line(&bucket, now, now_local, inner_w, Some(&bounce_ev), false, &pal));
            assert!(line.contains(expect_sub) && !line.contains("+2%"), "inner_w={inner_w}: {line:?}");
        }

        let due_bucket = BucketQuota { reset_epoch: Some(now - 5.0), ..bucket.clone() };
        for inner_w in [28usize, 30] {
            let txt = line_to_string(&build_reset_line(&due_bucket, now, now_local, inner_w, Some(&early), true, &pal));
            assert!(txt.contains("Due") && txt.chars().count() <= inner_w, "Due wrap at {inner_w}: {txt:?}");
        }
        let plain34 = line_to_string(&build_reset_line(&bucket, now, now_local, 34, None, false, &pal));
        assert!(plain34.chars().count() <= 34, "plain wrapped at 34: {plain34:?}");

        // Card title reserves GLOBAL pill at 36, 40, 42 cols even while syncing.
        let profiles = sample_profiles();
        let snap = sample_snapshot("work", "Work Account Long Name", now);
        let badge_val = Some(GlobalClusterInfo { distinct_profiles: 2, total_profiles: 3 });
        let empty_clusters = BTreeMap::new();
        let empty_b48 = BTreeMap::new();
        for card_w in [36u16, 40, 42] {
            let backend = TestBackend::new(card_w, 12);
            let mut t = Terminal::new(backend).expect("create card term");
            t.draw(|f| {
                render_account_card(
                    f, Rect::new(0, 0, card_w, 12), 1, &profiles[0], Some(&snap), None,
                    Some(&badge_val), &empty_clusters, &empty_b48, now, now_local, false, true, true, true, 0, &pal,
                );
            }).expect("draw card");
            let title_row = buffer_to_lines(&t)[0].clone();
            assert!(title_row.contains("GLOBAL"), "card_w={card_w}: GLOBAL clipped: {title_row:?}");
        }
    }

    #[test]
    fn test_toast_burst_72c_no_f4_cta_and_preserves_alert() {
        let now = 1_700_000_000.0;
        assert_eq!(ToastKind::Info.default_ttl(), Duration::from_secs(3));
        assert_eq!(ToastKind::ResetEarly.default_ttl(), Duration::from_secs(8));
        assert_eq!(ToastKind::ResetGlobal.default_ttl(), Duration::from_secs(8));

        let empty_clusters = BTreeMap::new();
        let e1 = make_reset("e1", "work", "Work Very Long Account Profile Name For Truncation Check", "Gemini 4 Argon", "a-wk", 0.18, 0.99, Some(now + 3.0 * 86_400.0), Some(now + 7.0 * 86_400.0), now - 120.0, now);
        let a_early = build_reset_burst_alert(std::slice::from_ref(&e1), &empty_clusters, 3).expect("early alert");
        assert_eq!(a_early.kind, ToastKind::ResetEarly);
        assert!(a_early.text.chars().count() <= TOAST_MAX_CHARS);
        assert!(!a_early.text.contains("F4 Resets"));

        let eg = make_reset("eg", "pro", "Pro", "Gemini 4 Argon", "a-wk", 0.20, 1.0, Some(now + 2.0 * 86_400.0), Some(now + 7.0 * 86_400.0), now - 120.0, now + 60.0);
        let esolo = make_reset("es", "alt", "Alt", "Claude & GPT", "c-wk", 0.30, 1.0, Some(now + 2.0 * 86_400.0), Some(now + 7.0 * 86_400.0), now - 120.0, now + 90.0);
        let clusters = correlate_global_resets(&[e1.clone(), eg.clone(), esolo.clone()], 3);
        let a_global = build_reset_burst_alert(&[e1, eg, esolo], &clusters, 3).expect("global burst");
        assert_eq!(a_global.kind, ToastKind::ResetGlobal);
        assert!(a_global.text.contains("GLOBAL (2/3): 3 weekly resets (3 profiles)"));
        assert!(!a_global.text.contains("F4 Resets"));
        assert!(a_global.text.chars().count() <= TOAST_MAX_CHARS);

        let mut state = DashboardState::new(sample_profiles(), AppConfig::default(), Vec::new());
        state.toast = Some(a_global);
        let rendered = render_to_string(&state, 120, 24);
        assert!(rendered.contains(" GLOBAL (2/3)  3 weekly resets (3 profiles)"));
        state.set_info_toast("Syncing data...");
        assert_eq!(state.toast.as_ref().map(|t| t.kind), Some(ToastKind::ResetGlobal));
    }

    #[test]
    fn test_three_tab_header_latte_contrast_and_minute_rollover() {
        let now = 1_700_000_000.0;
        let cfg = AppConfig {
            theme: "catppuccin-latte".to_string(),
            ..AppConfig::default()
        };
        let mut state = DashboardState::new(
            sample_profiles(),
            cfg,
            vec![sample_snapshot("work", "Work", now)],
        );
        state.cached_live_count = 9;
        state.update_reset_events_at(
            vec![make_reset("e1", "work", "Work", "Gemini 4 Argon", "a-wk", 0.2, 1.0, Some(now + 86_400.0), Some(now + 7.0 * 86_400.0), now - 120.0, now)],
            now,
        );
        for w in [80u16, 100, 120, 160] {
            let out = render_to_string(&state, w, 30);
            let hdr = out.lines().next().unwrap_or("");
            assert!(
                hdr.contains("Quota") && hdr.contains("Analytics") && hdr.contains("Sessions (9)") && !hdr.contains("Resets"),
                "w={w}: header wrong: {hdr:?}"
            );
            assert!(out.contains("EARLY RESETS"), "w={w}: strip missing on catppuccin-latte");
        }

        // Verify palette contrast for catppuccin-latte strip/pills.
        let pal = palette_for_theme("catppuccin-latte");
        assert_ne!(pal.purple, pal.panel_bg);
        assert_ne!(pal.accent, pal.panel_bg);
        assert_ne!(pal.bg, pal.purple);

        // 3-tab key cycling and F4 ignored.
        let press = |code| KeyEvent::new(code, KeyModifiers::NONE);
        assert!(matches!(handle_tui_key(&mut state, press(KeyCode::F(4))), KeyAction::Continue));
        assert_eq!(state.active_tab, TuiTab::Quota);
        handle_tui_key(&mut state, press(KeyCode::Char('[')));
        assert_eq!(state.active_tab, TuiTab::Sessions);
        handle_tui_key(&mut state, press(KeyCode::Char(']')));
        assert_eq!(state.active_tab, TuiTab::Quota);

        // Minute rollover drops 48h badge/cue after 48h+, drops 7d strip after 7d+.
        assert!(!state.refresh_reset_caches_if_stale(now + 10.0));
        assert!(state.refresh_reset_caches_if_stale(now + 61.0));
        assert_eq!(state.cached_early_48h_count, 1);
        assert!(state.refresh_reset_caches_if_stale(now + 2.0 * 86_400.0 + 60.0));
        assert_eq!(state.cached_early_48h_count, 0);
        assert!(state.cached_bucket_resets_48h.is_empty());
        assert_eq!(state.cached_early_7d_indices.len(), 1);
        assert!(state.refresh_reset_caches_if_stale(now + 7.0 * 86_400.0 + 60.0));
        assert!(state.cached_early_7d_indices.is_empty());
        assert_eq!(state.cached_bonus_waves_7d, 0);
    }

    #[test]
    fn test_diag_cache_lru_and_expired_triggered_prune() {
        let mut state = DashboardState::new(sample_profiles(), AppConfig::default(), Vec::new());
        state.store_diag_cache_with_meta(
            "cid-0".to_string(),
            Some(("work".to_string(), 100)),
            10,
            SessionDiagnostics::default(),
        );
        for i in 1..DIAG_CACHE_CAP {
            state.store_diag_cache(format!("cid-{i}"), 10, SessionDiagnostics::default());
        }
        // Promote cid-0 so cid-1 becomes oldest and is evicted instead of cid-0.
        state.promote_diag_cache_lru("cid-0");
        state.store_diag_cache("cid-new".to_string(), 10, SessionDiagnostics::default());
        assert!(state.diag_cache.contains_key("cid-0"));
        assert!(!state.diag_cache.contains_key("cid-1"));
        assert!(state.diag_cache.contains_key("cid-new"));

        // prune_expired_triggered drops >1h old entries while keeping recent ones.
        let now = 1_700_010_000.0;
        let mut set = BTreeSet::new();
        for i in 0..200i64 {
            set.insert(("work".to_string(), format!("old-{i}"), now as i64 - 7_200 + i));
        }
        for i in 0..60i64 {
            set.insert(("work".to_string(), format!("rec-{i}"), now as i64 - 600 + i));
        }
        prune_expired_triggered(&mut set, now);
        assert_eq!(set.len(), 60);
        assert!(set.iter().all(|(_, id, _)| id.starts_with("rec-")));

        // When >=256 entries are all recent, prune keeps newest 128.
        let mut recent_only = BTreeSet::new();
        for i in 0..260i64 {
            recent_only.insert(("work".to_string(), format!("r-{i}"), now as i64 - 500 + i));
        }
        prune_expired_triggered(&mut recent_only, now);
        assert_eq!(recent_only.len(), 128);
        assert!(recent_only.contains(&("work".to_string(), "r-259".to_string(), now as i64 - 241)));
        assert!(!recent_only.contains(&("work".to_string(), "r-0".to_string(), now as i64 - 500)));

        // Shared helpers sanity checks.
        assert_eq!(truncate_chars("abcdef", 4), "abc…");
        assert_eq!(pad_right("ab", 5), "ab   ");
        assert_eq!(pad_right("abcdef", 4), "abc…");
        assert_eq!(format_delta_pct(0.2, 0.55), "+35%");
        assert_eq!(format_delta_pct(0.5, 0.5), "0%");
        assert_eq!(format_delta_pct(0.6, 0.4), "-20%");
        assert_eq!(crate::models::format_relative_short(f64::NAN, now), "—");
        assert_eq!(crate::models::format_relative_short(now - 90.0, now), "1m");
    }
}
