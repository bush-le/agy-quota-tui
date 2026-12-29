//! Interactive `ratatui` + `crossterm` 4-Tab Minimalist Live TUI (`agy-top`).
//!
//! Tabs (switch with `[` / `]` or `F1`-`F4`):
//! 1. `Quota` — Multi-account quota cards with compact 7d telemetry/live badges + recent sessions.
//! 2. `Analytics` — Token/cache/score KPIs, model/project/profile breakdowns, flags, and 7d trend.
//! 3. `Sessions` — Filterable audit table (`All` / `Flagged` / `Live`) with inline split-pane inspector.
//! 4. `Resets` — Persistent quota reset history (`Early`, `Global`, `Scheduled`, `Shift`) with detection windows.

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

use chrono::{DateTime, Local, Utc};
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
    AnalyticsOverview, RolledUpSession, RulePriority, TimeWindow,
};
use crate::collector::{compute_recommendations, QuotaCollector};
use crate::models::{
    format_epoch_hms, now_epoch_secs, safe_epoch, safe_fraction, AccountSnapshot,
    BestAccountRecommendation, BucketQuota, ProfileSpec, SessionSummary,
};
use crate::profiles::{save_user_preferences, AppConfig, ALLOWED_THEMES};
use crate::resets::{
    correlate_global_resets, count_global_clusters, filter_resets, format_detection_window,
    format_relative_ago, is_likely_auto_prime, should_alert_on_reset, BaselineKey,
    GlobalClusterInfo, ResetEvent, ResetKind,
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
const RESET_BADGE_24H_SECS: f64 = 86_400.0;
const RESET_INLINE_48H_SECS: f64 = 2.0 * 86_400.0;
const RESET_GAP_WARN_SECS: f64 = 900.0; // 15 minutes
const TOAST_MAX_CHARS: usize = 72;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiTab {
    Quota,
    Analytics,
    Sessions,
    Resets,
}

impl TuiTab {
    pub const ALL: [TuiTab; 4] = [Self::Quota, Self::Analytics, Self::Sessions, Self::Resets];

    pub fn label(self) -> &'static str {
        match self {
            Self::Quota => "Quota",
            Self::Analytics => "Analytics",
            Self::Sessions => "Sessions",
            Self::Resets => "Resets",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Quota => Self::Analytics,
            Self::Analytics => Self::Sessions,
            Self::Sessions => Self::Resets,
            Self::Resets => Self::Quota,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Quota => Self::Resets,
            Self::Analytics => Self::Quota,
            Self::Sessions => Self::Analytics,
            Self::Resets => Self::Sessions,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastKind {
    Info,
    ResetScheduled,
    ResetEarly,
    ResetGlobal,
}

impl ToastKind {
    pub fn default_ttl(self) -> Duration {
        match self {
            Self::Info => Duration::from_secs(3),
            Self::ResetScheduled => Duration::from_secs(6),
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResetKpis {
    pub total: usize,
    pub early: usize,
    pub scheduled: usize,
    pub shift: usize,
    pub global_clusters: usize,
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
    inspector_diag_mtime: u64,
    pub diag_cache: BTreeMap<String, (u64, SessionDiagnostics)>,
    diag_cache_order: VecDeque<String>,
    pub inspector_scroll: u16,
    pub inspector_expanded: bool,

    // Persistent quota reset detection state
    pub reset_events: Vec<ResetEvent>,
    pub resets_early_only: bool,
    pub resets_selected_idx: usize,

    // Memoized derived views (recomputed only on data/filter change, never per frame)
    pub cached_recommendations: Vec<BestAccountRecommendation>,
    pub cached_top_profile_ids: BTreeSet<String>,
    pub cached_profile_7d_badges: BTreeMap<String, (String, bool)>,
    pub cached_overview: AnalyticsOverview,
    pub cached_audit_indices: Vec<usize>,
    pub cached_live_count: usize,
    pub cached_global_clusters: BTreeMap<String, GlobalClusterInfo>,
    pub cached_reset_indices: Vec<usize>,
    pub cached_reset_kpis: ResetKpis,
    pub cached_early_24h_count: usize,
    pub cached_early_24h_global: Option<GlobalClusterInfo>,
    pub cached_bucket_resets_48h: BTreeMap<BaselineKey, ResetEvent>,
    pub cached_bucket_sched_wk_48h: BTreeMap<BaselineKey, ResetEvent>,
    pub cached_profile_early_24h: BTreeMap<String, Option<GlobalClusterInfo>>,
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
            inspector_diag_mtime: 0,
            diag_cache: BTreeMap::new(),
            diag_cache_order: VecDeque::new(),
            inspector_scroll: 0,
            inspector_expanded: false,
            reset_events: Vec::new(),
            resets_early_only: false,
            resets_selected_idx: 0,
            cached_recommendations: Vec::new(),
            cached_top_profile_ids: BTreeSet::new(),
            cached_profile_7d_badges: BTreeMap::new(),
            cached_overview: compute_overview(&[], TimeWindow::D7),
            cached_audit_indices: Vec::new(),
            cached_live_count: 0,
            cached_global_clusters: BTreeMap::new(),
            cached_reset_indices: Vec::new(),
            cached_reset_kpis: ResetKpis::default(),
            cached_early_24h_count: 0,
            cached_early_24h_global: None,
            cached_bucket_resets_48h: BTreeMap::new(),
            cached_bucket_sched_wk_48h: BTreeMap::new(),
            cached_profile_early_24h: BTreeMap::new(),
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

    /// Recompute all memoized reset caches (correlations, filtered list, KPIs, 24h/48h cues).
    pub fn recompute_reset_caches(&mut self, now_epoch: f64) {
        self.last_reset_cache_min = (now_epoch.max(0.0) / 60.0) as i64;
        self.cached_global_clusters =
            correlate_global_resets(&self.reset_events, self.profiles.len());

        // Map event_id -> index so we reuse `resets::filter_resets` directly without raw pointers.
        let idx_by_id: BTreeMap<&str, usize> = self
            .reset_events
            .iter()
            .enumerate()
            .map(|(i, e)| (e.event_id.as_str(), i))
            .collect();
        let filtered = filter_resets(
            &self.reset_events,
            self.analytics_window,
            self.analytics_profile_filter.as_deref(),
            self.resets_early_only,
            now_epoch,
        );
        let mut indices = Vec::with_capacity(filtered.len());
        let mut kpis = ResetKpis {
            total: filtered.len(),
            ..ResetKpis::default()
        };
        for ev in &filtered {
            if let Some(&idx) = idx_by_id.get(ev.event_id.as_str()) {
                indices.push(idx);
            }
            match ev.kind {
                ResetKind::Early => kpis.early += 1,
                ResetKind::Scheduled => kpis.scheduled += 1,
                ResetKind::Shift => kpis.shift += 1,
            }
        }
        kpis.global_clusters = count_global_clusters(&filtered, &self.cached_global_clusters);
        self.cached_reset_indices = indices;
        self.cached_reset_kpis = kpis;

        if !self.cached_reset_indices.is_empty() {
            self.resets_selected_idx = self
                .resets_selected_idx
                .min(self.cached_reset_indices.len() - 1);
        } else {
            self.resets_selected_idx = 0;
        }

        // Unfiltered 24h badges & 48h inline bucket cues across all reset events.
        let mut early_24h_count = 0usize;
        let mut early_24h_global: Option<GlobalClusterInfo> = None;
        let mut profile_early_24h: BTreeMap<String, Option<GlobalClusterInfo>> = BTreeMap::new();
        let mut bucket_early_48h: BTreeMap<BaselineKey, ResetEvent> = BTreeMap::new();
        let mut bucket_sched_wk_48h: BTreeMap<BaselineKey, ResetEvent> = BTreeMap::new();

        for ev in &self.reset_events {
            let age_secs = now_epoch - ev.detected_at_epoch;
            let key = (
                ev.profile_id.clone(),
                ev.group_name.clone(),
                ev.bucket_id.clone(),
            );
            match ev.kind {
                ResetKind::Early => {
                    if age_secs <= RESET_BADGE_24H_SECS {
                        early_24h_count += 1;
                        let cl = self.cached_global_clusters.get(&ev.event_id).copied();
                        if let Some(info) = cl {
                            early_24h_global = match early_24h_global {
                                Some(cur)
                                    if (cur.distinct_profiles, cur.total_profiles)
                                        >= (info.distinct_profiles, info.total_profiles) =>
                                {
                                    Some(cur)
                                }
                                _ => Some(info),
                            };
                        }
                        profile_early_24h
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
                    }
                    if age_secs <= RESET_INLINE_48H_SECS {
                        insert_newest_event(&mut bucket_early_48h, key, ev);
                    }
                }
                ResetKind::Scheduled => {
                    if ev.window.eq_ignore_ascii_case("weekly") && age_secs <= RESET_INLINE_48H_SECS
                    {
                        insert_newest_event(&mut bucket_sched_wk_48h, key, ev);
                    }
                }
                ResetKind::Shift => {}
            }
        }

        self.cached_early_24h_count = early_24h_count;
        self.cached_early_24h_global = early_24h_global;
        self.cached_profile_early_24h = profile_early_24h;
        self.cached_bucket_resets_48h = bucket_early_48h;
        self.cached_bucket_sched_wk_48h = bucket_sched_wk_48h;
    }

    pub fn cycle_resets_early_only(&mut self) {
        self.resets_early_only = !self.resets_early_only;
        self.resets_selected_idx = 0;
        self.recompute_reset_caches(now_epoch_secs());
        let label = if self.resets_early_only {
            "Early Only"
        } else {
            "All"
        };
        self.set_info_toast(format!("Resets filter: {label}"));
    }

    pub fn selected_reset_event(&self) -> Option<&ResetEvent> {
        let idx = self.cached_reset_indices.get(self.resets_selected_idx)?;
        self.reset_events.get(*idx)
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
        self.resets_selected_idx = 0;
        self.reset_inspector();
        self.recompute_derived_views(now);
        self.recompute_reset_caches(now);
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
        self.resets_selected_idx = 0;
        self.reset_inspector();
        self.recompute_derived_views(now);
        self.recompute_reset_caches(now);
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
        let Some(sess) = self.selected_audit_session().cloned() else {
            self.inspector_diag = None;
            self.inspector_diag_mtime = 0;
            return;
        };
        let cid = &sess.root.conversation_id;
        let mtime = sess.root.transcript_mtime;
        let same_cid = self
            .inspector_diag
            .as_ref()
            .is_some_and(|(cur_cid, _)| cur_cid == cid);
        if same_cid && self.inspector_diag_mtime == mtime {
            return;
        }
        if let Some((cached_mtime, cached_diag)) = self.diag_cache.get(cid) {
            if *cached_mtime == mtime {
                self.inspector_diag = Some((cid.clone(), cached_diag.clone()));
                self.inspector_diag_mtime = mtime;
                if !same_cid {
                    self.inspector_scroll = 0;
                }
                return;
            }
        }
        let diag = self
            .profiles
            .iter()
            .find(|p| p.id == sess.root.profile_id)
            .map(|p| {
                analyze_session_diagnostics(
                    Path::new(&p.home_dir),
                    cid,
                    INSPECTOR_MAX_ERRORS,
                    None,
                )
            })
            .unwrap_or_default();
        self.store_diag_cache(cid.clone(), mtime, diag.clone());
        self.inspector_diag = Some((cid.clone(), diag));
        self.inspector_diag_mtime = mtime;
        if !same_cid {
            self.inspector_scroll = 0;
        }
    }

    pub fn store_diag_cache(&mut self, cid: String, mtime: u64, diag: SessionDiagnostics) {
        if !self.diag_cache.contains_key(&cid) && self.diag_cache.len() >= DIAG_CACHE_CAP {
            while let Some(oldest) = self.diag_cache_order.pop_front() {
                if self.diag_cache.remove(&oldest).is_some() {
                    break;
                }
            }
        }
        self.diag_cache_order.retain(|k| k != &cid);
        self.diag_cache_order.push_back(cid.clone());
        self.diag_cache.insert(cid, (mtime, diag));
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

    pub fn select_next_session(&mut self) {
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
        let next = (cur + 1) % len;
        self.selected_session_idx.insert(prof.id.clone(), next);
    }

    pub fn select_prev_session(&mut self) {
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
        let prev = if cur == 0 { len - 1 } else { cur - 1 };
        self.selected_session_idx.insert(prof.id.clone(), prev);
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

fn short_group_list(group_name: &str, max_chars: usize) -> String {
    let lower = group_name.trim().to_ascii_lowercase();
    let label = if max_chars <= 11 {
        if lower.contains("argon") {
            "Argon"
        } else if lower.contains("gemini") {
            "Gemini"
        } else if lower.contains("claude") || lower.contains("gpt") {
            "Claude"
        } else {
            group_name.trim()
        }
    } else if max_chars <= 13 {
        if lower.contains("argon") {
            "Gemini 4 Arg"
        } else if lower.contains("gemini") {
            "Gemini"
        } else if lower.contains("claude") || lower.contains("gpt") {
            "Claude & GPT"
        } else {
            group_name.trim()
        }
    } else if lower.contains("argon") {
        "Gemini 4 Argon"
    } else if lower.contains("gemini") {
        "Gemini Models"
    } else if lower.contains("claude") || lower.contains("gpt") {
        "Claude & GPT"
    } else {
        group_name.trim()
    };
    truncate_chars(label, max_chars)
}

fn short_window_tag(window: &str) -> String {
    let w = window.trim().to_ascii_lowercase();
    if w == "5h" {
        "5h".to_string()
    } else if w == "weekly" {
        "wk".to_string()
    } else {
        truncate_chars(&w, 4)
    }
}

fn format_bucket_compact(group_name: &str, window: &str, max_chars: usize) -> String {
    let wtag = short_window_tag(window);
    let suffix = format!(" ({wtag})");
    let group_budget = max_chars.saturating_sub(suffix.chars().count()).max(3);
    let g = short_group_list(group_name, group_budget);
    truncate_chars(&format!("{g}{suffix}"), max_chars)
}

fn format_pct_change(ev: &ResetEvent) -> String {
    let prev = (safe_fraction(ev.prev_fraction) * 100.0).round() as i32;
    let next = (safe_fraction(ev.new_fraction) * 100.0).round() as i32;
    format!("{prev}%→{next}%")
}

fn format_gap_compact(prev_epoch: f64, detected_epoch: f64) -> (String, bool) {
    let gap_secs = (detected_epoch - prev_epoch).max(0.0);
    let is_warn = gap_secs > RESET_GAP_WARN_SECS;
    let total = gap_secs as i64;
    let text = if total < 60 {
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
    };
    (text, is_warn)
}

fn format_duration_compact(secs: f64) -> String {
    let total = secs.abs().round() as i64;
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

fn format_local_epoch_dm_hm(epoch: Option<f64>) -> String {
    let Some(ep) = safe_epoch(epoch).filter(|&t| t > 0.0) else {
        return "—".to_string();
    };
    let Some(dt_utc) = DateTime::<Utc>::from_timestamp(ep.trunc() as i64, 0) else {
        return "—".to_string();
    };
    dt_utc
        .with_timezone(&Local)
        .format("%d/%m %H:%M")
        .to_string()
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
    let notifiable: Vec<&ResetEvent> = new_events
        .iter()
        .filter(|e| should_alert_on_reset(e))
        .collect();
    if notifiable.is_empty() {
        return None;
    }

    let mut max_global: Option<GlobalClusterInfo> = None;
    let mut has_early = false;
    for ev in &notifiable {
        if ev.kind == ResetKind::Early {
            has_early = true;
        }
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

    if notifiable.len() == 1 {
        let ev = notifiable[0];
        let gshort = short_group_toast(&ev.group_name);
        let wtag = short_window_tag(&ev.window);
        let chg = format_pct_change(ev);
        if let Some(g) = global_clusters.get(&ev.event_id) {
            let body = format!(
                "{} · {} ({}) {} ({}/{} profiles)",
                ev.label, gshort, wtag, chg, g.distinct_profiles, g.total_profiles
            );
            let text = truncate_chars(&format!("[ GLOBAL RESET ] {body}"), TOAST_MAX_CHARS);
            return Some(ToastMessage::new(text, ToastKind::ResetGlobal));
        }
        if ev.kind == ResetKind::Early {
            let early_suffix = match ev.prev_reset_epoch {
                Some(rep) if rep > ev.detected_at_epoch => {
                    format!(" ({} early)", format_relative_ago(ev.detected_at_epoch, rep))
                }
                _ => String::new(),
            };
            let body = format!(
                "{} · {} ({}) {}{}",
                ev.label, gshort, wtag, chg, early_suffix
            );
            let text = truncate_chars(&format!("[ EARLY RESET ] {body}"), TOAST_MAX_CHARS);
            return Some(ToastMessage::new(text, ToastKind::ResetEarly));
        }
        let body = format!("{} · {} {}", ev.label, gshort, chg);
        let text = truncate_chars(&format!("Weekly reset: {body}"), TOAST_MAX_CHARS);
        return Some(ToastMessage::new(text, ToastKind::ResetScheduled));
    }

    // Multi-event burst aggregation (capped <= 72 chars, never comma-joining sentences).
    let count = notifiable.len();
    let early_count = notifiable
        .iter()
        .filter(|e| e.kind == ResetKind::Early)
        .count();
    let sched_wk_count = count.saturating_sub(early_count);
    let distinct_profiles: BTreeSet<&str> =
        notifiable.iter().map(|e| e.profile_id.as_str()).collect();
    let m = distinct_profiles.len();

    if let Some(g) = max_global {
        let k = g.distinct_profiles;
        let n = g.total_profiles.max(total_profiles).max(k);
        let raw = if sched_wk_count > 0 {
            format!("GLOBAL ({k}/{n}): {early_count} early, {sched_wk_count} wk — F4 Resets")
        } else {
            format!("GLOBAL ({k}/{n}): {count} buckets reset ({k} profiles) — F4 Resets")
        };
        let text = truncate_chars(&raw, TOAST_MAX_CHARS);
        return Some(ToastMessage::new(text, ToastKind::ResetGlobal));
    }

    if has_early {
        let text = if sched_wk_count > 0 {
            if m == 1 {
                let label = &notifiable[0].label;
                truncate_chars(
                    &format!("EARLY + wk: {early_count} early, {sched_wk_count} wk on {label} — F4 Resets"),
                    TOAST_MAX_CHARS,
                )
            } else {
                truncate_chars(
                    &format!(
                        "EARLY + wk: {early_count} early, {sched_wk_count} wk ({m} profiles) — F4 Resets"
                    ),
                    TOAST_MAX_CHARS,
                )
            }
        } else if m == 1 {
            let label = &notifiable[0].label;
            let mut groups: Vec<&str> = Vec::new();
            for ev in &notifiable {
                let g = short_group_toast(&ev.group_name);
                if !groups.contains(&g) {
                    groups.push(g);
                }
            }
            let with_groups = format!(
                "EARLY: {count} buckets reset on {label} ({})",
                groups.join(", ")
            );
            if with_groups.chars().count() <= TOAST_MAX_CHARS {
                with_groups
            } else {
                truncate_chars(
                    &format!("EARLY: {count} buckets reset on {label} — F4 Resets"),
                    TOAST_MAX_CHARS,
                )
            }
        } else {
            truncate_chars(
                &format!("EARLY: {count} buckets reset across {m} profiles — F4 Resets"),
                TOAST_MAX_CHARS,
            )
        };
        return Some(ToastMessage::new(text, ToastKind::ResetEarly));
    }

    let text = if m == 1 {
        let label = &notifiable[0].label;
        truncate_chars(
            &format!("Weekly reset: {count} buckets on {label} — F4 Resets"),
            TOAST_MAX_CHARS,
        )
    } else {
        truncate_chars(
            &format!("Weekly reset: {count} buckets across {m} profiles — F4 Resets"),
            TOAST_MAX_CHARS,
        )
    };
    Some(ToastMessage::new(text, ToastKind::ResetScheduled))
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
            } else if let Some(rest) = toast.text.strip_prefix("EARLY + wk:") {
                let body = rest.trim_start();
                vec![
                    Span::styled(
                        " EARLY + wk ",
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
        ToastKind::ResetScheduled => vec![Span::styled(
            toast.text.clone(),
            Style::default().fg(pal.ok).add_modifier(Modifier::BOLD),
        )],
        ToastKind::Info => vec![Span::styled(
            toast.text.clone(),
            Style::default().fg(pal.best).add_modifier(Modifier::BOLD),
        )],
    }
}

fn build_reset_line(
    bucket: &BucketQuota,
    now_epoch: f64,
    inner_w: usize,
    early_ev: Option<&ResetEvent>,
    is_global: bool,
    sched_wk_ev: Option<&ResetEvent>,
    pal: &ThemePalette,
) -> Line<'static> {
    if bucket.window == "5h" && bucket.is_full() {
        let mut spans = vec![
            Span::raw("    "),
            Span::styled("Ready (5h)", Style::default().fg(pal.best)),
        ];
        if let Some(ev) = early_ev {
            let ago = format_relative_ago(ev.detected_at_epoch, now_epoch);
            let (tag, col) = if is_global {
                ("GLOBAL", pal.accent)
            } else {
                ("EARLY", pal.purple)
            };
            let short_tag = if is_global { "G" } else { "E" };
            let cue = if inner_w >= 58 {
                format!(" · Reset {ago} ago ({tag})")
            } else if inner_w >= 34 {
                format!(" · {tag} {ago}")
            } else {
                format!(" · {short_tag}:{ago}")
            };
            if 14 + cue.chars().count() <= inner_w {
                spans.push(Span::styled(
                    cue,
                    Style::default().fg(col).add_modifier(Modifier::BOLD),
                ));
            } else {
                let fallback = format!(" · {short_tag}:{ago}");
                if 14 + fallback.chars().count() <= inner_w {
                    spans.push(Span::styled(
                        fallback,
                        Style::default().fg(col).add_modifier(Modifier::BOLD),
                    ));
                }
            }
        }
        return Line::from(spans);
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
    let local = bucket.format_local_reset();
    let local_part = if local.is_empty() {
        String::new()
    } else {
        format!(" ({local})")
    };

    if let Some(ev) = early_ev {
        let ago = format_relative_ago(ev.detected_at_epoch, now_epoch);
        let (tag, col) = if is_global {
            ("GLOBAL", pal.accent)
        } else {
            ("EARLY", pal.purple)
        };
        let short_tag = if is_global { "G" } else { "E" };

        let (base_text, show_local, cue) = if inner_w >= 58 {
            let long_cue = format!(" · Reset {ago} ago ({tag})");
            let full_len =
                11 + cd.chars().count() + local_part.chars().count() + long_cue.chars().count();
            if full_len <= inner_w {
                (format!("Reset: {cd}"), !local_part.is_empty(), long_cue)
            } else {
                (format!("Reset: {cd}"), false, long_cue)
            }
        } else if inner_w >= 46 {
            let med_cue = format!(" · {tag} {ago}");
            let with_local =
                11 + cd_short.chars().count() + local_part.chars().count() + med_cue.chars().count();
            if !local_part.is_empty() && with_local <= inner_w {
                (format!("Reset: {cd_short}"), true, med_cue)
            } else {
                (format!("Reset: {cd}"), false, med_cue)
            }
        } else if inner_w >= 34 {
            let med_cue = format!(" · {tag} {ago}");
            if 11 + cd.chars().count() + med_cue.chars().count() <= inner_w {
                (format!("Reset: {cd}"), false, med_cue)
            } else {
                (format!("Reset: {cd}"), false, format!(" · {short_tag}:{ago}"))
            }
        } else {
            let tiny_cue = format!(" · {short_tag}:{ago}");
            if 11 + cd.chars().count() + tiny_cue.chars().count() <= inner_w {
                (format!("Reset: {cd}"), false, tiny_cue)
            } else if 11 + cd_short.chars().count() + tiny_cue.chars().count() <= inner_w {
                (format!("Reset: {cd_short}"), false, tiny_cue)
            } else {
                (
                    format!("Reset: {cd_short}"),
                    false,
                    truncate_chars(&tiny_cue, inner_w.saturating_sub(11 + cd_short.chars().count())),
                )
            }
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
    if let Some(ev) = sched_wk_ev.filter(|_| inner_w >= 58) {
        let ago = format_relative_ago(ev.detected_at_epoch, now_epoch);
        let cue = format!(" · Reset {ago} ago");
        let with_local =
            11 + cd.chars().count() + local_part.chars().count() + cue.chars().count();
        if !local_part.is_empty() && with_local <= inner_w {
            spans.push(Span::styled(local_part, Style::default().fg(pal.muted)));
            spans.push(Span::styled(cue, Style::default().fg(pal.muted)));
        } else {
            if !local_part.is_empty()
                && 11 + cd.chars().count() + local_part.chars().count() <= inner_w
            {
                spans.push(Span::styled(local_part, Style::default().fg(pal.muted)));
            }
            if 11 + cd.chars().count() + cue.chars().count() <= inner_w {
                spans.push(Span::styled(cue, Style::default().fg(pal.muted)));
            }
        }
        return Line::from(spans);
    }

    if !local_part.is_empty()
        && inner_w >= 36
        && 11 + cd.chars().count() + local_part.chars().count() <= inner_w
    {
        spans.push(Span::styled(local_part, Style::default().fg(pal.muted)));
    }
    Line::from(spans)
}

fn pad_group_name(name: &str, target_width: usize) -> String {
    let count = name.chars().count();
    if count >= target_width {
        if target_width > 1 && count > target_width {
            let mut s: String = name.chars().take(target_width - 1).collect();
            s.push('…');
            s
        } else {
            name.chars().take(target_width).collect()
        }
    } else {
        format!("{name}{}", " ".repeat(target_width - count))
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count <= max_chars {
        text.to_string()
    } else if max_chars == 1 {
        "…".to_string()
    } else {
        let mut s: String = text.chars().take(max_chars - 1).collect();
        s.push('…');
        s
    }
}

#[allow(clippy::too_many_arguments)]
fn render_account_card(
    frame: &mut Frame,
    area: Rect,
    idx: usize,
    prof: &ProfileSpec,
    snap_opt: Option<&AccountSnapshot>,
    telemetry_badge: Option<&(String, bool)>,
    early_24h_badge: Option<&Option<GlobalClusterInfo>>,
    global_clusters: &BTreeMap<String, GlobalClusterInfo>,
    bucket_resets_48h: &BTreeMap<BaselineKey, ResetEvent>,
    bucket_sched_wk_48h: &BTreeMap<BaselineKey, ResetEvent>,
    now_epoch: f64,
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

    let effective_sync_mark = if early_24h_badge.is_some() && area.width < 48 {
        ""
    } else {
        sync_mark
    };
    let badge_part = format!("{badge}{effective_sync_mark} ");
    let early_pill = early_24h_badge.map(|maybe_global| {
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

    let buckets_5h: Vec<(String, String, &BucketQuota)> = snap
        .groups
        .iter()
        .flat_map(|g| {
            let sname = g.short_name();
            g.buckets
                .iter()
                .filter(|b| b.window == "5h")
                .map(move |b| (g.name.clone(), sname.clone(), b))
        })
        .collect();
    if !buckets_5h.is_empty() {
        lines.push(Line::from(Span::styled(
            " 5-HOUR LIMIT",
            Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
        )));
        for (raw_gname, g_short, b) in &buckets_5h {
            let mut row_spans = vec![Span::styled(
                format!("  {} ", pad_group_name(g_short, name_width)),
                Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
            )];
            row_spans.extend(build_bar_spans(b.remaining_fraction, bar_width, pal));
            let pct_col = color_for_frac(b.remaining_fraction, pal);
            row_spans.push(Span::styled(
                format!(" {:3}%", b.remaining_pct()),
                Style::default().fg(pct_col).add_modifier(Modifier::BOLD),
            ));
            lines.push(Line::from(row_spans));
            let bkey = (snap.profile_id.clone(), raw_gname.clone(), b.id.clone());
            let early_ev = bucket_resets_48h.get(&bkey);
            let is_global = early_ev.is_some_and(|ev| global_clusters.contains_key(&ev.event_id));
            let sched_ev = if early_ev.is_none() {
                bucket_sched_wk_48h.get(&bkey)
            } else {
                None
            };
            lines.push(build_reset_line(
                b,
                now_epoch,
                inner_width,
                early_ev,
                is_global,
                sched_ev,
                pal,
            ));
        }
    }

    if !only_5h {
        let buckets_wk: Vec<(String, String, &BucketQuota)> = snap
            .groups
            .iter()
            .flat_map(|g| {
                let sname = g.short_name();
                g.buckets
                    .iter()
                    .filter(|b| b.window != "5h")
                    .map(move |b| (g.name.clone(), sname.clone(), b))
            })
            .collect();
        if !buckets_wk.is_empty() {
            if !buckets_5h.is_empty() {
                lines.push(Line::from(""));
            }
            lines.push(Line::from(Span::styled(
                " WEEKLY LIMIT",
                Style::default().fg(pal.purple).add_modifier(Modifier::BOLD),
            )));
            for (raw_gname, g_short, b) in &buckets_wk {
                let mut row_spans = vec![Span::styled(
                    format!("  {} ", pad_group_name(g_short, name_width)),
                    Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
                )];
                row_spans.extend(build_bar_spans(b.remaining_fraction, bar_width, pal));
                let pct_col = color_for_frac(b.remaining_fraction, pal);
                row_spans.push(Span::styled(
                    format!(" {:3}%", b.remaining_pct()),
                    Style::default().fg(pct_col).add_modifier(Modifier::BOLD),
                ));
                lines.push(Line::from(row_spans));
                let bkey = (snap.profile_id.clone(), raw_gname.clone(), b.id.clone());
                let early_ev = bucket_resets_48h.get(&bkey);
                let is_global =
                    early_ev.is_some_and(|ev| global_clusters.contains_key(&ev.event_id));
                let sched_ev = if early_ev.is_none() {
                    bucket_sched_wk_48h.get(&bkey)
                } else {
                    None
                };
                lines.push(build_reset_line(
                    b,
                    now_epoch,
                    inner_width,
                    early_ev,
                    is_global,
                    sched_ev,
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

fn render_quota_tab(
    frame: &mut Frame,
    area: Rect,
    state: &DashboardState,
    now_epoch: f64,
    pal: &ThemePalette,
) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(6)])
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
    let badge_opt = if state.cached_early_24h_count > 0 {
        Some(if area.width < 100 {
            (
                format!(" │ EARLY:{}", state.cached_early_24h_count),
                if state.cached_early_24h_global.is_some() {
                    pal.accent
                } else {
                    pal.purple
                },
            )
        } else if let Some(g) = state.cached_early_24h_global {
            (
                format!(
                    "  │  GLOBAL: {}/{} (24h)",
                    g.distinct_profiles, g.total_profiles
                ),
                pal.accent,
            )
        } else {
            (
                format!("  │  EARLY: {} (24h)", state.cached_early_24h_count),
                pal.purple,
            )
        })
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
            let early_24h_badge = state.cached_profile_early_24h.get(&prof.id);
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
                early_24h_badge,
                &state.cached_global_clusters,
                &state.cached_bucket_resets_48h,
                &state.cached_bucket_sched_wk_48h,
                now_epoch,
                only_5h,
                is_best,
                state.is_syncing,
                is_focused,
                sel_sess_idx,
                pal,
            );
        }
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
            Span::styled(ch.to_string(), Style::default().fg(col))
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
    render_what_to_fix_card(frame, top_right, ov, pal);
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
            pad_group_name(" TOP MODELS", name_w + bar_w + 3),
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
                format!(" {} ", pad_group_name(&short, name_w)),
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
            pad_group_name(" TOP PROJECTS", name_w + bar_w + 3),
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
            format!(" {} ", pad_group_name(&g.key, name_w)),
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
    ov: &AnalyticsOverview,
    pal: &ThemePalette,
) {
    let mut lines: Vec<Line<'static>> = Vec::new();
    for (idx, rule) in compute_structured_coaching_rules(ov).iter().enumerate() {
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
                    format!("{} ", pad_group_name(lbl, 20)),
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
            format!(" {} ", pad_group_name(lbl, 13)),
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
            pad_group_name(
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
            Span::styled(pad_group_name(lbl, 19), Style::default().fg(pal.fg)),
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
        diag.cache_breaks.len(),
        format_tokens(diag.wasted_cache_tokens),
        parts.join(" · ")
    );
    let mut lines = Vec::new();
    for br in diag.cache_breaks.iter().take(limit) {
        let pct_move = pad_group_name(&format!("{}%→{}%", br.prev_cache_pct, br.new_cache_pct), 8);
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
        let tool_col = pad_group_name(&tool_lbl, 16);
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
                    diag.cache_breaks.len()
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
                            pad_group_name(s.short_id(), 8),
                            format_age(s.effective_last_modified_epoch, now_epoch),
                            pad_group_name(&s.root.profile_id, 5),
                            pad_group_name(&s.root.project_name, 16),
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
                        format!("{} ", pad_group_name(&flags, 18)),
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

fn build_reset_kind_cell(
    ev: &ResetEvent,
    global_info: Option<&GlobalClusterInfo>,
    compact: bool,
    cell_width: usize,
    row_bg: Color,
    is_sel: bool,
    pal: &ThemePalette,
) -> Vec<Span<'static>> {
    let muted_fg = if is_sel { pal.fg } else { pal.muted };
    let sched_wk_fg = if is_sel { pal.fg } else { pal.ok };
    let (text, style) = if let Some(g) = global_info {
        (
            format!("GLOBAL {}/{}", g.distinct_profiles, g.total_profiles),
            Style::default()
                .fg(pal.bg)
                .bg(pal.accent)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        match ev.kind {
            ResetKind::Early => (
                "EARLY".to_string(),
                Style::default()
                    .fg(pal.bg)
                    .bg(pal.purple)
                    .add_modifier(Modifier::BOLD),
            ),
            ResetKind::Scheduled => {
                let wtag = short_window_tag(&ev.window);
                if ev.window.eq_ignore_ascii_case("weekly") {
                    (
                        if compact {
                            "SCHED(wk)".to_string()
                        } else {
                            "SCHED (wk)".to_string()
                        },
                        Style::default().fg(sched_wk_fg).bg(row_bg),
                    )
                } else {
                    (
                        if compact {
                            format!("SCHED({wtag})")
                        } else {
                            format!("SCHED ({wtag})")
                        },
                        Style::default().fg(muted_fg).bg(row_bg),
                    )
                }
            }
            ResetKind::Shift => ("SHIFT".to_string(), Style::default().fg(muted_fg).bg(row_bg)),
        }
    };
    let clipped = truncate_chars(&text, cell_width);
    let pad = cell_width.saturating_sub(clipped.chars().count());
    let mut spans = vec![Span::styled(clipped, style)];
    if pad > 0 {
        spans.push(Span::styled(" ".repeat(pad), Style::default().bg(row_bg)));
    }
    spans
}

fn build_reset_detail_lines(
    ev: &ResetEvent,
    global_info: Option<&GlobalClusterInfo>,
    now_epoch: f64,
    narrow: bool,
    pal: &ThemePalette,
) -> Vec<Line<'static>> {
    let wtag = short_window_tag(&ev.window);
    let (gap_text, is_gap_warn) = format_gap_compact(ev.prev_fetched_at_epoch, ev.detected_at_epoch);
    let prev_pct = (safe_fraction(ev.prev_fraction) * 100.0).round() as i32;
    let new_pct = (safe_fraction(ev.new_fraction) * 100.0).round() as i32;
    let delta_pct = new_pct - prev_pct;
    let delta_str = if ev.kind == ResetKind::Shift {
        "0%".to_string()
    } else if delta_pct >= 0 {
        format!("+{delta_pct}%")
    } else {
        format!("{delta_pct}%")
    };

    let prev_reset_str = format_local_epoch_dm_hm(ev.prev_reset_epoch);
    let new_reset_str = format_local_epoch_dm_hm(ev.new_reset_epoch);
    let sched_delta = match ev.kind {
        ResetKind::Early => match ev.prev_reset_epoch {
            Some(rep) if rep > ev.detected_at_epoch => {
                format!(" ({} early)", format_duration_compact(rep - ev.detected_at_epoch))
            }
            _ => String::new(),
        },
        ResetKind::Shift => match (ev.prev_reset_epoch, ev.new_reset_epoch) {
            (Some(p), Some(n)) => {
                let sign = if n >= p { "+" } else { "-" };
                format!(" ({sign}{} shift)", format_duration_compact(n - p))
            }
            _ => String::new(),
        },
        ResetKind::Scheduled => String::new(),
    };

    let show_auto_prime_note = is_likely_auto_prime(ev);

    let mut head_spans = if let Some(g) = global_info {
        vec![Span::styled(
            format!(" GLOBAL {}/{} ", g.distinct_profiles, g.total_profiles),
            Style::default()
                .fg(pal.bg)
                .bg(pal.accent)
                .add_modifier(Modifier::BOLD),
        )]
    } else {
        match ev.kind {
            ResetKind::Early => vec![Span::styled(
                " EARLY ",
                Style::default()
                    .fg(pal.bg)
                    .bg(pal.purple)
                    .add_modifier(Modifier::BOLD),
            )],
            ResetKind::Scheduled => {
                let wtag = short_window_tag(&ev.window);
                let fg = if ev.window.eq_ignore_ascii_case("weekly") {
                    pal.ok
                } else {
                    pal.muted
                };
                vec![Span::styled(
                    format!("SCHED ({wtag})"),
                    Style::default().fg(fg),
                )]
            }
            ResetKind::Shift => vec![Span::styled("SHIFT", Style::default().fg(pal.muted))],
        }
    };
    let label_display = if narrow {
        truncate_chars(&ev.label, 14)
    } else {
        ev.label.clone()
    };
    let pid_display = if narrow {
        truncate_chars(&ev.profile_id, 14)
    } else {
        ev.profile_id.clone()
    };
    let g_display = if narrow {
        short_group_list(&ev.group_name, 14)
    } else {
        ev.group_name.clone()
    };
    let head_group_tag = if narrow {
        format!(" ({wtag})")
    } else {
        format!(" ({})", ev.window)
    };
    head_spans.push(Span::styled(
        format!(" {label_display} ({pid_display}) · {g_display}{head_group_tag}"),
        Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
    ));

    if narrow {
        let mut lines = vec![Line::from(head_spans)];
        if is_gap_warn {
            lines.push(Line::from(vec![
                Span::styled(
                    "DETECTION WINDOW: ",
                    Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format_detection_window(ev.prev_fetched_at_epoch, ev.detected_at_epoch),
                    Style::default().fg(pal.fg),
                ),
                Span::styled(
                    format!(" ({gap_text} gap)"),
                    Style::default().fg(pal.warn).add_modifier(Modifier::BOLD),
                ),
            ]));
            lines.push(Line::from(Span::styled(
                "Exact reset time unknown due to offline/poll gap.",
                Style::default().fg(pal.muted),
            )));
        } else {
            let det_local = format_local_epoch_dm_hm(Some(ev.detected_at_epoch));
            let ago = format_relative_ago(ev.detected_at_epoch, now_epoch);
            lines.push(Line::from(vec![
                Span::styled(
                    "DETECTION WINDOW: ",
                    Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("{det_local} ({ago} ago · {gap_text} gap)"),
                    Style::default().fg(pal.fg),
                ),
            ]));
        }
        lines.push(Line::from(vec![
            Span::styled(
                "QUOTA CHANGE: ",
                Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{prev_pct}% → {new_pct}% ({delta_str})"),
                Style::default().fg(pal.fg),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled(
                "RESET SCHEDULE: ",
                Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{prev_reset_str} → {new_reset_str}{sched_delta}"),
                Style::default().fg(pal.fg),
            ),
        ]));
        if let Some(g) = global_info {
            lines.push(Line::from(vec![
                Span::styled(
                    "CORRELATION: ",
                    Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(
                        "GLOBAL ({}/{} profiles) within 30m",
                        g.distinct_profiles, g.total_profiles
                    ),
                    Style::default().fg(pal.fg),
                ),
            ]));
        }
        if show_auto_prime_note {
            lines.push(Line::from(vec![
                Span::styled(
                    "NOTES: ",
                    Style::default().fg(pal.purple).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "~99% is consistent with auto-priming timer start.",
                    Style::default().fg(pal.muted),
                ),
            ]));
        } else if ev.kind == ResetKind::Shift {
            lines.push(Line::from(vec![
                Span::styled(
                    "NOTES: ",
                    Style::default().fg(pal.muted).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "Schedule shifted without recovery. No alert sent.",
                    Style::default().fg(pal.muted),
                ),
            ]));
        }
        return lines;
    }

    let mut lines = vec![Line::from(head_spans), Line::from("")];
    lines.push(Line::from(Span::styled(
        "DETECTION WINDOW",
        Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
    )));
    if is_gap_warn {
        lines.push(Line::from(vec![
            Span::styled(
                format!(
                    "Window: {} ",
                    format_detection_window(ev.prev_fetched_at_epoch, ev.detected_at_epoch)
                ),
                Style::default().fg(pal.fg),
            ),
            Span::styled(
                format!("({gap_text} gap)"),
                Style::default().fg(pal.warn).add_modifier(Modifier::BOLD),
            ),
        ]));
        lines.push(Line::from(Span::styled(
            "Exact reset time unknown due to offline/poll gap.",
            Style::default().fg(pal.muted),
        )));
    } else {
        let det_local = format_local_epoch_dm_hm(Some(ev.detected_at_epoch));
        let ago = format_relative_ago(ev.detected_at_epoch, now_epoch);
        lines.push(Line::from(Span::styled(
            format!("Detected: {det_local} ({ago} ago · {gap_text} poll gap)"),
            Style::default().fg(pal.fg),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "QUOTA CHANGE",
        Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(Span::styled(
        format!("{prev_pct}% → {new_pct}% ({delta_str})"),
        Style::default().fg(pal.fg),
    )));

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "RESET SCHEDULE",
        Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(Span::styled(
        format!("{prev_reset_str} → {new_reset_str}{sched_delta}"),
        Style::default().fg(pal.fg),
    )));

    if let Some(g) = global_info {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "CORRELATION",
            Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(Span::styled(
            format!(
                "GLOBAL ({}/{} profiles) — {} of {} accounts saw an Early {} ({}) reset within 30m (likely provider-side reset).",
                g.distinct_profiles,
                g.total_profiles,
                g.distinct_profiles,
                g.total_profiles,
                ev.group_name,
                ev.window
            ),
            Style::default().fg(pal.fg),
        )));
    }

    if show_auto_prime_note || ev.kind == ResetKind::Shift {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "NOTES",
            Style::default().fg(pal.purple).add_modifier(Modifier::BOLD),
        )));
        if show_auto_prime_note {
            lines.push(Line::from(Span::styled(
                "~99% after recovery is consistent with auto-priming consuming a tiny fraction to start the timer.",
                Style::default().fg(pal.muted),
            )));
        }
        if ev.kind == ResetKind::Shift {
            lines.push(Line::from(Span::styled(
                "Schedule shifted without quota recovery. No alert sent.",
                Style::default().fg(pal.muted),
            )));
        }
    }

    lines
}

fn render_resets_tab(
    frame: &mut Frame,
    area: Rect,
    state: &DashboardState,
    now_epoch: f64,
    pal: &ThemePalette,
) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(8)])
        .split(area);

    let prof_label = state.analytics_profile_filter.as_deref().unwrap_or("All");
    let filter_label = if state.resets_early_only {
        "Early Only"
    } else {
        "All"
    };
    let kpis = state.cached_reset_kpis;

    let kpi_block = card_block(
        Span::styled(
            format!(
                " RESETS ({}) │ w:{} · p:{} · {} ",
                kpis.total,
                state.analytics_window.as_str(),
                prof_label,
                filter_label
            ),
            Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
        ),
        pal.accent,
        pal,
    );
    let kpi_line = if area.width >= 100 {
        Line::from(vec![
            Span::styled(" Total: ", Style::default().fg(pal.muted)),
            Span::styled(
                format!("{}", kpis.total),
                Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
            ),
            Span::styled("   │   Early: ", Style::default().fg(pal.muted)),
            Span::styled(
                format!("{}", kpis.early),
                Style::default().fg(pal.purple).add_modifier(Modifier::BOLD),
            ),
            Span::styled("   │   Scheduled: ", Style::default().fg(pal.muted)),
            Span::styled(format!("{}", kpis.scheduled), Style::default().fg(pal.ok)),
            Span::styled("   │   Shift: ", Style::default().fg(pal.muted)),
            Span::styled(format!("{}", kpis.shift), Style::default().fg(pal.muted)),
            Span::styled("   │   Global: ", Style::default().fg(pal.muted)),
            Span::styled(
                format!("{} cluster(s) ", kpis.global_clusters),
                Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled(" Tot:", Style::default().fg(pal.muted)),
            Span::styled(
                format!("{}", kpis.total),
                Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
            ),
            Span::styled(" · Early:", Style::default().fg(pal.muted)),
            Span::styled(
                format!("{}", kpis.early),
                Style::default().fg(pal.purple).add_modifier(Modifier::BOLD),
            ),
            Span::styled(" · Sched:", Style::default().fg(pal.muted)),
            Span::styled(format!("{}", kpis.scheduled), Style::default().fg(pal.ok)),
            Span::styled(" · Shift:", Style::default().fg(pal.muted)),
            Span::styled(format!("{}", kpis.shift), Style::default().fg(pal.muted)),
            Span::styled(" · Glob:", Style::default().fg(pal.muted)),
            Span::styled(
                format!("{} ", kpis.global_clusters),
                Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
            ),
        ])
    };
    frame.render_widget(Paragraph::new(kpi_line).block(kpi_block), chunks[0]);

    let body_area = chunks[1];
    if state.cached_reset_indices.is_empty() {
        let empty_block = card_block(
            Span::styled(
                " History ",
                Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
            ),
            pal.bar_empty,
            pal,
        );
        let empty_lines = if state.reset_events.is_empty() {
            vec![
                Line::from(""),
                Line::from(Span::styled(
                    "  No weekly quota resets recorded yet — baseline seeded. Resets appear here after the next weekly recovery or cycle shift.",
                    Style::default().fg(pal.fg),
                )),
                Line::from(Span::styled(
                    format!(
                        "  Polling every {}m across {} profile(s).",
                        state.config.poll_interval / 60,
                        state.profiles.len()
                    ),
                    Style::default().fg(pal.muted),
                )),
            ]
        } else {
            vec![
                Line::from(""),
                Line::from(Span::styled(
                    format!(
                        "  No resets match current filter ({} · {} · {}).",
                        state.analytics_window.as_str(),
                        prof_label,
                        filter_label
                    ),
                    Style::default().fg(pal.fg),
                )),
                Line::from(Span::styled(
                    "  Press w to widen window, p for All profiles, or f to toggle Early.",
                    Style::default().fg(pal.muted),
                )),
            ]
        };
        frame.render_widget(
            Paragraph::new(empty_lines)
                .block(empty_block)
                .wrap(Wrap { trim: false }),
            body_area,
        );
        return;
    }

    let is_wide = area.width >= 140;
    let is_narrow = area.width < 110;
    let (list_area, detail_area) = if is_wide {
        let panes = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(body_area);
        (panes[0], panes[1])
    } else if is_narrow {
        let panes = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(8), Constraint::Length(9)])
            .split(body_area);
        (panes[0], panes[1])
    } else {
        let panes = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(56), Constraint::Percentage(44)])
            .split(body_area);
        (panes[0], panes[1])
    };

    let list_len = state.cached_reset_indices.len();
    let sel = state.resets_selected_idx.min(list_len.saturating_sub(1));
    let max_vis = list_area.height.saturating_sub(3).max(1) as usize;
    let start = if sel >= max_vis {
        sel + 1 - max_vis
    } else {
        0
    };
    let list_title = if list_len > max_vis {
        format!(" Reset Events ({}/{}) ", sel + 1, list_len)
    } else {
        " Reset Events ".to_string()
    };
    let list_block = card_block(
        Span::styled(
            list_title,
            Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
        ),
        pal.accent,
        pal,
    );

    let max_total_profiles = state
        .cached_global_clusters
        .values()
        .map(|g| g.total_profiles)
        .max()
        .unwrap_or(state.profiles.len());
    let has_two_digit_profiles = max_total_profiles >= 10;

    let (compact_kind, age_w, kind_w, prof_w, bucket_w, change_w, gap_w, show_gap) = if is_wide {
        (false, 5usize, 12usize, 9usize, 22usize, 11usize, 6usize, true)
    } else if is_narrow {
        let kw = if has_two_digit_profiles { 12 } else { 10 };
        (true, 4usize, kw, 8usize, 15usize, 9usize, 0usize, false)
    } else {
        let (kw, bw) = if has_two_digit_profiles {
            (12usize, 15usize)
        } else {
            (10usize, 17usize)
        };
        (true, 4usize, kw, 7usize, bw, 9usize, 6usize, true)
    };
    let prof_hdr = if is_wide { "Profile" } else { "Prof" };
    let bucket_hdr = if is_wide { "Group / Bucket" } else { "Bucket" };
    let mut hdr_text = format!(
        "  {:<age_w$} {:<kind_w$} {:<prof_w$} {:<bucket_w$} {:<change_w$}",
        "Age", "Kind", prof_hdr, bucket_hdr, "Change"
    );
    if show_gap {
        hdr_text.push_str(&format!(" {:<gap_w$}", "Gap"));
    }

    let mut list_lines = vec![Line::from(Span::styled(
        hdr_text,
        Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
    ))];

    for (idx, &ev_idx) in state
        .cached_reset_indices
        .iter()
        .enumerate()
        .skip(start)
        .take(max_vis)
    {
        let ev = &state.reset_events[ev_idx];
        let is_sel = idx == sel;
        let row_bg = if is_sel { pal.bar_empty } else { pal.panel_bg };
        let fg_main = pal.fg;
        let fg_muted = if is_sel { pal.fg } else { pal.muted };
        let global_info = state.cached_global_clusters.get(&ev.event_id);

        let prefix = if is_sel {
            Span::styled(
                "▸ ",
                Style::default()
                    .fg(pal.fg)
                    .bg(row_bg)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Span::styled("  ", Style::default().bg(row_bg))
        };

        let age = format_relative_ago(ev.detected_at_epoch, now_epoch);
        let bucket_str = format_bucket_compact(&ev.group_name, &ev.window, bucket_w);
        let change_str = format_pct_change(ev);

        let mut spans = vec![
            prefix,
            Span::styled(
                format!("{age:<age_w$} "),
                Style::default().fg(fg_muted).bg(row_bg),
            ),
        ];
        spans.extend(build_reset_kind_cell(
            ev,
            global_info,
            compact_kind,
            kind_w,
            row_bg,
            is_sel,
            pal,
        ));
        spans.push(Span::styled(" ", Style::default().bg(row_bg)));
        spans.push(Span::styled(
            format!("{} ", pad_group_name(&ev.profile_id, prof_w)),
            Style::default().fg(fg_main).bg(row_bg),
        ));
        spans.push(Span::styled(
            format!("{} ", pad_group_name(&bucket_str, bucket_w)),
            Style::default().fg(fg_main).bg(row_bg),
        ));
        spans.push(Span::styled(
            format!("{change_str:<change_w$}"),
            Style::default().fg(fg_main).bg(row_bg),
        ));
        if show_gap {
            let (gap_str, is_warn) =
                format_gap_compact(ev.prev_fetched_at_epoch, ev.detected_at_epoch);
            let gap_col = if is_sel {
                pal.fg
            } else if is_warn {
                pal.warn
            } else {
                pal.muted
            };
            spans.push(Span::styled(" ", Style::default().bg(row_bg)));
            spans.push(Span::styled(
                truncate_chars(&format!("{gap_str:<gap_w$}"), gap_w),
                Style::default().fg(gap_col).bg(row_bg),
            ));
        }
        list_lines.push(Line::from(spans));
    }

    frame.render_widget(Paragraph::new(list_lines).block(list_block), list_area);

    let detail_block = card_block(
        Span::styled(
            " Reset Detail ",
            Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
        ),
        pal.accent,
        pal,
    );
    let sel_ev = &state.reset_events[state.cached_reset_indices[sel]];
    let sel_global = state.cached_global_clusters.get(&sel_ev.event_id);
    let detail_lines = build_reset_detail_lines(sel_ev, sel_global, now_epoch, is_narrow, pal);
    frame.render_widget(
        Paragraph::new(detail_lines)
            .block(detail_block)
            .wrap(Wrap { trim: false }),
        detail_area,
    );
}

pub fn render_dashboard(frame: &mut Frame, state: &DashboardState) {
    let pal = palette_for_theme(&state.config.theme);
    let now_epoch = now_epoch_secs();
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

    // 1. Top Header Bar with 4 Tabs (left) & theme + live clock (right-aligned)
    let clock_str = Local::now().format("%H:%M:%S").to_string();
    let tab_entries: Vec<(String, Style)> = TuiTab::ALL
        .iter()
        .map(|&tab| {
            let is_active = tab == state.active_tab;
            let label = if tab == TuiTab::Sessions && state.cached_live_count > 0 {
                format!(" {} ({}) ", tab.label(), state.cached_live_count)
            } else if tab == TuiTab::Resets && state.cached_early_24h_count > 0 {
                format!(" {} ({}) ", tab.label(), state.cached_early_24h_count)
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
            } else if tab == TuiTab::Resets && state.cached_early_24h_count > 0 {
                Style::default().fg(pal.purple).add_modifier(Modifier::BOLD)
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
        TuiTab::Quota => render_quota_tab(frame, root_chunks[1], state, now_epoch, &pal),
        TuiTab::Analytics => render_analytics_tab(frame, root_chunks[1], state, now_epoch, &pal),
        TuiTab::Sessions => render_sessions_tab(frame, root_chunks[1], state, now_epoch, &pal),
        TuiTab::Resets => render_resets_tab(frame, root_chunks[1], state, now_epoch, &pal),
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
        TuiTab::Resets => {
            footer_spans.extend(footer_hints(
                &[
                    ("w", "Window", pal.accent),
                    ("p", "Profile", pal.accent),
                    ("f", "Early", pal.accent),
                    ("j/k", "Move", pal.cyan),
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
        KeyCode::F(4) => {
            state.set_tab(TuiTab::Resets);
            return KeyAction::Continue;
        }
        KeyCode::Char('t') | KeyCode::Char('T') => {
            state.cycle_theme();
            save_user_preferences(
                state.config.poll_interval,
                &state.config.filter_mode,
                &state.config.theme,
                None,
            );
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
                save_user_preferences(
                    state.config.poll_interval,
                    &state.config.filter_mode,
                    &state.config.theme,
                    None,
                );
            }
            KeyCode::Char('i') | KeyCode::Char('I') => {
                state.cycle_interval();
                save_user_preferences(
                    state.config.poll_interval,
                    &state.config.filter_mode,
                    &state.config.theme,
                    None,
                );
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
        TuiTab::Resets => {
            let list_len = state.cached_reset_indices.len();
            match key.code {
                KeyCode::Down | KeyCode::Char('j') if list_len > 0 => {
                    state.resets_selected_idx = (state.resets_selected_idx + 1) % list_len;
                }
                KeyCode::Up | KeyCode::Char('k') if list_len > 0 => {
                    state.resets_selected_idx = if state.resets_selected_idx == 0 {
                        list_len - 1
                    } else {
                        state.resets_selected_idx - 1
                    };
                }
                KeyCode::PageDown | KeyCode::Char('J') if list_len > 0 => {
                    state.resets_selected_idx = (state.resets_selected_idx + 5).min(list_len - 1);
                }
                KeyCode::PageUp | KeyCode::Char('K') if list_len > 0 => {
                    state.resets_selected_idx = state.resets_selected_idx.saturating_sub(5);
                }
                KeyCode::Home | KeyCode::Char('g') if list_len > 0 => {
                    state.resets_selected_idx = 0;
                }
                KeyCode::End | KeyCode::Char('G') if list_len > 0 => {
                    state.resets_selected_idx = list_len - 1;
                }
                KeyCode::Char('f') | KeyCode::Char('F') => state.cycle_resets_early_only(),
                KeyCode::Char('w') | KeyCode::Char('W') => state.cycle_analytics_window(),
                KeyCode::Char('p') | KeyCode::Char('P') => state.cycle_analytics_profile_filter(),
                KeyCode::Char('r') | KeyCode::Char('R') => return KeyAction::RefreshQuota,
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
                                state.expired_triggered.clear();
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
        kind: ResetKind,
        profile_id: &str,
        label: &str,
        group_name: &str,
        bucket_id: &str,
        window: &str,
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
            kind,
            profile_id: profile_id.to_string(),
            label: label.to_string(),
            group_name: group_name.to_string(),
            bucket_id: bucket_id.to_string(),
            window: window.to_string(),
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

    fn sample_mixed_events(now: f64) -> Vec<ResetEvent> {
        vec![
            make_reset(
                "rst-global-1",
                ResetKind::Early,
                "work",
                "Work",
                "Gemini Models",
                "g-wk",
                "weekly",
                0.18,
                0.99,
                Some(now + 3.0 * 86_400.0),
                Some(now + 7.0 * 86_400.0),
                now - 5.0 * 3_600.0 - 17.0 * 60.0 - 2.0 * 3_600.0,
                now - 2.0 * 3_600.0,
            ),
            make_reset(
                "rst-global-2",
                ResetKind::Early,
                "pro",
                "Pro",
                "Gemini Models",
                "g-wk",
                "weekly",
                0.22,
                1.0,
                Some(now + 2.0 * 86_400.0),
                Some(now + 7.0 * 86_400.0),
                now - 2.0 * 3_600.0 - 180.0,
                now - 2.0 * 3_600.0 + 300.0,
            ),
            make_reset(
                "rst-early-solo",
                ResetKind::Early,
                "work",
                "Work",
                "Gemini 4 Argon",
                "a-wk",
                "weekly",
                0.12,
                0.99,
                Some(now + 3.0 * 86_400.0),
                Some(now + 7.0 * 86_400.0),
                now - 3.0 * 3_600.0 - 120.0,
                now - 3.0 * 3_600.0,
            ),
            make_reset(
                "rst-sched-wk",
                ResetKind::Scheduled,
                "alt",
                "Alt",
                "Claude & GPT",
                "c-wk",
                "weekly",
                0.10,
                1.0,
                Some(now - 5.0 * 3_600.0 - 60.0),
                Some(now + 7.0 * 86_400.0),
                now - 5.0 * 3_600.0 - 120.0,
                now - 5.0 * 3_600.0,
            ),
            make_reset(
                "rst-sched-5h",
                ResetKind::Scheduled,
                "work",
                "Work",
                "Gemini Models",
                "g-5h",
                "5h",
                0.35,
                1.0,
                Some(now - 4.0 * 3_600.0 - 60.0),
                Some(now + 3_600.0),
                now - 4.0 * 3_600.0 - 120.0,
                now - 4.0 * 3_600.0,
            ),
            make_reset(
                "rst-shift",
                ResetKind::Shift,
                "work",
                "Work",
                "Gemini 4 Argon",
                "a-wk",
                "weekly",
                0.44,
                0.44,
                Some(now + 2.0 * 86_400.0),
                Some(now + 6.0 * 86_400.0),
                now - 1_800.0 - 120.0,
                now - 1_800.0,
            ),
        ]
    }

    #[test]
    fn test_resets_tab_renders_empty_filtered_and_populated_sizes() {
        let now = now_epoch_secs();
        let profiles = sample_profiles();

        // 1. Empty store
        let mut state = DashboardState::new(profiles.clone(), AppConfig::default(), Vec::new());
        state.set_tab(TuiTab::Resets);
        state.analytics_window = TimeWindow::All;
        state.recompute_reset_caches(now);
        for (w, h) in [(80, 24), (120, 36), (160, 45)] {
            let out = render_to_string(&state, w, h);
            assert!(
                out.contains("w:all · p:All · All"),
                "missing prefixed KPI title at {w}x{h}: {out}"
            );
            assert!(
                out.contains("No weekly quota resets recorded yet"),
                "missing empty store message at {w}x{h}: {out}"
            );
            assert!(
                out.contains("baseline seeded"),
                "missing baseline seeded hint at {w}x{h}"
            );
        }
        state.analytics_window = TimeWindow::D7;

        // 2. Populated store across 80x24, 120x36, 160x45
        state.update_reset_events_at(sample_mixed_events(now), now);
        // Explicitly select the global early event that also has gap >15m and ~99% auto-prime.
        let global_pos = state
            .cached_reset_indices
            .iter()
            .position(|&i| state.reset_events[i].event_id == "rst-global-1")
            .expect("rst-global-1 row present");
        state.resets_selected_idx = global_pos;
        for (w, h) in [(80, 24), (120, 36), (160, 45)] {
            let out = render_to_string(&state, w, h);
            assert!(out.contains("GLOBAL 2/3"), "missing GLOBAL 2/3 at {w}x{h}: {out}");
            assert!(out.contains("EARLY"), "missing EARLY at {w}x{h}");
            assert!(out.contains("SCHED"), "missing SCHED at {w}x{h}");
            assert!(out.contains("SHIFT"), "missing SHIFT at {w}x{h}");
            assert!(out.contains("DETECTION WINDOW"), "missing DETECTION WINDOW at {w}x{h}");
            assert!(out.contains("QUOTA CHANGE"), "missing QUOTA CHANGE at {w}x{h}");
            assert!(out.contains("RESET SCHEDULE"), "missing RESET SCHEDULE at {w}x{h}");
            assert!(out.contains("CORRELATION"), "missing CORRELATION at {w}x{h}");
            assert!(out.contains("NOTES"), "missing NOTES at {w}x{h}");
            assert!(
                out.contains("offline/poll gap"),
                "missing gap >15m warning note at {w}x{h}"
            );
            assert!(
                out.contains("auto-priming"),
                "missing ~99% auto-prime note at {w}x{h}"
            );
        }

        // Select SHIFT row and verify shift note renders (strip box border glyphs between wrapped lines).
        let shift_pos = state
            .cached_reset_indices
            .iter()
            .position(|&i| state.reset_events[i].kind == ResetKind::Shift)
            .expect("shift row present");
        state.resets_selected_idx = shift_pos;
        let shift_out = render_to_string(&state, 120, 36);
        let shift_flat = shift_out
            .replace('│', " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            shift_flat.contains("Schedule shifted without quota recovery. No alert sent."),
            "missing shift note: {shift_out}"
        );

        // Check KPI title with profile filter + Early Only at 80 cols.
        let mut filt_state = DashboardState::new(profiles.clone(), AppConfig::default(), Vec::new());
        filt_state.set_tab(TuiTab::Resets);
        filt_state.analytics_window = TimeWindow::D7;
        filt_state.analytics_profile_filter = Some("agy".to_string());
        filt_state.resets_early_only = true;
        filt_state.recompute_reset_caches(now);
        let filt_hdr = render_to_string(&filt_state, 80, 24);
        assert!(
            filt_hdr.contains("w:7d · p:agy · Early Only"),
            "missing filtered KPI title at 80 cols: {filt_hdr}"
        );

        // Filtered empty state also clamps resets_selected_idx to 0.
        state.resets_selected_idx = 5;
        state.analytics_profile_filter = Some("nonexistent".to_string());
        state.recompute_reset_caches(now);
        assert_eq!(state.resets_selected_idx, 0);
        let filtered_out = render_to_string(&state, 100, 28);
        assert!(
            filtered_out.contains("No resets match current filter"),
            "missing filtered empty message: {filtered_out}"
        );
    }

    #[test]
    fn test_resets_tab_renders_cleanly_across_all_seven_themes() {
        let now = now_epoch_secs();
        assert_eq!(ALLOWED_THEMES.len(), 7);
        for theme in ALLOWED_THEMES {
            let mut cfg = AppConfig::default();
            cfg.theme = (*theme).to_string();
            let mut state = DashboardState::new(sample_profiles(), cfg, Vec::new());
            state.update_reset_events_at(sample_mixed_events(now), now);
            state.set_tab(TuiTab::Resets);
            let out = render_to_string(&state, 120, 36);
            assert!(
                out.contains("RESETS (6)"),
                "theme {theme} failed to render KPI title"
            );
            assert!(
                out.contains("GLOBAL 2/3"),
                "theme {theme} failed to render GLOBAL badge"
            );
        }
    }

    #[test]
    fn test_narrow_80col_header_fits_all_four_tabs_and_badges() {
        let now = now_epoch_secs();
        let mut state = DashboardState::new(sample_profiles(), AppConfig::default(), Vec::new());
        state.cached_live_count = 3;
        state.update_reset_events_at(
            vec![
                make_reset(
                    "e1",
                    ResetKind::Early,
                    "work",
                    "Work",
                    "Gemini Models",
                    "g-wk",
                    "weekly",
                    0.2,
                    1.0,
                    Some(now + 86_400.0),
                    Some(now + 7.0 * 86_400.0),
                    now - 180.0,
                    now - 60.0,
                ),
                make_reset(
                    "e2",
                    ResetKind::Early,
                    "alt",
                    "Alt",
                    "Gemini 4 Argon",
                    "a-wk",
                    "weekly",
                    0.1,
                    0.99,
                    Some(now + 86_400.0),
                    Some(now + 7.0 * 86_400.0),
                    now - 180.0,
                    now - 120.0,
                ),
            ],
            now,
        );
        assert_eq!(state.cached_early_24h_count, 2);

        let backend = TestBackend::new(80, 24);
        let mut term = Terminal::new(backend).expect("create terminal");
        term.draw(|f| render_dashboard(f, &state))
            .expect("draw dashboard");
        let lines = buffer_to_lines(&term);
        let header = &lines[0];
        assert!(header.contains(" AGY "), "expected compact brand: {header:?}");
        assert!(header.contains("Quota"), "header clipped Quota: {header:?}");
        assert!(
            header.contains("Analytics"),
            "header clipped Analytics: {header:?}"
        );
        assert!(
            header.contains("Sessions (3)"),
            "header clipped Sessions (3): {header:?}"
        );
        assert!(
            header.contains("Resets (2)"),
            "header clipped Resets (2): {header:?}"
        );
        assert!(
            header.contains("tokyo-night"),
            "short theme name fits dynamically at 80 cols: {header:?}"
        );
        assert!(header.contains(':'), "narrow header missing clock: {header:?}");

        // Long theme name drops theme text cleanly at 80 cols so tabs/badges never clip.
        state.config.theme = "github-light-high-contrast".to_string();
        let backend_long = TestBackend::new(80, 24);
        let mut term_long = Terminal::new(backend_long).expect("create terminal");
        term_long
            .draw(|f| render_dashboard(f, &state))
            .expect("draw dashboard");
        let long_header = &buffer_to_lines(&term_long)[0];
        assert!(long_header.contains(" AGY "), "expected compact brand: {long_header:?}");
        assert!(long_header.contains("Quota"), "header clipped Quota: {long_header:?}");
        assert!(
            long_header.contains("Analytics"),
            "header clipped Analytics: {long_header:?}"
        );
        assert!(
            long_header.contains("Sessions (3)"),
            "header clipped Sessions (3): {long_header:?}"
        );
        assert!(
            long_header.contains("Resets (2)"),
            "header clipped Resets (2): {long_header:?}"
        );
        assert!(
            !long_header.contains("github-light-high-contrast"),
            "long theme should drop at 80 cols: {long_header:?}"
        );
        assert!(long_header.contains(':'), "narrow header missing clock: {long_header:?}");
    }

    #[test]
    fn test_quota_inline_cue_breakpoints_stay_single_line() {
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
            "e1",
            ResetKind::Early,
            "work",
            "Work",
            "Gemini 4 Argon",
            "a-wk",
            "weekly",
            0.18,
            0.99,
            Some(now + 3.0 * 86_400.0),
            bucket.reset_epoch,
            now - 7_500.0,
            now - 7_200.0,
        );

        for (inner_w, expect_sub) in [
            (30usize, "E:2h"),
            (38usize, "EARLY 2h"),
            (46usize, "EARLY 2h"),
            (62usize, "Reset 2h ago (EARLY)"),
        ] {
            let line = build_reset_line(&bucket, now, inner_w, Some(&early), false, None, &pal);
            let txt = line_to_string(&line);
            assert!(
                txt.contains(expect_sub),
                "inner_w={inner_w}: expected {expect_sub:?} in {txt:?}"
            );
            assert!(
                txt.chars().count() <= inner_w,
                "inner_w={inner_w}: line wrapped ({} > {inner_w}): {txt:?}",
                txt.chars().count()
            );
        }

        // GLOBAL cue check at narrow and wide widths
        for (inner_w, expect_sub) in [(30usize, "G:2h"), (38usize, "GLOBAL 2h"), (62usize, "(GLOBAL)")]
        {
            let line = build_reset_line(&bucket, now, inner_w, Some(&early), true, None, &pal);
            let txt = line_to_string(&line);
            assert!(
                txt.contains(expect_sub),
                "GLOBAL inner_w={inner_w}: expected {expect_sub:?} in {txt:?}"
            );
            assert!(
                txt.chars().count() <= inner_w,
                "GLOBAL inner_w={inner_w}: line wrapped ({} > {inner_w}): {txt:?}",
                txt.chars().count()
            );
        }

        // Ready (5h) with EARLY cue
        let b5 = BucketQuota {
            id: "g-5h".to_string(),
            name: "5h Limit".to_string(),
            window: "5h".to_string(),
            remaining_fraction: 1.0,
            reset_time_iso: String::new(),
            reset_epoch: Some(now + 10_000.0),
        };
        let ready_wide = line_to_string(&build_reset_line(&b5, now, 62, Some(&early), false, None, &pal));
        assert!(ready_wide.contains("Ready (5h) · Reset 2h ago (EARLY)"));
        let ready_narrow = line_to_string(&build_reset_line(&b5, now, 38, Some(&early), false, None, &pal));
        assert!(ready_narrow.contains("Ready (5h) · EARLY 2h"));
    }

    #[test]
    fn test_newer_shift_does_not_mask_earlier_48h_early_cue_on_quota_tab() {
        let now = now_epoch_secs();
        let profiles = vec![sample_profiles()[0].clone()];
        let snap = sample_snapshot("work", "Work", now);
        let mut state = DashboardState::new(profiles, AppConfig::default(), vec![snap]);

        let early = make_reset(
            "early-1",
            ResetKind::Early,
            "work",
            "Work",
            "Gemini 4 Argon",
            "a-wk",
            "weekly",
            0.18,
            0.99,
            Some(now + 3.0 * 86_400.0),
            Some(now + 4.0 * 86_400.0),
            now - 10_000.0,
            now - 7_200.0,
        );
        let newer_shift = make_reset(
            "shift-2",
            ResetKind::Shift,
            "work",
            "Work",
            "Gemini 4 Argon",
            "a-wk",
            "weekly",
            0.88,
            0.88,
            Some(now + 4.0 * 86_400.0),
            Some(now + 5.0 * 86_400.0),
            now - 1_200.0,
            now - 600.0,
        );
        state.update_reset_events_at(vec![newer_shift, early], now);

        let key = (
            "work".to_string(),
            "Gemini 4 Argon".to_string(),
            "a-wk".to_string(),
        );
        assert_eq!(
            state.cached_bucket_resets_48h.get(&key).map(|e| e.kind),
            Some(ResetKind::Early)
        );

        let out = render_to_string(&state, 120, 36);
        assert!(out.contains("EARLY"), "expected EARLY cue on Quota tab: {out}");
        assert!(
            out.contains("EARLY: 1 (24h)"),
            "expected Quota header banner badge: {out}"
        );
    }

    #[test]
    fn test_toast_ttls_burst_formatting_and_shift_silence() {
        let now = 1_700_000_000.0;
        assert_eq!(ToastKind::Info.default_ttl(), Duration::from_secs(3));
        assert_eq!(ToastKind::ResetScheduled.default_ttl(), Duration::from_secs(6));
        assert_eq!(ToastKind::ResetEarly.default_ttl(), Duration::from_secs(8));
        assert_eq!(ToastKind::ResetGlobal.default_ttl(), Duration::from_secs(8));

        let empty_clusters = BTreeMap::new();
        let shift = make_reset(
            "sh1",
            ResetKind::Shift,
            "work",
            "Work",
            "Gemini 4 Argon",
            "a-wk",
            "weekly",
            0.5,
            0.5,
            Some(now + 86_400.0),
            Some(now + 2.0 * 86_400.0),
            now - 120.0,
            now,
        );
        let sched_5h = make_reset(
            "s5",
            ResetKind::Scheduled,
            "work",
            "Work",
            "Gemini Models",
            "g-5h",
            "5h",
            0.4,
            1.0,
            Some(now - 60.0),
            Some(now + 18_000.0),
            now - 120.0,
            now,
        );
        assert!(build_reset_burst_alert(&[shift, sched_5h], &empty_clusters, 3).is_none());

        // Single SCHED (wk)
        let sched_wk = make_reset(
            "swk",
            ResetKind::Scheduled,
            "work",
            "Work",
            "Claude & GPT",
            "c-wk",
            "weekly",
            0.12,
            1.0,
            Some(now - 60.0),
            Some(now + 7.0 * 86_400.0),
            now - 120.0,
            now,
        );
        let a_sched = build_reset_burst_alert(&[sched_wk], &empty_clusters, 3)
            .expect("weekly scheduled alert");
        assert_eq!(a_sched.kind, ToastKind::ResetScheduled);
        assert!(a_sched.text.contains("Weekly reset:"));
        assert!(a_sched.text.chars().count() <= TOAST_MAX_CHARS);

        // Single EARLY with long label still capped <= 72 chars
        let e1 = make_reset(
            "e1",
            ResetKind::Early,
            "work",
            "Work Very Long Account Profile Name For Truncation Check",
            "Gemini 4 Argon",
            "a-wk",
            "weekly",
            0.18,
            0.99,
            Some(now + 3.0 * 86_400.0),
            Some(now + 7.0 * 86_400.0),
            now - 120.0,
            now,
        );
        let a_early = build_reset_burst_alert(&[e1], &empty_clusters, 3).expect("early alert");
        assert_eq!(a_early.kind, ToastKind::ResetEarly);
        assert!(a_early.text.starts_with("[ EARLY RESET ] "));
        assert!(a_early.text.chars().count() <= TOAST_MAX_CHARS);

        // Multi-bucket single profile burst
        let eb1 = make_reset(
            "eb1",
            ResetKind::Early,
            "work",
            "Work",
            "Gemini 4 Argon",
            "a-wk",
            "weekly",
            0.18,
            0.99,
            Some(now + 3.0 * 86_400.0),
            Some(now + 7.0 * 86_400.0),
            now - 120.0,
            now,
        );
        let eb2 = make_reset(
            "eb2",
            ResetKind::Early,
            "work",
            "Work",
            "Gemini Models",
            "g-wk",
            "weekly",
            0.25,
            1.0,
            Some(now + 2.0 * 86_400.0),
            Some(now + 7.0 * 86_400.0),
            now - 120.0,
            now,
        );
        let a_burst_single =
            build_reset_burst_alert(&[eb1.clone(), eb2.clone()], &empty_clusters, 3)
                .expect("single profile burst");
        assert_eq!(a_burst_single.kind, ToastKind::ResetEarly);
        assert!(a_burst_single.text.contains("2 buckets reset on Work"));
        assert!(a_burst_single.text.chars().count() <= TOAST_MAX_CHARS);

        // Multi-profile GLOBAL burst
        let eg = make_reset(
            "eg",
            ResetKind::Early,
            "pro",
            "Pro",
            "Gemini Models",
            "g-wk",
            "weekly",
            0.20,
            1.0,
            Some(now + 2.0 * 86_400.0),
            Some(now + 7.0 * 86_400.0),
            now - 120.0,
            now + 60.0,
        );
        let clusters = correlate_global_resets(&[eb2.clone(), eg.clone()], 3);
        let a_global = build_reset_burst_alert(&[eb1, eb2, eg], &clusters, 3)
            .expect("global burst");
        assert_eq!(a_global.kind, ToastKind::ResetGlobal);
        assert!(a_global.text.contains("GLOBAL (2/3): 3 buckets reset"));
        assert!(a_global.text.contains("F4 Resets"));
        assert!(a_global.text.chars().count() <= TOAST_MAX_CHARS);

        // Footer replaces key hints for alert toast even on wide terminal, with clean spacing.
        let mut state = DashboardState::new(sample_profiles(), AppConfig::default(), Vec::new());
        state.toast = Some(a_global);
        let rendered = render_to_string(&state, 120, 24);
        assert!(rendered.contains(" GLOBAL (2/3)  3 buckets reset"));
        assert!(!rendered.contains(" :"));
        assert!(!rendered.contains("Select"));

        // Mixed [EARLY, SCHED(wk)] burst labels both kinds accurately.
        let swk_mix = make_reset(
            "swk-mix",
            ResetKind::Scheduled,
            "work",
            "Work",
            "Claude & GPT",
            "c-wk",
            "weekly",
            0.12,
            1.0,
            Some(now - 60.0),
            Some(now + 7.0 * 86_400.0),
            now - 120.0,
            now,
        );
        let emix = make_reset(
            "emix",
            ResetKind::Early,
            "work",
            "Work",
            "Gemini 4 Argon",
            "a-wk",
            "weekly",
            0.18,
            0.99,
            Some(now + 3.0 * 86_400.0),
            Some(now + 7.0 * 86_400.0),
            now - 120.0,
            now,
        );
        let a_mix = build_reset_burst_alert(&[emix, swk_mix], &empty_clusters, 3)
            .expect("mixed burst alert");
        assert_eq!(a_mix.kind, ToastKind::ResetEarly);
        assert!(
            a_mix.text.contains("EARLY + wk: 1 early, 1 wk"),
            "unexpected mixed text: {}",
            a_mix.text
        );
        assert!(a_mix.text.chars().count() <= TOAST_MAX_CHARS);
        let pal = palette_for_theme("tokyo-night");
        let mix_rendered: String = build_toast_spans(&a_mix, &pal)
            .iter()
            .map(|s| s.content.as_ref())
            .collect();
        assert!(mix_rendered.contains(" EARLY + wk  1 early, 1 wk"));

        // set_info_toast must not overwrite an unexpired EARLY/GLOBAL toast.
        state.set_info_toast("Syncing data, please wait...");
        assert_eq!(
            state.toast.as_ref().map(|t| t.kind),
            Some(ToastKind::ResetGlobal)
        );
        assert!(state
            .toast
            .as_ref()
            .is_some_and(|t| t.text.contains("GLOBAL (2/3)")));

        // ResetScheduled toast replaces footer hints at 120 cols when hints + toast > width.
        let mut sched_state =
            DashboardState::new(sample_profiles(), AppConfig::default(), Vec::new());
        sched_state.set_tab(TuiTab::Quota);
        sched_state.toast = Some(a_sched);
        let sched_out = render_to_string(&sched_state, 120, 24);
        assert!(
            sched_out.contains("Weekly reset: Work · Claude & GPT"),
            "scheduled toast clipped at 120 cols: {sched_out}"
        );
        assert!(!sched_out.contains("Select"));
    }

    #[test]
    fn test_ux_audit_header_banner_card_title_and_resets_breakpoints() {
        let now = now_epoch_secs();

        // 1. 100-col header with longest theme name + Sessions (9) + Resets (4) must not clip.
        let mut cfg = AppConfig::default();
        cfg.theme = "github-light-high-contrast".to_string();
        let profiles = sample_profiles();
        let mut state = DashboardState::new(
            profiles.clone(),
            cfg,
            vec![sample_snapshot("work", "Work Account", now)],
        );
        state.cached_live_count = 9;
        let global_pair = vec![
            make_reset(
                "g1",
                ResetKind::Early,
                "work",
                "Work Account",
                "Gemini Models",
                "g-wk",
                "weekly",
                0.2,
                0.99,
                Some(now + 2.0 * 86_400.0),
                Some(now + 7.0 * 86_400.0),
                now - 10_000.0,
                now - 3_600.0,
            ),
            make_reset(
                "g2",
                ResetKind::Early,
                "pro",
                "Pro",
                "Gemini Models",
                "g-wk",
                "weekly",
                0.2,
                1.0,
                Some(now + 2.0 * 86_400.0),
                Some(now + 7.0 * 86_400.0),
                now - 4_000.0,
                now - 3_500.0,
            ),
            make_reset(
                "g3",
                ResetKind::Early,
                "alt",
                "Alt",
                "Gemini 4 Argon",
                "a-wk",
                "weekly",
                0.2,
                1.0,
                Some(now + 2.0 * 86_400.0),
                Some(now + 7.0 * 86_400.0),
                now - 3_000.0,
                now - 2_800.0,
            ),
            make_reset(
                "g4",
                ResetKind::Early,
                "work",
                "Work Account",
                "Gemini 4 Argon",
                "a-wk",
                "weekly",
                0.2,
                0.99,
                Some(now + 2.0 * 86_400.0),
                Some(now + 7.0 * 86_400.0),
                now - 2_000.0,
                now - 1_800.0,
            ),
        ];
        state.update_reset_events_at(global_pair, now);
        assert_eq!(state.cached_early_24h_count, 4);

        for w in [80u16, 99, 100, 112, 120, 160] {
            let backend = TestBackend::new(w, 28);
            let mut term = Terminal::new(backend).expect("create terminal");
            term.draw(|f| render_dashboard(f, &state)).expect("draw");
            let hdr = &buffer_to_lines(&term)[0];
            assert!(
                hdr.contains("Quota")
                    && hdr.contains("Analytics")
                    && hdr.contains("Sessions (9)")
                    && hdr.contains("Resets (4)")
                    && hdr.contains(':'),
                "w={w}: header clipped: {hdr:?}"
            );
            if w >= 94 {
                assert!(
                    hdr.contains("github-light-high-contrast"),
                    "w={w}: expected theme name to fit dynamically: {hdr:?}"
                );
            } else {
                assert!(
                    !hdr.contains("github-light-high-contrast"),
                    "w={w}: expected long theme to omit at {w} cols: {hdr:?}"
                );
            }
        }

        // 2. Quota banner 24h badge visible at 80, 100, 120, 160 cols.
        for (w, expect_badge) in [
            (80u16, "EARLY:4"),
            (100, "GLOBAL: 2/3 (24h)"),
            (120, "GLOBAL: 2/3 (24h)"),
            (160, "GLOBAL: 2/3 (24h)"),
        ] {
            let out = render_to_string(&state, w, 28);
            assert!(
                out.contains(expect_badge),
                "w={w}: missing banner badge {expect_badge:?}: {out}"
            );
        }

        // 3. Quota card title keeps GLOBAL badge visible at 36, 40, 42 cols even while syncing.
        let pal = palette_for_theme("tokyo-night");
        let snap = sample_snapshot("work", "Work Account Long Name", now);
        for card_w in [36u16, 40, 42] {
            let backend = TestBackend::new(card_w, 12);
            let mut t = Terminal::new(backend).expect("create card term");
            let badge_val = Some(GlobalClusterInfo {
                distinct_profiles: 2,
                total_profiles: 3,
            });
            t.draw(|f| {
                render_account_card(
                    f,
                    Rect::new(0, 0, card_w, 12),
                    1,
                    &profiles[0],
                    Some(&snap),
                    None,
                    Some(&badge_val),
                    &state.cached_global_clusters,
                    &state.cached_bucket_resets_48h,
                    &state.cached_bucket_sched_wk_48h,
                    now,
                    false,
                    true,
                    true,
                    true,
                    0,
                    &pal,
                );
            })
            .expect("draw card");
            let title_row = buffer_to_lines(&t)[0].clone();
            assert!(
                title_row.contains("GLOBAL"),
                "card_w={card_w}: GLOBAL clipped in title: {title_row:?}"
            );
        }

        // 4. Resets tab at 100x30 (vertical, NOTES not clipped) and 110x32 (horizontal, Gap visible).
        state.set_tab(TuiTab::Resets);
        let out_100 = render_to_string(&state, 100, 30);
        assert!(out_100.contains("NOTES"), "100x30 vertical clipped NOTES: {out_100}");
        let out_110 = render_to_string(&state, 110, 32);
        assert!(out_110.contains("Gap"), "110x32 horizontal missing Gap: {out_110}");
        assert!(out_110.contains("[/]"), "Resets footer should use [/] Tab: {out_110}");

        // 5. 80x24 narrow detail header with long profile_id keeps NOTES visible.
        let mut long_pid_events = sample_mixed_events(now);
        long_pid_events.push(make_reset(
            "long-pid-ev",
            ResetKind::Early,
            "very-long-profile-identifier-12345",
            "Very Long Profile Label",
            "Gemini 4 Argon",
            "a-wk",
            "weekly",
            0.12,
            0.99,
            Some(now + 2.0 * 86_400.0),
            Some(now + 7.0 * 86_400.0),
            now - 10_000.0,
            now + 60.0,
        ));
        state.update_reset_events_at(long_pid_events, now + 60.0);
        state.resets_selected_idx = 0;
        let out_80 = render_to_string(&state, 80, 24);
        assert!(out_80.contains("NOTES:"), "80x24 long profile_id clipped NOTES: {out_80}");

        // 6. Narrow bucket_w=15 uses compact group names without awkward ellipsis.
        assert_eq!(format_bucket_compact("Gemini 4 Argon", "weekly", 15), "Argon (wk)");
        assert_eq!(format_bucket_compact("Claude & GPT", "weekly", 15), "Claude (wk)");
        assert_eq!(format_bucket_compact("Gemini Models", "5h", 15), "Gemini (5h)");

        // 7. build_reset_line handles "Resetting..." at inner_w=28..30 and plain line at 34.
        let due_bucket = BucketQuota {
            id: "a-wk".to_string(),
            name: "Weekly Limit".to_string(),
            window: "weekly".to_string(),
            remaining_fraction: 0.5,
            reset_time_iso: String::new(),
            reset_epoch: Some(now - 5.0),
        };
        let early_due = make_reset(
            "edue",
            ResetKind::Early,
            "work",
            "Work",
            "Gemini 4 Argon",
            "a-wk",
            "weekly",
            0.1,
            0.5,
            Some(now + 86_400.0),
            Some(now - 5.0),
            now - 120.0,
            now - 10.0,
        );
        for inner_w in [28usize, 30] {
            let txt = line_to_string(&build_reset_line(
                &due_bucket,
                now,
                inner_w,
                Some(&early_due),
                true,
                None,
                &pal,
            ));
            assert!(txt.contains("Due"), "expected Due at inner_w={inner_w}: {txt:?}");
            assert!(
                txt.chars().count() <= inner_w,
                "wrapped at inner_w={inner_w}: {txt:?}"
            );
        }
        let plain_bucket = BucketQuota {
            id: "a-wk".to_string(),
            name: "Weekly Limit".to_string(),
            window: "weekly".to_string(),
            remaining_fraction: 0.5,
            reset_time_iso: String::new(),
            reset_epoch: Some(now + 6.0 * 86_400.0 + 23.0 * 3_600.0 + 59.0 * 60.0),
        };
        let plain34 = line_to_string(&build_reset_line(&plain_bucket, now, 34, None, false, None, &pal));
        assert!(plain34.chars().count() <= 34, "plain line wrapped at 34: {plain34:?}");

        // 8. Scroll indicator (pos/total) when events exceed viewport height, plus GLOBAL 10/10 & gap padding.
        let mut ten_profiles: Vec<ProfileSpec> = (1..=10)
            .map(|i| ProfileSpec {
                id: format!("p{i}"),
                label: format!("P{i}"),
                command_hint: format!("agy-p{i}"),
                mode: "isolated_home".to_string(),
                home_dir: format!("/tmp/p{i}"),
                container: None,
            })
            .collect();
        let many_events: Vec<ResetEvent> = (1..=10)
            .map(|i| {
                make_reset(
                    &format!("m{i}"),
                    ResetKind::Early,
                    &format!("p{i}"),
                    &format!("P{i}"),
                    "Gemini Models",
                    "g-wk",
                    "weekly",
                    0.2,
                    1.0,
                    Some(now + 3.0 * 86_400.0),
                    Some(now + 7.0 * 86_400.0),
                    now - (i as f64) * 60.0 - (10.0 * 86_400.0 + 12.0 * 3_600.0),
                    now - (i as f64) * 60.0,
                )
            })
            .collect();
        let mut many_state = DashboardState::new(
            std::mem::take(&mut ten_profiles),
            AppConfig::default(),
            Vec::new(),
        );
        many_state.set_tab(TuiTab::Resets);
        many_state.update_reset_events_at(many_events, now);
        let many_out = render_to_string(&many_state, 110, 14);
        assert!(
            many_out.contains("Reset Events (1/10)"),
            "missing scroll indicator: {many_out}"
        );
        assert!(
            many_out.contains("GLOBAL 10/10"),
            "GLOBAL 10/10 truncated: {many_out}"
        );
        assert!(
            many_out.contains("10d12h"),
            "gap 10d12h missing/truncated: {many_out}"
        );
        assert_eq!(format_gap_compact(0.0, 2.0 * 86_400.0 + 3.0 * 3_600.0).0, "2d03h");
    }

    #[test]
    fn test_handle_tui_key_resets_tab_navigation_and_filters() {
        let now = now_epoch_secs();
        let mut state = DashboardState::new(sample_profiles(), AppConfig::default(), Vec::new());
        state.update_reset_events_at(sample_mixed_events(now), now);
        let total = state.cached_reset_indices.len();
        assert!(total >= 4);

        let press = |code| KeyEvent::new(code, KeyModifiers::NONE);

        // F4 jumps to Resets; [ and ] cycle across all 4 tabs.
        assert!(matches!(handle_tui_key(&mut state, press(KeyCode::F(4))), KeyAction::Continue));
        assert_eq!(state.active_tab, TuiTab::Resets);
        handle_tui_key(&mut state, press(KeyCode::Char(']')));
        assert_eq!(state.active_tab, TuiTab::Quota);
        handle_tui_key(&mut state, press(KeyCode::Char('[')));
        assert_eq!(state.active_tab, TuiTab::Resets);

        // j/k/G/g movement
        assert_eq!(state.resets_selected_idx, 0);
        handle_tui_key(&mut state, press(KeyCode::Char('j')));
        assert_eq!(state.resets_selected_idx, 1);
        handle_tui_key(&mut state, press(KeyCode::Char('k')));
        assert_eq!(state.resets_selected_idx, 0);
        handle_tui_key(&mut state, press(KeyCode::Char('G')));
        assert_eq!(state.resets_selected_idx, total - 1);
        handle_tui_key(&mut state, press(KeyCode::Char('g')));
        assert_eq!(state.resets_selected_idx, 0);

        // f toggles Early Only (keeps Global + Early, drops Scheduled/Shift)
        handle_tui_key(&mut state, press(KeyCode::Char('f')));
        assert!(state.resets_early_only);
        assert_eq!(state.cached_reset_kpis.early, 3);
        assert_eq!(state.cached_reset_kpis.scheduled, 0);
        assert_eq!(state.cached_reset_kpis.shift, 0);
        assert_eq!(state.cached_reset_kpis.global_clusters, 1);

        // w cycles analytics_window and p cycles analytics_profile_filter
        assert_eq!(state.analytics_window, TimeWindow::D7);
        handle_tui_key(&mut state, press(KeyCode::Char('w')));
        assert_eq!(state.analytics_window, TimeWindow::D30);
        handle_tui_key(&mut state, press(KeyCode::Char('p')));
        assert_eq!(state.analytics_profile_filter.as_deref(), Some("work"));

        // r returns RefreshQuota (NOT RefreshAnalytics)
        assert!(matches!(
            handle_tui_key(&mut state, press(KeyCode::Char('r'))),
            KeyAction::RefreshQuota
        ));
    }

    #[test]
    fn test_refresh_reset_caches_if_stale_updates_on_minute_rollover() {
        let now = 1_700_000_000.0;
        let mut state = DashboardState::new(sample_profiles(), AppConfig::default(), Vec::new());
        state.update_reset_events_at(
            vec![make_reset(
                "e1",
                ResetKind::Early,
                "work",
                "Work",
                "Gemini 4 Argon",
                "a-wk",
                "weekly",
                0.2,
                1.0,
                Some(now + 86_400.0),
                Some(now + 7.0 * 86_400.0),
                now - 120.0,
                now,
            )],
            now,
        );
        assert_eq!(state.cached_early_24h_count, 1);
        assert!(!state.refresh_reset_caches_if_stale(now + 10.0));
        assert!(state.refresh_reset_caches_if_stale(now + 61.0));
        assert_eq!(state.cached_early_24h_count, 1);
        // After 24h+, 24h badge drops to 0 while 48h inline cue remains.
        assert!(state.refresh_reset_caches_if_stale(now + 86_460.0));
        assert_eq!(state.cached_early_24h_count, 0);
        assert_eq!(state.cached_bucket_resets_48h.len(), 1);
        // After 48h+, 48h inline cue drops too.
        assert!(state.refresh_reset_caches_if_stale(now + 2.0 * 86_400.0 + 60.0));
        assert!(state.cached_bucket_resets_48h.is_empty());
    }
}
