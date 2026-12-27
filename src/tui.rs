//! Interactive `ratatui` + `crossterm` 3-Tab Minimalist Live TUI (`agy-top`).
//!
//! Tabs (switch with `[` / `]` or `F1`-`F3`):
//! 1. `Quota` — Multi-account quota cards with compact 7d telemetry/live badges + recent sessions.
//! 2. `Analytics` — Token/cache/score KPIs, model/project/profile breakdowns, flags, and 7d trend.
//! 3. `Sessions` — Filterable audit table (`All` / `Flagged` / `Live`) with inline split-pane inspector.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::path::Path;
use std::sync::mpsc;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};

use chrono::Local;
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
    format_epoch_hms, now_epoch_secs, safe_fraction, AccountSnapshot, BestAccountRecommendation,
    BucketQuota, ProfileSpec, SessionSummary,
};
use crate::profiles::{save_user_preferences, AppConfig, ALLOWED_THEMES};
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
    pub toast: Option<(String, Instant)>,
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

    // Memoized derived views (recomputed only on data/filter change, never per frame)
    pub cached_recommendations: Vec<BestAccountRecommendation>,
    pub cached_top_profile_ids: BTreeSet<String>,
    pub cached_profile_7d_badges: BTreeMap<String, (String, bool)>,
    pub cached_overview: AnalyticsOverview,
    pub cached_audit_indices: Vec<usize>,
    pub cached_live_count: usize,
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
            cached_recommendations: Vec::new(),
            cached_top_profile_ids: BTreeSet::new(),
            cached_profile_7d_badges: BTreeMap::new(),
            cached_overview: compute_overview(&[], TimeWindow::D7),
            cached_audit_indices: Vec::new(),
            cached_live_count: 0,
        };
        state.recompute_quota_views();
        state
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
        self.sessions_selected_idx = 0;
        self.reset_inspector();
        self.recompute_derived_views(now_epoch_secs());
        self.toast = Some((
            format!("Window: {}", self.analytics_window.as_str()),
            Instant::now(),
        ));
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
        self.sessions_selected_idx = 0;
        self.reset_inspector();
        self.recompute_derived_views(now_epoch_secs());
        let label = self
            .analytics_profile_filter
            .as_deref()
            .unwrap_or("All Profiles");
        self.toast = Some((format!("Profile filter: {label}"), Instant::now()));
    }

    pub fn cycle_sessions_filter(&mut self) {
        self.sessions_filter = self.sessions_filter.next();
        self.sessions_selected_idx = 0;
        self.reset_inspector();
        self.recompute_derived_views(now_epoch_secs());
        self.toast = Some((
            format!("Sessions filter: {}", self.sessions_filter.label()),
            Instant::now(),
        ));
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
        self.toast = Some((label.to_string(), Instant::now()));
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
        self.toast = Some((
            format!("Auto-refresh interval: {}m", next / 60),
            Instant::now(),
        ));
    }

    pub fn cycle_theme(&mut self) {
        let cur = self.config.theme.as_str();
        let idx = ALLOWED_THEMES.iter().position(|&t| t == cur).unwrap_or(0);
        let next = ALLOWED_THEMES[(idx + 1) % ALLOWED_THEMES.len()];
        self.config.theme = next.to_string();
        self.toast = Some((format!("Theme: {next}"), Instant::now()));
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

fn build_reset_line(bucket: &BucketQuota, now_epoch: f64, pal: &ThemePalette) -> Line<'static> {
    if bucket.window == "5h" && bucket.is_full() {
        return Line::from(vec![
            Span::raw("    "),
            Span::styled("Ready (5h)", Style::default().fg(pal.best)),
        ]);
    }
    let cd = bucket.format_countdown(now_epoch, false);
    let local = bucket.format_local_reset();
    let mut spans = vec![
        Span::raw("    "),
        Span::styled(format!("Reset: {cd}"), Style::default().fg(pal.cyan)),
    ];
    if !local.is_empty() {
        spans.push(Span::styled(
            format!(" ({local})"),
            Style::default().fg(pal.muted),
        ));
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

    let title_line = Line::from(vec![
        Span::styled(
            format!(" {focus_prefix}[{idx}] {} · ", snap.label),
            Style::default()
                .fg(if is_focused { pal.cyan } else { pal.fg })
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("{badge}{sync_mark} "),
            Style::default()
                .fg(base_border_color)
                .add_modifier(Modifier::BOLD),
        ),
    ]);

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

    let name_width = if area.width >= 42 { 16 } else { 13 };
    let bar_width = if area.width >= 44 { 10 } else { 8 };
    let mut lines: Vec<Line<'static>> = Vec::with_capacity(24);

    let buckets_5h = snap.all_buckets(true);
    if !buckets_5h.is_empty() {
        lines.push(Line::from(Span::styled(
            " 5-HOUR LIMIT",
            Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
        )));
        for (g_short, b) in &buckets_5h {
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
            lines.push(build_reset_line(b, now_epoch, pal));
        }
    }

    if !only_5h {
        let buckets_wk: Vec<(String, &BucketQuota)> = snap
            .all_buckets(false)
            .into_iter()
            .filter(|(_, b)| b.window != "5h")
            .collect();
        if !buckets_wk.is_empty() {
            if !buckets_5h.is_empty() {
                lines.push(Line::from(""));
            }
            lines.push(Line::from(Span::styled(
                " WEEKLY LIMIT",
                Style::default().fg(pal.purple).add_modifier(Modifier::BOLD),
            )));
            for (g_short, b) in &buckets_wk {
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
                lines.push(build_reset_line(b, now_epoch, pal));
            }
        }
    }

    // Quota-First Layout Invariant: only render RECENT SESSIONS in remaining vertical space
    let inner_height = area.height.saturating_sub(2) as usize;
    let inner_width = area.width.saturating_sub(2) as usize;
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
    let updated_str = format_epoch_hms(state.last_sync_epoch);
    let sync_status = if state.is_syncing {
        format!("Syncing {} accounts...", state.profiles.len())
    } else {
        format!(
            "Interval: {interval_min}m ({pm:02}:{ps:02}) · Filter: {filter_label} · Updated: {updated_str}"
        )
    };

    let banner_block = card_block(
        Span::styled(
            format!(" AGY MULTI-ACCOUNT QUOTA  │  {sync_status} "),
            Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
        ),
        pal.accent,
        pal,
    );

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

    // 1. Top Header Bar with 3 Tabs (left) & theme + live clock (right-aligned)
    let clock_str = Local::now().format("%H:%M:%S").to_string();
    let mut header_left = vec![
        Span::styled(
            " AGY Quota Monitor ",
            Style::default()
                .fg(pal.bg)
                .bg(pal.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
    ];
    for tab in TuiTab::ALL {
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
        header_left.push(Span::styled(label, style));
        header_left.push(Span::raw(" "));
    }

    let sync_dot = if state.is_syncing || state.analytics_syncing {
        Span::styled("↻ ", Style::default().fg(pal.warn).add_modifier(Modifier::BOLD))
    } else {
        Span::styled("● ", Style::default().fg(pal.best))
    };
    let right_text = format!("{} · {clock_str} ", state.config.theme);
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
    }

    // 3. Bottom Keybindings & Toast Footer
    let mut footer_spans = footer_hints(&[("[/]", "Tab", pal.purple)], &pal);
    match state.active_tab {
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
                &pal,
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
                &pal,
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
                &pal,
            ));
        }
    }

    if let Some((msg, ts)) = &state.toast {
        if ts.elapsed() < Duration::from_secs(3) {
            footer_spans.push(Span::styled(" │ ", Style::default().fg(pal.muted)));
            footer_spans.push(Span::styled(
                msg.clone(),
                Style::default().fg(pal.best).add_modifier(Modifier::BOLD),
            ));
        }
    }

    frame.render_widget(
        Paragraph::new(Line::from(footer_spans)).style(Style::default().bg(pal.panel_bg)),
        root_chunks[2],
    );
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
                            state.toast = Some((
                                format!(
                                    "Opened {} ({}) in new Ptyxis tab",
                                    sess.short_id(),
                                    prof.command_hint
                                ),
                                Instant::now(),
                            ));
                        }
                        Err(e) => {
                            state.toast = Some((
                                format!("Open failed: {}", redact_sensitive_text(&e.to_string(), 80)),
                                Instant::now(),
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
                            state.toast = Some((format!("Copied: {cmd_str}"), Instant::now()));
                        }
                        Err(e) => {
                            state.toast = Some((
                                format!(
                                    "Clipboard error: {}",
                                    redact_sensitive_text(&e.to_string(), 80)
                                ),
                                Instant::now(),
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
    }

    KeyAction::Continue
}

pub fn run_live_tui(collector: &Arc<QuotaCollector>, config: AppConfig) -> io::Result<()> {
    let cached = collector.load_cached();
    let profiles = collector.profiles().to_vec();
    let mut state = DashboardState::new(profiles, config, cached);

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
        if state
            .toast
            .as_ref()
            .is_some_and(|(_, ts)| ts.elapsed() >= Duration::from_secs(3))
        {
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
                                state.toast = Some((
                                    "Syncing data, please wait...".to_string(),
                                    Instant::now(),
                                ));
                            } else if spawn_sync_worker(
                                collector,
                                &quota_sync_flag,
                                &quota_tx,
                                false,
                            ) {
                                state.is_syncing = true;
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
                                state.toast = Some((
                                    "Refreshing local telemetry...".to_string(),
                                    Instant::now(),
                                ));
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
