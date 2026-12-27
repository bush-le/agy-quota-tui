//! Zero-config profile auto-discovery and declarative configuration validator.
//!
//! Strictly forbids arbitrary shell commands (`cmd`, `shell`, etc.) in `config.json`.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::models::ProfileSpec;
use crate::security::{
    atomic_write_json, build_host_env, get_real_home_dir, get_safe_config_dir,
    get_safe_empty_workspace, kill_process_group, safe_read_json, sanitize_terminal_text,
    validate_identifier, verify_safe_executable,
    verify_safe_home_dir, SecurityError, DEFAULT_POLL_INTERVAL_SECONDS,
    MAX_POLL_INTERVAL_SECONDS, MIN_POLL_INTERVAL_SECONDS,
};

pub const ALLOWED_MODES: [&str; 4] = ["host", "toolbox", "distrobox", "isolated_home"];
pub const ALLOWED_THEMES: [&str; 7] = [
    "tokyo-night",
    "catppuccin-mocha",
    "dracula",
    "nord",
    "gruvbox",
    "github-light-high-contrast",
    "catppuccin-latte",
];
pub const ALLOWED_FILTER_MODES: [&str; 2] = ["all", "5h"];

const ALLOWED_CONFIG_KEYS: [&str; 6] = [
    "poll_interval",
    "filter_mode",
    "theme",
    "profiles",
    "analytics_refresh_secs",
    "alert_thresholds",
];
const ALLOWED_ALERT_THRESHOLD_KEYS: [&str; 3] = [
    "cache_hit_min_pct",
    "context_bloat_pct",
    "error_loop_min",
];
const ALLOWED_PROFILE_KEYS: [&str; 6] = [
    "id",
    "label",
    "command_hint",
    "mode",
    "home_dir",
    "container",
];

pub const DEFAULT_ANALYTICS_REFRESH_SECS: u64 = 5;
pub const MIN_ANALYTICS_REFRESH_SECS: u64 = 3;
pub const MAX_ANALYTICS_REFRESH_SECS: u64 = 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertThresholds {
    pub cache_hit_min_pct: u8,
    pub context_bloat_pct: u8,
    pub error_loop_min: u32,
}

impl Default for AlertThresholds {
    fn default() -> Self {
        Self {
            cache_hit_min_pct: 60,
            context_bloat_pct: 60,
            error_loop_min: 3,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub poll_interval: u64,
    pub filter_mode: String,
    pub theme: String,
    pub profiles: Option<Vec<ProfileSpec>>,
    pub analytics_refresh_secs: u64,
    pub alert_thresholds: AlertThresholds,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            poll_interval: DEFAULT_POLL_INTERVAL_SECONDS,
            filter_mode: "all".to_string(),
            theme: "tokyo-night".to_string(),
            profiles: None,
            analytics_refresh_secs: DEFAULT_ANALYTICS_REFRESH_SECS,
            alert_thresholds: AlertThresholds::default(),
        }
    }
}

/// Locate and verify the official `agy` binary from trusted canonical locations only.
/// Never searches untrusted `PATH` directories to prevent PATH shadowing attacks.
pub fn locate_agy_binary(real_home: Option<&Path>) -> Result<PathBuf, SecurityError> {
    let default_home;
    let base_ref = match real_home {
        Some(h) => h,
        None => {
            default_home = get_real_home_dir()?;
            &default_home
        }
    };
    let home = verify_safe_home_dir(base_ref, real_home)?;
    let candidates = [
        home.join(".local").join("bin").join("agy"),
        PathBuf::from("/usr/local/bin/agy"),
        PathBuf::from("/usr/bin/agy"),
    ];

    for candidate in &candidates {
        if !candidate.exists() {
            continue;
        }
        if let Ok(verified) = verify_safe_executable(candidate) {
            return Ok(verified);
        }
    }

    Err(SecurityError(
        "Could not find a safe, user/root-owned `agy` binary in ~/.local/bin or /usr/bin."
            .to_string(),
    ))
}

fn list_containers(tool_name: &str, real_home: &Path) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let tool_path = PathBuf::from(format!("/usr/bin/{tool_name}"));
    if !tool_path.exists() {
        return names;
    }

    let Ok(verified_tool) = verify_safe_executable(&tool_path) else {
        return names;
    };
    let Ok(clean_env) = build_host_env(Some(real_home)) else {
        return names;
    };
    let Ok(empty_cwd) = get_safe_empty_workspace(Some(real_home)) else {
        return names;
    };

    let Ok(mut child) = Command::new(verified_tool)
        .args(["list", "--containers"])
        .current_dir(empty_cwd)
        .env_clear()
        .envs(&clean_env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
    else {
        return names;
    };

    let stdout_pipe = child.stdout.take();
    let out_handle = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(pipe) = stdout_pipe {
            let _ = pipe.take(65_536).read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let finished_ok = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.success(),
            Ok(None) => {
                if start.elapsed() >= Duration::from_secs(5) {
                    kill_process_group(&mut child);
                    break false;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                kill_process_group(&mut child);
                break false;
            }
        }
    };

    let stdout_bytes = out_handle.join().unwrap_or_default();
    if finished_ok {
        let stdout_str = String::from_utf8_lossy(&stdout_bytes);
        for line in stdout_str.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 && parts[0] != "CONTAINER" {
                let candidate = parts[1].trim();
                if validate_identifier(candidate, "container").is_ok() {
                    names.insert(candidate.to_string());
                }
            }
        }
    }
    names
}

fn parse_profile_dir_suffix(dir_name: &str) -> Option<&str> {
    let suffix = dir_name
        .strip_prefix(".gemini-pro")
        .or_else(|| dir_name.strip_prefix(".agy-profile"))?;
    if suffix.is_empty() || suffix.len() > 32 {
        return None;
    }
    if suffix
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Some(suffix)
    } else {
        None
    }
}

fn natural_sort_key(name: &str) -> (u64, String) {
    let digits_rev: String = name
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if !digits_rev.is_empty() {
        let digits: String = digits_rev.chars().rev().collect();
        if let Ok(num) = digits.parse::<u64>() {
            return (num, name.to_string());
        }
    }
    (9999, name.to_string())
}

/// Auto-discover host and isolated Antigravity profiles without hardcoded usernames or paths.
pub fn discover_profiles(real_home: Option<&Path>) -> Result<Vec<ProfileSpec>, SecurityError> {
    discover_profiles_fast(real_home, true)
}

/// Fast profile discovery with optional container probing.
/// When `probe_containers` is `false`, skips spawning `/usr/bin/toolbox` and `/usr/bin/distrobox`
/// (saving ~80ms and ~45MB RSS for read-only local telemetry and cached snapshot commands).
pub fn discover_profiles_fast(
    real_home: Option<&Path>,
    probe_containers: bool,
) -> Result<Vec<ProfileSpec>, SecurityError> {
    let default_home;
    let base_ref = match real_home {
        Some(h) => h,
        None => {
            default_home = get_real_home_dir()?;
            &default_home
        }
    };
    let home = verify_safe_home_dir(base_ref, real_home)?;
    let mut profiles = vec![ProfileSpec {
        id: "agy".to_string(),
        label: "agy (Host)".to_string(),
        command_hint: "agy".to_string(),
        mode: "host".to_string(),
        home_dir: home.to_string_lossy().into_owned(),
        container: None,
    }];

    let mut candidate_dirs: Vec<(String, PathBuf)> = Vec::new();
    if let Ok(rd) = fs::read_dir(&home) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if parse_profile_dir_suffix(&name).is_some() {
                candidate_dirs.push((name, entry.path()));
            }
        }
    }
    if candidate_dirs.is_empty() {
        return Ok(profiles);
    }
    candidate_dirs.sort_by_key(|(name, _)| natural_sort_key(name));

    let (toolbox_containers, distrobox_containers) = if probe_containers {
        thread::scope(|s| {
            let h_tb = s.spawn(|| list_containers("toolbox", &home));
            let h_db = s.spawn(|| list_containers("distrobox", &home));
            (
                h_tb.join().unwrap_or_default(),
                h_db.join().unwrap_or_default(),
            )
        })
    } else {
        (BTreeSet::new(), BTreeSet::new())
    };

    for (name, path) in candidate_dirs {
        let Some(suffix) = parse_profile_dir_suffix(&name) else {
            continue;
        };
        let Ok(verified_dir) = verify_safe_home_dir(&path, Some(&home)) else {
            continue;
        };

        let profile_id = format!("agy{suffix}");
        if validate_identifier(&profile_id, "profile_id").is_err() {
            continue;
        }

        let candidates = [
            format!("agy-pro{suffix}"),
            format!("agy-{suffix}"),
            format!("agy{suffix}"),
        ];
        let mut selected_mode = "isolated_home".to_string();
        let mut selected_container: Option<String> = None;

        for cname in &candidates {
            if toolbox_containers.contains(cname) {
                selected_mode = "toolbox".to_string();
                selected_container = Some(cname.clone());
                break;
            }
            if distrobox_containers.contains(cname) {
                selected_mode = "distrobox".to_string();
                selected_container = Some(cname.clone());
                break;
            }
        }

        let badge = selected_container.as_deref().unwrap_or(&name);
        profiles.push(ProfileSpec {
            id: profile_id.clone(),
            label: format!("{profile_id} ({badge})"),
            command_hint: profile_id,
            mode: selected_mode,
            home_dir: verified_dir.to_string_lossy().into_owned(),
            container: selected_container,
        });
    }

    Ok(profiles)
}

/// Strictly validate a declarative profile object from `config.json`.
pub fn validate_profile_value(
    raw: &Value,
    real_home: Option<&Path>,
) -> Result<ProfileSpec, SecurityError> {
    let obj = raw
        .as_object()
        .ok_or_else(|| SecurityError("Each profile entry must be a JSON object".to_string()))?;

    for key in obj.keys() {
        if !ALLOWED_PROFILE_KEYS.contains(&key.as_str()) {
            return Err(SecurityError(format!(
                "Forbidden or unknown key in profile config: {key}"
            )));
        }
    }

    let id_raw = obj
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| SecurityError("Profile missing string 'id'".to_string()))?;
    let id = validate_identifier(id_raw, "profile.id")?.to_string();

    let mode_raw = obj
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("isolated_home")
        .trim();
    if !ALLOWED_MODES.contains(&mode_raw) {
        return Err(SecurityError(format!("Invalid profile mode: {mode_raw}")));
    }

    let home_raw = obj
        .get("home_dir")
        .and_then(Value::as_str)
        .ok_or_else(|| SecurityError(format!("Profile '{id}' missing valid 'home_dir'")))?;
    if home_raw.trim().is_empty() {
        return Err(SecurityError(format!(
            "Profile '{id}' has empty 'home_dir'"
        )));
    }
    let verified_home = verify_safe_home_dir(Path::new(home_raw.trim()), real_home)?;

    let container = match (mode_raw, obj.get("container")) {
        ("toolbox" | "distrobox", Some(Value::String(s))) if !s.trim().is_empty() => {
            Some(validate_identifier(s.trim(), "profile.container")?.to_string())
        }
        ("toolbox" | "distrobox", _) => {
            return Err(SecurityError(format!(
                "Profile '{id}' with mode '{mode_raw}' requires 'container'"
            )))
        }
        (_, None | Some(Value::Null)) => None,
        _ => {
            return Err(SecurityError(format!(
                "Profile '{id}' with mode '{mode_raw}' must not specify 'container'"
            )))
        }
    };

    let label_raw = obj.get("label").and_then(Value::as_str).unwrap_or(&id);
    let label = sanitize_terminal_text(label_raw, 40);

    let hint_raw = obj
        .get("command_hint")
        .and_then(Value::as_str)
        .unwrap_or(&id);
    let command_hint = validate_identifier(hint_raw, "profile.command_hint")?.to_string();

    Ok(ProfileSpec {
        id,
        label,
        command_hint,
        mode: mode_raw.to_string(),
        home_dir: verified_home.to_string_lossy().into_owned(),
        container,
    })
}

/// Load and validate `~/.config/agy-tui/config.json` if present, else return defaults.
pub fn load_app_config(real_home: Option<&Path>) -> Result<AppConfig, SecurityError> {
    let cfg_dir = get_safe_config_dir(real_home)?;
    let Some(val) = safe_read_json(&cfg_dir, "config.json", 65_536)? else {
        return Ok(AppConfig::default());
    };
    let obj = val
        .as_object()
        .ok_or_else(|| SecurityError("config.json must be a JSON object".to_string()))?;

    for key in obj.keys() {
        if !ALLOWED_CONFIG_KEYS.contains(&key.as_str()) {
            return Err(SecurityError(format!(
                "Unknown key in config.json: {key}"
            )));
        }
    }

    let interval = match obj.get("poll_interval") {
        None => DEFAULT_POLL_INTERVAL_SECONDS,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                SecurityError("poll_interval must be a positive integer".to_string())
            })?;
            n.clamp(MIN_POLL_INTERVAL_SECONDS, MAX_POLL_INTERVAL_SECONDS)
        }
    };

    let filter_raw = obj
        .get("filter_mode")
        .and_then(Value::as_str)
        .unwrap_or("all");
    let filter_mode = if ALLOWED_FILTER_MODES.contains(&filter_raw) {
        filter_raw.to_string()
    } else {
        "all".to_string()
    };

    let theme_raw = obj
        .get("theme")
        .and_then(Value::as_str)
        .unwrap_or("tokyo-night");
    let theme = if ALLOWED_THEMES.contains(&theme_raw) {
        theme_raw.to_string()
    } else {
        "tokyo-night".to_string()
    };

    let mut profiles: Option<Vec<ProfileSpec>> = None;
    if let Some(p_val) = obj.get("profiles") {
        if !p_val.is_null() {
            let arr = p_val.as_array().ok_or_else(|| {
                SecurityError("profiles must be a list of profile objects".to_string())
            })?;
            if arr.is_empty() || arr.len() > 12 {
                return Err(SecurityError(
                    "profiles must contain between 1 and 12 profile objects".to_string(),
                ));
            }
            let mut parsed = Vec::with_capacity(arr.len());
            let mut seen_ids = BTreeSet::new();
            for item in arr {
                let spec = validate_profile_value(item, real_home)?;
                if !seen_ids.insert(spec.id.clone()) {
                    return Err(SecurityError(format!(
                        "Duplicate profile id in config.json: {}",
                        spec.id
                    )));
                }
                parsed.push(spec);
            }
            profiles = Some(parsed);
        }
    }

    let analytics_refresh_secs = match obj.get("analytics_refresh_secs") {
        None | Some(Value::Null) => DEFAULT_ANALYTICS_REFRESH_SECS,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                SecurityError("analytics_refresh_secs must be a positive integer".to_string())
            })?;
            n.clamp(MIN_ANALYTICS_REFRESH_SECS, MAX_ANALYTICS_REFRESH_SECS)
        }
    };

    let mut alert_thresholds = AlertThresholds::default();
    if let Some(at_val) = obj.get("alert_thresholds") {
        if !at_val.is_null() {
            let at_obj = at_val.as_object().ok_or_else(|| {
                SecurityError("alert_thresholds must be a JSON object".to_string())
            })?;
            for key in at_obj.keys() {
                if !ALLOWED_ALERT_THRESHOLD_KEYS.contains(&key.as_str()) {
                    return Err(SecurityError(format!(
                        "Unknown key in alert_thresholds: {key}"
                    )));
                }
            }
            if let Some(v) = at_obj.get("cache_hit_min_pct") {
                let n = v.as_u64().ok_or_else(|| {
                    SecurityError("alert_thresholds.cache_hit_min_pct must be an integer".to_string())
                })?;
                alert_thresholds.cache_hit_min_pct = n.clamp(10, 95) as u8;
            }
            if let Some(v) = at_obj.get("context_bloat_pct") {
                let n = v.as_u64().ok_or_else(|| {
                    SecurityError("alert_thresholds.context_bloat_pct must be an integer".to_string())
                })?;
                alert_thresholds.context_bloat_pct = n.clamp(30, 95) as u8;
            }
            if let Some(v) = at_obj.get("error_loop_min") {
                let n = v.as_u64().ok_or_else(|| {
                    SecurityError("alert_thresholds.error_loop_min must be an integer".to_string())
                })?;
                alert_thresholds.error_loop_min = n.clamp(2, 20) as u32;
            }
        }
    }

    Ok(AppConfig {
        poll_interval: interval,
        filter_mode,
        theme,
        profiles,
        analytics_refresh_secs,
        alert_thresholds,
    })
}

/// Persist UI preferences safely without overwriting custom declarative profiles or optional analytics config.
pub fn save_user_preferences(
    poll_interval: u64,
    filter_mode: &str,
    theme: &str,
    real_home: Option<&Path>,
) {
    let Ok(cfg_dir) = get_safe_config_dir(real_home) else {
        return;
    };
    let existing = safe_read_json(&cfg_dir, "config.json", 65_536)
        .ok()
        .flatten();

    let safe_interval = poll_interval.clamp(MIN_POLL_INTERVAL_SECONDS, MAX_POLL_INTERVAL_SECONDS);
    let safe_filter = if ALLOWED_FILTER_MODES.contains(&filter_mode) {
        filter_mode
    } else {
        "all"
    };
    let safe_theme = if ALLOWED_THEMES.contains(&theme) {
        theme
    } else {
        "tokyo-night"
    };

    let mut payload = json!({
        "poll_interval": safe_interval,
        "filter_mode": safe_filter,
        "theme": safe_theme,
    });

    if let Some(Value::Object(old_map)) = existing {
        if let Some(map) = payload.as_object_mut() {
            if let Some(n) = old_map.get("analytics_refresh_secs").and_then(Value::as_u64) {
                map.insert(
                    "analytics_refresh_secs".to_string(),
                    json!(n.clamp(MIN_ANALYTICS_REFRESH_SECS, MAX_ANALYTICS_REFRESH_SECS)),
                );
            }
            if let Some(Value::Object(at)) = old_map.get("alert_thresholds") {
                if at.keys()
                    .all(|k| ALLOWED_ALERT_THRESHOLD_KEYS.contains(&k.as_str()))
                {
                    map.insert("alert_thresholds".to_string(), Value::Object(at.clone()));
                }
            }
            if let Some(Value::Array(arr)) = old_map.get("profiles") {
                if !arr.is_empty() && arr.len() <= 12 {
                    let mut valid_profs = Vec::with_capacity(arr.len());
                    let mut seen_ids = BTreeSet::new();
                    let mut all_valid = true;
                    for item in arr {
                        match validate_profile_value(item, real_home) {
                            Ok(spec) if seen_ids.insert(spec.id.clone()) => valid_profs.push(spec),
                            _ => {
                                all_valid = false;
                                break;
                            }
                        }
                    }
                    if all_valid {
                        if let Ok(profs_val) = serde_json::to_value(valid_profs) {
                            map.insert("profiles".to_string(), profs_val);
                        }
                    }
                }
            }
        }
    }

    if let Ok(bytes) = serde_json::to_vec_pretty(&payload) {
        let _ = atomic_write_json(&cfg_dir, "config.json", &bytes);
    }
}

/// Return validated `AppConfig` and the list of active profiles (configured or auto-discovered).
pub fn get_active_profiles(
    real_home: Option<&Path>,
) -> Result<(AppConfig, Vec<ProfileSpec>), SecurityError> {
    get_active_profiles_fast(real_home, true)
}

/// Fast variant of `get_active_profiles` allowing callers to skip container subprocess probing.
pub fn get_active_profiles_fast(
    real_home: Option<&Path>,
    probe_containers: bool,
) -> Result<(AppConfig, Vec<ProfileSpec>), SecurityError> {
    let config = load_app_config(real_home)?;
    let profiles = match &config.profiles {
        Some(p) => p.clone(),
        None => discover_profiles_fast(real_home, probe_containers)?,
    };
    Ok((config, profiles))
}
