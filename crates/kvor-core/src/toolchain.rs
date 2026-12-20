use crate::path::strip_windows_verbatim_prefix;
use crate::profile::{CompanionKind, StackId, ToolRole, WorkspaceProfile};
use kvor_json::{JsonValue, obj};
use kvor_lsp::{LspSpawnConfig, apply_env_overrides, scrub_command_env};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ToolId {
  Tvek,
  Svol,
  Ruff,
  Ty,
  RustAnalyzer,
  Gopls,
  Biome,
  Taplo,
  TypeScriptLanguageServer,
  SvelteServer,
  AstroLs,
}
impl ToolId {
  pub const ALL: [Self; 11] = [
    Self::Tvek,
    Self::Svol,
    Self::Ruff,
    Self::Ty,
    Self::RustAnalyzer,
    Self::Gopls,
    Self::Biome,
    Self::Taplo,
    Self::TypeScriptLanguageServer,
    Self::SvelteServer,
    Self::AstroLs,
  ];
  #[must_use]
  pub const fn bin_name(self) -> &'static str {
    match self {
      Self::Tvek => "tvek",
      Self::Svol => "svol",
      Self::Ruff => "ruff",
      Self::Ty => "ty",
      Self::RustAnalyzer => "rust-analyzer",
      Self::Gopls => "gopls",
      Self::Biome => "biome",
      Self::Taplo => "taplo",
      Self::TypeScriptLanguageServer => "typescript-language-server",
      Self::SvelteServer => "svelteserver",
      Self::AstroLs => "astro-ls",
    }
  }
  #[must_use]
  pub const fn default_lsp_args(self) -> &'static [&'static str] {
    match self {
      Self::Tvek | Self::Svol | Self::Ruff | Self::Ty => &["server"],
      Self::RustAnalyzer => &[],
      Self::Gopls => &["serve"],
      Self::Biome => &["lsp-proxy"],
      Self::Taplo => &["lsp", "stdio"],
      Self::TypeScriptLanguageServer | Self::SvelteServer | Self::AstroLs => &["--stdio"],
    }
  }
  #[must_use]
  pub const fn version_args(self) -> &'static [&'static str] {
    match self {
      Self::Gopls => &["version"],
      Self::Tvek
      | Self::Svol
      | Self::Ruff
      | Self::Ty
      | Self::RustAnalyzer
      | Self::Biome
      | Self::Taplo
      | Self::TypeScriptLanguageServer
      | Self::SvelteServer
      | Self::AstroLs => &["--version"],
    }
  }
  #[must_use]
  pub const fn weight(self) -> u8 {
    match self {
      Self::Tvek | Self::Svol | Self::Ruff | Self::Ty | Self::Biome | Self::Taplo => 1,
      Self::RustAnalyzer | Self::Gopls | Self::TypeScriptLanguageServer | Self::SvelteServer | Self::AstroLs => 2,
    }
  }
  #[must_use]
  pub const fn idle_ttl(self) -> Duration {
    if self.weight() == 1 { Duration::from_secs(30 * 60) } else { Duration::from_secs(15 * 60) }
  }
  #[must_use]
  pub const fn languages_label(self) -> &'static str {
    match self {
      Self::Tvek => "json, jsonc",
      Self::Svol => "xml, xsd, svg",
      Self::Ruff => "python (lint/fix)",
      Self::Ty => "python (types)",
      Self::RustAnalyzer => "rust",
      Self::Gopls => "go",
      Self::Biome => "js, ts, css",
      Self::Taplo => "toml",
      Self::TypeScriptLanguageServer => "ts, js (types)",
      Self::SvelteServer => "svelte",
      Self::AstroLs => "astro",
    }
  }

  /// Servers that execute repository-controlled code on startup (build scripts, proc-macros, JS/TS configs/plugins).
  /// They only spawn in trusted subroots.
  #[must_use]
  pub const fn executes_repo_code(self) -> bool {
    match self {
      Self::RustAnalyzer | Self::TypeScriptLanguageServer | Self::SvelteServer | Self::AstroLs => true,
      Self::Tvek | Self::Svol | Self::Ruff | Self::Ty | Self::Gopls | Self::Biome | Self::Taplo => false,
    }
  }

  /// Servers that perform asynchronous workspace indexing after `initialized`.
  #[must_use]
  pub const fn has_background_indexing(self) -> bool {
    match self {
      Self::RustAnalyzer
      | Self::Gopls
      | Self::Ty
      | Self::TypeScriptLanguageServer
      | Self::SvelteServer
      | Self::AstroLs => true,
      Self::Tvek | Self::Svol | Self::Ruff | Self::Biome | Self::Taplo => false,
    }
  }

  /// Servers that support semantic `workspace/symbol` queries.
  #[must_use]
  pub const fn supports_workspace_symbols(self) -> bool {
    match self {
      Self::RustAnalyzer
      | Self::Gopls
      | Self::Ty
      | Self::TypeScriptLanguageServer
      | Self::SvelteServer
      | Self::AstroLs => true,
      Self::Tvek | Self::Svol | Self::Ruff | Self::Biome | Self::Taplo => false,
    }
  }

  /// Environment hardening applied to every spawn of this server, regardless of trust: `(set, remove)`.
  #[must_use]
  pub const fn spawn_env(self) -> (&'static [(&'static str, &'static str)], &'static [&'static str]) {
    match self {
      Self::Gopls => (&[("GOTOOLCHAIN", "local")], &["GOFLAGS"]),
      Self::TypeScriptLanguageServer | Self::SvelteServer | Self::AstroLs => (&[], &["NODE_OPTIONS"]),
      Self::Tvek | Self::Svol | Self::Ruff | Self::Ty | Self::RustAnalyzer | Self::Biome | Self::Taplo => (&[], &[]),
    }
  }

  #[must_use]
  pub const fn role(self) -> ToolRole {
    match self {
      Self::RustAnalyzer => ToolRole::CodeStack(StackId::Rust),
      Self::Gopls => ToolRole::CodeStack(StackId::Go),
      Self::Ruff | Self::Ty => ToolRole::CodeStack(StackId::Python),
      Self::Biome | Self::TypeScriptLanguageServer => ToolRole::CodeStack(StackId::JsTs),
      Self::SvelteServer => ToolRole::CodeStack(StackId::Svelte),
      Self::AstroLs => ToolRole::CodeStack(StackId::Astro),
      Self::Taplo => ToolRole::Companion(CompanionKind::Toml),
      Self::Tvek => ToolRole::Companion(CompanionKind::Json),
      Self::Svol => ToolRole::Companion(CompanionKind::Xml),
    }
  }

  #[must_use]
  pub fn parse_bin_name(raw: &str) -> Option<Self> {
    match raw {
      "tvek" => Some(Self::Tvek),
      "svol" => Some(Self::Svol),
      "ruff" => Some(Self::Ruff),
      "ty" => Some(Self::Ty),
      "rust-analyzer" => Some(Self::RustAnalyzer),
      "gopls" => Some(Self::Gopls),
      "biome" => Some(Self::Biome),
      "taplo" => Some(Self::Taplo),
      "typescript-language-server" => Some(Self::TypeScriptLanguageServer),
      "svelteserver" => Some(Self::SvelteServer),
      "astro-ls" => Some(Self::AstroLs),
      _ => None,
    }
  }

  #[must_use]
  pub const fn external_install_hint(self) -> Option<&'static str> {
    match self {
      Self::RustAnalyzer => Some("rustup component add rust-analyzer"),
      Self::Gopls => Some("go install golang.org/x/tools/gopls@latest"),
      Self::TypeScriptLanguageServer => Some("npm install -g typescript typescript-language-server"),
      Self::SvelteServer => Some("npm install -g svelte-language-server"),
      Self::AstroLs => Some("npm install -g @astrojs/language-server"),
      Self::Tvek | Self::Svol | Self::Ruff | Self::Ty | Self::Biome | Self::Taplo => None,
    }
  }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ToolSource { KvorBin, SystemPath }
impl ToolSource { #[must_use] pub const fn as_str(self) -> &'static str { match self { Self::KvorBin => "~/.kvor/bin", Self::SystemPath => "$PATH" } } }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedTool { pub tool: ToolId, pub executable: PathBuf, pub source: ToolSource }
impl ResolvedTool {
  #[must_use]
  pub fn lsp_args(&self) -> Vec<String> {
    self.tool.default_lsp_args().iter().map(|&a| a.to_owned()).collect()
  }

  /// Spawn configuration for this tool rooted at `subroot`, with [`ToolId::spawn_env`],
  /// cooperative CPU/target-dir tuning, and tiered `heavy_rpc_timeout` applied.
  #[must_use]
  pub fn spawn_config(&self, root_uri: String, subroot: PathBuf) -> LspSpawnConfig {
    let cores = crate::resources::logical_cores();
    let shared_target = std::env::var_os("KVOR_RA_SHARED_TARGET_DIR").is_some_and(|v| v == "1");
    let init_opts = match self.tool {
      ToolId::AstroLs => probe_astro_tsdk(&subroot),
      ToolId::RustAnalyzer => Some(rust_analyzer_init_options(cores, shared_target)),
      _ => None,
    };
    let (env_set, env_remove) = self.tool.spawn_env();
    let mut cfg = LspSpawnConfig::new(self.tool.bin_name(), self.executable.clone(), self.lsp_args(), root_uri, subroot)
      .with_env_overrides(env_set, env_remove);
    if self.tool == ToolId::Gopls && std::env::var_os("GOMAXPROCS").is_none() {
      let procs = (cores / 2).clamp(1, 8).to_string();
      cfg.env_set.push(("GOMAXPROCS".to_owned(), procs));
    }
    if self.tool.weight() >= 2 {
      cfg = cfg.with_heavy_rpc_timeout(Duration::from_secs(15));
    }
    if let Some(opts) = init_opts {
      cfg = cfg.with_initialization_options(opts);
    }
    cfg
  }
}

#[must_use]
fn rust_analyzer_init_options(cores: usize, shared_target_dir: bool) -> JsonValue {
  let ra_threads = (cores / 2).clamp(1, 8);
  if shared_target_dir {
    obj([("numThreads", ra_threads.into())])
  } else {
    obj([
      ("numThreads", ra_threads.into()),
      ("cargo", obj([("targetDir", true.into())])),
    ])
  }
}

/// Probes `<subroot>/node_modules/typescript/lib` for `astro-ls` `initializationOptions.typescript.tsdk`.
/// Enforces canonical confinement within `subroot` so symlinked `node_modules` cannot escape.
fn probe_astro_tsdk(subroot: &Path) -> Option<JsonValue> {
  let canon_subroot = strip_windows_verbatim_prefix(&fs::canonicalize(subroot).ok()?);
  if !is_clean_abs_path(&canon_subroot) { return None; }
  let candidate = canon_subroot.join("node_modules").join("typescript").join("lib");
  let canon_tsdk = strip_windows_verbatim_prefix(&fs::canonicalize(&candidate).ok()?);
  if !is_clean_abs_path(&canon_tsdk) || !canon_tsdk.starts_with(&canon_subroot) { return None; }
  if !fs::metadata(&canon_tsdk).is_ok_and(|m| m.is_dir()) { return None; }
  let has_ts_lib = ["tsserverlibrary.js", "typescript.js"].iter().any(|file_name| {
    let file_path = canon_tsdk.join(file_name);
    fs::canonicalize(&file_path).is_ok_and(|c| {
      let clean = strip_windows_verbatim_prefix(&c);
      clean.starts_with(&canon_subroot) && fs::metadata(&clean).is_ok_and(|m| m.is_file())
    })
  });
  if !has_ts_lib { return None; }
  let tsdk_str = canon_tsdk.to_str()?;
  Some(obj([("typescript", obj([("tsdk", tsdk_str.into())]))]))
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ToolHealth {
  Ok,
  Missing,
  ExecFailed,
}

impl ToolHealth {
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Ok => "ok",
      Self::Missing => "missing",
      Self::ExecFailed => "exec_failed",
    }
  }
}

#[derive(Clone, Debug)]
pub struct DoctorToolReport {
  pub tool: ToolId,
  pub installed: bool,
  pub status: ToolHealth,
  pub exec_error: Option<String>,
  pub executable: Option<PathBuf>,
  pub source: Option<ToolSource>,
  pub version: Option<String>,
  pub lsp_args: &'static [&'static str],
  pub languages: &'static str,
  pub workspace_active: Option<bool>,
}
impl DoctorToolReport {
  #[must_use]
  pub fn to_json(&self) -> JsonValue {
    let cmd_a = std::iter::once(self.tool.bin_name()).chain(self.lsp_args.iter().copied()).map(JsonValue::from).collect();
    let mut fields = vec![
      ("tool".to_owned(), self.tool.bin_name().into()),
      ("installed".to_owned(), self.installed.into()),
      ("status".to_owned(), self.status.as_str().into()),
      ("exec_error".to_owned(), self.exec_error.as_deref().map_or(JsonValue::Null, JsonValue::from)),
      ("executable".to_owned(), self.executable.as_ref().map_or(JsonValue::Null, |p| p.display().to_string().into())),
      ("source".to_owned(), self.source.map_or(JsonValue::Null, |s| s.as_str().into())),
      ("version".to_owned(), self.version.as_deref().map_or(JsonValue::Null, JsonValue::from)),
      ("lsp_command".to_owned(), JsonValue::Array(cmd_a)),
      ("languages".to_owned(), self.languages.into()),
    ];
    if let Some(active) = self.workspace_active {
      fields.push(("workspace_active".to_owned(), active.into()));
    }
    JsonValue::Object(fields)
  }
}

#[must_use]
pub fn resolve_tool(tool: ToolId) -> Option<ResolvedTool> {
  let kb = kvor_bin_dir();
  let raw_dirs: Vec<PathBuf> = std::env::var_os("PATH").map(|r| std::env::split_paths(&r).collect()).unwrap_or_default();
  let allow_win = std::env::var_os("KVOR_WSL_WINDOWS_PATH").is_some_and(|v| v == "1");
  let dirs = crate::resources::filter_wsl_path_dirs(raw_dirs, crate::resources::is_wsl(), allow_win);
  resolve_tool_in_dirs(tool, kb.as_deref(), &dirs)
}

#[must_use]
pub fn resolve_tool_in_dirs(tool: ToolId, kvor_bin: Option<&Path>, dirs: &[PathBuf]) -> Option<ResolvedTool> {
  if let Some(exe) = kvor_bin.and_then(|d| probe_kvor_bin_dir(d, tool.bin_name())) {
    return Some(ResolvedTool { tool, executable: exe, source: ToolSource::KvorBin });
  }
  dirs.iter().find_map(|d| probe_dir(d, tool.bin_name()).map(|exe| ResolvedTool { tool, executable: exe, source: ToolSource::SystemPath }))
}

fn canonical_search_dirs() -> (Option<PathBuf>, Vec<PathBuf>) {
  let kvor_bin = kvor_bin_dir().and_then(|d| canonicalize_clean_dir(&d));
  let allow_win = std::env::var_os("KVOR_WSL_WINDOWS_PATH").is_some_and(|v| v == "1");
  let raw_dirs: Vec<PathBuf> = std::env::var_os("PATH").map(|r| std::env::split_paths(&r).collect()).unwrap_or_default();
  let filtered = crate::resources::filter_wsl_path_dirs(raw_dirs, crate::resources::is_wsl(), allow_win);
  let path_dirs: Vec<PathBuf> = filtered.into_iter().filter_map(|d| canonicalize_clean_dir(&d)).collect();
  (kvor_bin, path_dirs)
}

/// Resolves every tool in `tools` while canonicalizing `~/.kvor/bin` and `$PATH` directories once per call.
#[must_use]
pub fn resolve_tools_batch(tools: &[ToolId]) -> Vec<(ToolId, Option<ResolvedTool>)> {
  if tools.is_empty() {
    return Vec::new();
  }
  let (kvor_bin, path_dirs) = canonical_search_dirs();
  tools
    .iter()
    .map(|&t| (t, resolve_tool_in_canonical_dirs(t, kvor_bin.as_deref(), &path_dirs)))
    .collect()
}

const MAX_DOCTOR_WORKERS: usize = 4;

#[must_use]
pub fn run_doctor() -> Vec<DoctorToolReport> {
  run_doctor_impl(None)
}

#[must_use]
pub fn run_doctor_for_profile(profile: &WorkspaceProfile) -> Vec<DoctorToolReport> {
  run_doctor_impl(Some(profile))
}

fn run_doctor_impl(profile: Option<&WorkspaceProfile>) -> Vec<DoctorToolReport> {
  let (kvor_bin, path_dirs) = canonical_search_dirs();
  let tools = ToolId::ALL;
  let worker_count = MAX_DOCTOR_WORKERS.min(tools.len()).max(1);
  let next_idx = AtomicUsize::new(0);
  let mut indexed: Vec<(usize, DoctorToolReport)> = thread::scope(|s| {
    let handles: Vec<_> = (0..worker_count)
      .map(|_| {
        let kb_ref = kvor_bin.as_deref();
        let dirs_ref = path_dirs.as_slice();
        let next_ref = &next_idx;
        s.spawn(move || {
          let mut local = Vec::new();
          loop {
            let idx = next_ref.fetch_add(1, Ordering::Relaxed);
            if idx >= tools.len() { break; }
            let t = tools[idx];
            let workspace_active = profile.map(|p| p.active_tools.get(&t).is_some_and(|a| a.is_plan_active()));
            let report = match resolve_tool_in_canonical_dirs(t, kb_ref, dirs_ref) {
              None => DoctorToolReport {
                tool: t,
                installed: false,
                status: ToolHealth::Missing,
                exec_error: None,
                executable: None,
                source: None,
                version: None,
                lsp_args: t.default_lsp_args(),
                languages: t.languages_label(),
                workspace_active,
              },
              Some(r) => {
                let (status, version, exec_error) = match probe_tool_version(t, &r.executable) {
                  VersionProbe::Ok(ver) => (ToolHealth::Ok, Some(ver), None),
                  VersionProbe::ExecFailed(err) => (ToolHealth::ExecFailed, None, Some(err)),
                };
                DoctorToolReport {
                  tool: t,
                  installed: true,
                  status,
                  exec_error,
                  executable: Some(r.executable),
                  source: Some(r.source),
                  version,
                  lsp_args: t.default_lsp_args(),
                  languages: t.languages_label(),
                  workspace_active,
                }
              }
            };
            local.push((idx, report));
          }
          local
        })
      })
      .collect();
    handles.into_iter().filter_map(|h| h.join().ok()).flatten().collect()
  });
  indexed.sort_unstable_by_key(|(idx, _)| *idx);
  indexed.into_iter().map(|(_, rep)| rep).collect()
}

fn canonicalize_clean_dir(dir: &Path) -> Option<PathBuf> {
  if !is_clean_abs_path(dir) { return None; }
  let canon = strip_windows_verbatim_prefix(&fs::canonicalize(dir).ok()?);
  (is_clean_abs_path(&canon) && fs::metadata(&canon).is_ok_and(|m| m.is_dir())).then_some(canon)
}

fn kvor_bin_dir() -> Option<PathBuf> {
  let resolved = crate::state::resolve_kvor_dir()?;
  kvor_bin_dir_for(&resolved)
}

fn kvor_bin_dir_for(resolved: &crate::state::ResolvedStateDir) -> Option<PathBuf> {
  let owner_ref = resolved.kvor_dir.parent()?;
  if !is_hardened_kvor_dir(&resolved.kvor_dir, owner_ref) {
    return None;
  }
  let bin = resolved.kvor_dir.join("bin");
  if !is_hardened_kvor_dir(&bin, &resolved.kvor_dir) {
    return None;
  }
  Some(bin)
}

fn is_hardened_kvor_dir(dir: &Path, owner_ref: &Path) -> bool {
  let Ok(meta) = fs::symlink_metadata(dir) else { return false };
  if meta.file_type().is_symlink() || !meta.is_dir() {
    return false;
  }
  verify_kvor_entry_unix(owner_ref, &meta)
}

#[cfg(unix)]
fn verify_kvor_entry_unix(owner_ref: &Path, meta: &fs::Metadata) -> bool {
  use std::os::unix::fs::MetadataExt;
  meta.mode() & 0o022 == 0
    && crate::state::verify_owner_uid(owner_ref, meta.uid()).unwrap_or(false)
}

#[cfg(not(unix))]
fn verify_kvor_entry_unix(_owner_ref: &Path, _meta: &fs::Metadata) -> bool {
  true
}

/// The user's home directory from `USERPROFILE`/`HOME`, only when it is a clean absolute non-UNC path.
pub(crate) fn home_dir() -> Option<PathBuf> {
  let h = if cfg!(windows) { std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) } else { std::env::var_os("HOME") };
  home_dir_from(h)
}

fn home_dir_from(raw: Option<std::ffi::OsString>) -> Option<PathBuf> {
  let p = PathBuf::from(raw?);
  is_clean_abs_path(&p).then_some(p)
}

pub(crate) fn is_clean_abs_path(p: &Path) -> bool {
  !p.as_os_str().is_empty()
    && !crate::state::is_unc_or_leading_double_slash(p)
    && !crate::path::has_reserved_device_name(p)
    && p.is_absolute()
    && !p.components().any(|c| matches!(c, Component::CurDir | Component::ParentDir))
}

/// Probes a user-trusted executable directory (`~/.kvor/bin` or an absolute `$PATH` entry) for `bin`.
///
/// For `$PATH` entries, symlinks are followed on purpose: Homebrew and `uv tool` install tools as symlinks.
/// The link target must canonicalise to a clean absolute path naming a regular executable file (an `.exe` on
/// Windows). For `kvor_bin`, both directory and executable must be non-symlinks, non-group/world-writable,
/// and owner-verified on Unix.
fn resolve_tool_in_canonical_dirs(tool: ToolId, kvor_bin: Option<&Path>, dirs: &[PathBuf]) -> Option<ResolvedTool> {
  if let Some(exe) = kvor_bin.and_then(|d| probe_canonical_kvor_bin_dir(d, tool.bin_name())) {
    return Some(ResolvedTool { tool, executable: exe, source: ToolSource::KvorBin });
  }
  dirs.iter().find_map(|d| probe_canonical_dir(d, tool.bin_name()).map(|exe| ResolvedTool { tool, executable: exe, source: ToolSource::SystemPath }))
}

fn probe_kvor_bin_dir(dir: &Path, bin: &str) -> Option<PathBuf> {
  if !is_clean_abs_path(dir) { return None; }
  let owner_ref = dir.parent().unwrap_or(dir);
  if !is_hardened_kvor_dir(dir, owner_ref) { return None; }
  let canon_dir = canonicalize_clean_dir(dir)?;
  probe_canonical_kvor_bin_dir(&canon_dir, bin)
}

fn probe_canonical_kvor_bin_dir(canon_dir: &Path, bin: &str) -> Option<PathBuf> {
  let file_name = if cfg!(windows) { format!("{bin}.exe") } else { bin.to_owned() };
  let candidate = canon_dir.join(file_name);
  let exe_meta = fs::symlink_metadata(&candidate).ok()?;
  if exe_meta.file_type().is_symlink() || !exe_meta.is_file() { return None; }
  if !verify_kvor_entry_unix(canon_dir, &exe_meta) || !is_exe(&exe_meta) { return None; }
  let target = strip_windows_verbatim_prefix(&fs::canonicalize(&candidate).ok()?);
  if !is_clean_abs_path(&target) || !has_executable_extension(&target) { return None; }
  Some(candidate)
}

fn probe_dir(dir: &Path, bin: &str) -> Option<PathBuf> {
  let canon_dir = canonicalize_clean_dir(dir)?;
  probe_canonical_dir(&canon_dir, bin)
}

fn probe_canonical_dir(canon_dir: &Path, bin: &str) -> Option<PathBuf> {
  let file_name = if cfg!(windows) { format!("{bin}.exe") } else { bin.to_owned() };
  let candidate = canon_dir.join(file_name);
  let target = strip_windows_verbatim_prefix(&fs::canonicalize(&candidate).ok()?);
  if !is_clean_abs_path(&target) || !has_executable_extension(&target) { return None; }
  let target_meta = fs::metadata(&target).ok()?;
  (target_meta.is_file() && is_exe(&target_meta)).then_some(candidate)
}

fn has_executable_extension(target: &Path) -> bool {
  !cfg!(windows) || target.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe"))
}

#[cfg(unix)] fn is_exe(m: &fs::Metadata) -> bool { use std::os::unix::fs::PermissionsExt; (m.permissions().mode() & 0o111) != 0 }
#[cfg(not(unix))] fn is_exe(_: &fs::Metadata) -> bool { true }

const MAX_PROBE_BYTES: usize = 256;
const MAX_PROBE_DRAIN_BYTES: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
enum VersionProbe {
  Ok(String),
  ExecFailed(String),
}

fn probe_tool_version(tool: ToolId, exe: &Path) -> VersionProbe {
  if !exe.is_absolute() {
    return VersionProbe::ExecFailed("executable path is not absolute".into());
  }
  let mut cmd = Command::new(exe);
  cmd
    .args(tool.version_args())
    .current_dir(std::env::temp_dir())
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
  scrub_command_env(&mut cmd);
  let (env_set, env_remove) = tool.spawn_env();
  apply_env_overrides(&mut cmd, env_set, env_remove);
  let mut ch = match cmd.spawn() {
    Ok(child) => child,
    Err(err) => return VersionProbe::ExecFailed(sanitize_probe_error(&format!("spawn failed: {}", err.kind()))),
  };
  let so = ch.stdout.take();
  let se = ch.stderr.take();
  // Detached bounded pipe readers prevent indefinite join hangs if a timed-out child
  // leaves a grandchild holding stdout/stderr open.
  let (out_tx, out_rx) = mpsc::sync_channel(1);
  let (err_tx, err_rx) = mpsc::sync_channel(1);
  thread::spawn(move || { let _ = out_tx.send(drain_probe_pipe(so)); });
  thread::spawn(move || { let _ = err_tx.send(drain_probe_pipe(se)); });
  let dl = Instant::now() + Duration::from_secs(2);
  let status = loop {
    match ch.try_wait() {
      Ok(Some(st)) => break st,
      Ok(None) => {
        if Instant::now() >= dl {
          let _ = ch.kill();
          let _ = ch.wait();
          return VersionProbe::ExecFailed("timed out after 2s".into());
        }
        thread::sleep(Duration::from_millis(10));
      }
      Err(err) => {
        let _ = ch.kill();
        let _ = ch.wait();
        return VersionProbe::ExecFailed(sanitize_probe_error(&format!("wait failed: {}", err.kind())));
      }
    }
  };
  let stdout_bytes = out_rx.recv_timeout(Duration::from_millis(250)).unwrap_or_default();
  let stderr_bytes = err_rx.recv_timeout(Duration::from_millis(250)).unwrap_or_default();
  if status.success() {
    first_clean_line(&stdout_bytes)
      .map_or_else(|| VersionProbe::ExecFailed("empty version output".into()), VersionProbe::Ok)
  } else {
    let msg = first_clean_line(&stderr_bytes).unwrap_or_else(|| {
      status.code().map_or_else(
        || "terminated by signal".into(),
        |code| format!("exit status {code}"),
      )
    });
    VersionProbe::ExecFailed(sanitize_probe_error(&msg))
  }
}

fn drain_probe_pipe<R: Read>(pipe: Option<R>) -> Vec<u8> {
  let Some(mut reader) = pipe else { return Vec::new() };
  let mut raw = Vec::with_capacity(128);
  let mut scratch = [0u8; 1024];
  let mut drained = 0usize;
  loop {
    let n = match reader.read(&mut scratch) {
      Ok(0) => break,
      Ok(n) => n,
      Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
      Err(_) => break,
    };
    if raw.len() < MAX_PROBE_BYTES {
      let take = n.min(MAX_PROBE_BYTES - raw.len());
      raw.extend_from_slice(&scratch[..take]);
    }
    drained = drained.saturating_add(n);
    if drained >= MAX_PROBE_DRAIN_BYTES {
      break;
    }
  }
  raw
}

fn first_clean_line(raw: &[u8]) -> Option<String> {
  let text = String::from_utf8_lossy(raw);
  for line in text.lines() {
    let cleaned = crate::trust::strip_control_and_bidi(line);
    let trimmed = cleaned.trim();
    if !trimmed.is_empty() {
      return Some(truncate_utf8(trimmed, 256).to_owned());
    }
  }
  None
}

fn sanitize_probe_error(raw: &str) -> String {
  let cleaned = crate::trust::strip_control_and_bidi(raw);
  truncate_utf8(cleaned.trim(), 256).to_owned()
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
  if s.len() <= max_bytes { return s; }
  let mut end = max_bytes;
  while !s.is_char_boundary(end) { end -= 1; }
  &s[..end]
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::time::UNIX_EPOCH;

  #[test]
  fn presets_weights_and_ttls() {
    assert_eq!(ToolId::ALL.len(), 11);
    assert!(resolve_tool_in_dirs(ToolId::Tvek, Some(Path::new(".")), &[PathBuf::new(), PathBuf::from(".")]).is_none());
    for t in [ToolId::Tvek, ToolId::Svol, ToolId::Ruff, ToolId::Ty] {
      assert_eq!((t.weight(), t.idle_ttl(), t.default_lsp_args()), (1, Duration::from_secs(1800), &["server"][..]));
    }
    assert_eq!((ToolId::Biome.weight(), ToolId::Biome.idle_ttl(), ToolId::Biome.default_lsp_args()), (1, Duration::from_secs(1800), &["lsp-proxy"][..]));
    assert_eq!((ToolId::Taplo.weight(), ToolId::Taplo.idle_ttl(), ToolId::Taplo.default_lsp_args()), (1, Duration::from_secs(1800), &["lsp", "stdio"][..]));
    assert_eq!((ToolId::RustAnalyzer.weight(), ToolId::RustAnalyzer.idle_ttl(), ToolId::RustAnalyzer.default_lsp_args()), (2, Duration::from_secs(900), &[][..]));
    assert_eq!((ToolId::Gopls.weight(), ToolId::Gopls.idle_ttl(), ToolId::Gopls.default_lsp_args()), (2, Duration::from_secs(900), &["serve"][..]));
    for t in [ToolId::TypeScriptLanguageServer, ToolId::SvelteServer, ToolId::AstroLs] {
      assert_eq!((t.weight(), t.idle_ttl(), t.default_lsp_args()), (2, Duration::from_secs(900), &["--stdio"][..]));
    }
  }

  #[test]
  fn is_clean_abs_path_rejects_reserved_devices_and_ads() {
    for bad in [r"C:\CON", r"C:\u:ads", r"C:\Users\dev\NUL.txt", r"\\.\pipe\x", "/CON", "/tmp/u:ads"] {
      assert!(!is_clean_abs_path(Path::new(bad)), "must reject {bad}");
    }
    let valid = if cfg!(windows) { r"C:\Users\dev\.kvor" } else { "/home/dev/.kvor" };
    assert!(is_clean_abs_path(Path::new(valid)));
  }

  #[derive(Debug, PartialEq, Eq)]
  enum EnvState { Untouched, Set(String), Removed }

  fn env_of(cmd: &Command, name: &str) -> EnvState {
    match cmd.get_envs().find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(name)) {
      None => EnvState::Untouched,
      Some((_, None)) => EnvState::Removed,
      Some((_, Some(value))) => EnvState::Set(value.to_string_lossy().into_owned()),
    }
  }

  #[test]
  fn trust_classification_and_spawn_env_hardening() {
    let gated: Vec<ToolId> = ToolId::ALL.into_iter().filter(|t| t.executes_repo_code()).collect();
    assert_eq!(gated, vec![ToolId::RustAnalyzer, ToolId::TypeScriptLanguageServer, ToolId::SvelteServer, ToolId::AstroLs]);

    let command_for = |tool: ToolId| {
      let resolved = ResolvedTool { tool, executable: PathBuf::from("/opt/lsp/bin"), source: ToolSource::SystemPath };
      kvor_lsp::LspServerHandle::build_command(&resolved.spawn_config("file:///w".into(), std::env::temp_dir()))
    };
    let gopls = command_for(ToolId::Gopls);
    assert_eq!(env_of(&gopls, "GOTOOLCHAIN"), EnvState::Set("local".into()));
    assert_eq!(env_of(&gopls, "GOFLAGS"), EnvState::Removed);
    assert_eq!(env_of(&gopls, "NODE_OPTIONS"), EnvState::Untouched);

    for node_tool in [ToolId::TypeScriptLanguageServer, ToolId::SvelteServer, ToolId::AstroLs] {
      let cmd = command_for(node_tool);
      assert_eq!(env_of(&cmd, "NODE_OPTIONS"), EnvState::Removed);
      assert_eq!((env_of(&cmd, "GOTOOLCHAIN"), env_of(&cmd, "GOFLAGS")), (EnvState::Untouched, EnvState::Untouched));
    }

    for untouched in [ToolId::Tvek, ToolId::Svol, ToolId::Ruff, ToolId::Ty, ToolId::RustAnalyzer, ToolId::Biome, ToolId::Taplo] {
      let cmd = command_for(untouched);
      assert_eq!(
        (env_of(&cmd, "GOTOOLCHAIN"), env_of(&cmd, "GOFLAGS"), env_of(&cmd, "NODE_OPTIONS")),
        (EnvState::Untouched, EnvState::Untouched, EnvState::Untouched)
      );
    }
  }

  #[test]
  fn astro_tsdk_probe_confined_to_subroot() -> Result<(), Box<dyn std::error::Error>> {
    let nonce = std::time::SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let temp = std::env::temp_dir().join(format!("kv-tsdk-{}-{nonce}", std::process::id()));
    let (sub, outside) = (temp.join("astro-app"), temp.join("outside_ts_lib"));
    let tsdk_dir = sub.join("node_modules/typescript/lib");
    fs::create_dir_all(&tsdk_dir)?;
    fs::create_dir_all(&outside)?;
    fs::write(outside.join("typescript.js"), b"// outside")?;

    // Missing tsserverlibrary.js / typescript.js -> None
    let resolved_astro = ResolvedTool { tool: ToolId::AstroLs, executable: PathBuf::from("/opt/astro-ls"), source: ToolSource::SystemPath };
    assert!(resolved_astro.spawn_config("file:///w".into(), sub.clone()).initialization_options.is_none());

    // Valid typescript.js inside subroot -> attached
    fs::write(tsdk_dir.join("typescript.js"), b"// ts")?;
    let cfg = resolved_astro.spawn_config("file:///w".into(), sub.clone());
    let tsdk_val = cfg.initialization_options
      .as_ref()
      .and_then(|o| o.get("typescript"))
      .and_then(|t| t.get("tsdk"))
      .and_then(JsonValue::as_str)
      .ok_or("expected tsdk initializationOptions")?;
    assert!(Path::new(tsdk_val).ends_with(Path::new("node_modules/typescript/lib")));

    // Non-AstroLs never attaches initializationOptions
    let resolved_ts = ResolvedTool { tool: ToolId::TypeScriptLanguageServer, executable: PathBuf::from("/opt/tsls"), source: ToolSource::SystemPath };
    assert!(resolved_ts.spawn_config("file:///w".into(), sub.clone()).initialization_options.is_none());

    // Symlink escape on node_modules/typescript/lib -> rejected (None)
    let esc_sub = temp.join("astro-esc");
    fs::create_dir_all(esc_sub.join("node_modules/typescript"))?;
    #[cfg(windows)]
    let link_ok = std::process::Command::new("cmd")
      .args(["/C", "mklink", "/J"])
      .arg(esc_sub.join("node_modules/typescript/lib"))
      .arg(&outside)
      .output()
      .is_ok_and(|o| o.status.success());
    #[cfg(unix)]
    let link_ok = std::os::unix::fs::symlink(&outside, esc_sub.join("node_modules/typescript/lib")).is_ok();
    if link_ok {
      assert!(resolved_astro.spawn_config("file:///w".into(), esc_sub).initialization_options.is_none(), "escaped tsdk must be rejected");
    }

    // Valid tsserverlibrary.js only -> attached; symlinked tsserverlibrary.js escaping subroot -> rejected
    let lib_only_sub = temp.join("astro-tsserverlib");
    let lib_only_dir = lib_only_sub.join("node_modules/typescript/lib");
    fs::create_dir_all(&lib_only_dir)?;
    fs::write(lib_only_dir.join("tsserverlibrary.js"), b"// tsserver")?;
    assert!(resolved_astro.spawn_config("file:///w".into(), lib_only_sub).initialization_options.is_some());

    let esc_file_sub = temp.join("astro-esc-file");
    let esc_file_dir = esc_file_sub.join("node_modules/typescript/lib");
    fs::create_dir_all(&esc_file_dir)?;
    #[cfg(windows)]
    let file_link_ok = std::os::windows::fs::symlink_file(outside.join("typescript.js"), esc_file_dir.join("tsserverlibrary.js")).is_ok();
    #[cfg(unix)]
    let file_link_ok = std::os::unix::fs::symlink(outside.join("typescript.js"), esc_file_dir.join("tsserverlibrary.js")).is_ok();
    if file_link_ok {
      assert!(resolved_astro.spawn_config("file:///w".into(), esc_file_sub).initialization_options.is_none(), "escaped tsserverlibrary.js must be rejected");
    }

    let _ = fs::remove_dir_all(&temp);
    Ok(())
  }

  #[test]
  fn probe_dir_follows_symlinked_executables_on_trusted_path() -> Result<(), Box<dyn std::error::Error>> {
    let nonce = std::time::SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let temp = std::env::temp_dir().join(format!("kv-tc-link-{}-{nonce}", std::process::id()));
    let (cellar, bin_dir) = (temp.join("Cellar/ruff/bin"), temp.join("bin"));
    fs::create_dir_all(&cellar)?; fs::create_dir_all(&bin_dir)?;
    let exe_name = if cfg!(windows) { "ruff.exe" } else { "ruff" };
    let real = cellar.join(exe_name);
    fs::write(&real, b"stub")?;
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; fs::set_permissions(&real, fs::Permissions::from_mode(0o755))?; }
    #[cfg(windows)] let linked = std::os::windows::fs::symlink_file(&real, bin_dir.join(exe_name)).is_ok();
    #[cfg(unix)] let linked = std::os::unix::fs::symlink(&real, bin_dir.join(exe_name)).is_ok();
    if linked {
      let found = resolve_tool_in_dirs(ToolId::Ruff, None, std::slice::from_ref(&bin_dir)).ok_or("symlinked ruff on $PATH must resolve")?;
      assert!(found.executable.is_absolute() && found.executable.ends_with(exe_name));
      assert_eq!(found.source, ToolSource::SystemPath);

      let dangling = temp.join("dangling");
      fs::create_dir_all(&dangling)?;
      #[cfg(windows)] let dangling_ok = std::os::windows::fs::symlink_file(temp.join("missing.exe"), dangling.join(exe_name)).is_ok();
      #[cfg(unix)] let dangling_ok = std::os::unix::fs::symlink(temp.join("missing"), dangling.join(exe_name)).is_ok();
      if dangling_ok { assert!(resolve_tool_in_dirs(ToolId::Ruff, None, &[dangling]).is_none()); }

      let to_dir = temp.join("to_dir");
      fs::create_dir_all(&to_dir)?;
      #[cfg(windows)] let dir_link_ok = std::os::windows::fs::symlink_dir(&cellar, to_dir.join(exe_name)).is_ok();
      #[cfg(unix)] let dir_link_ok = std::os::unix::fs::symlink(&cellar, to_dir.join(exe_name)).is_ok();
      if dir_link_ok { assert!(resolve_tool_in_dirs(ToolId::Ruff, None, &[to_dir]).is_none(), "link to a directory is not an executable"); }
    }
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let plain_dir = temp.join("noexec");
      fs::create_dir_all(&plain_dir)?;
      let target = temp.join("data_file");
      fs::write(&target, b"data")?;
      fs::set_permissions(&target, fs::Permissions::from_mode(0o644))?;
      if std::os::unix::fs::symlink(&target, plain_dir.join("ruff")).is_ok() {
        assert!(resolve_tool_in_dirs(ToolId::Ruff, None, &[plain_dir]).is_none(), "non-executable link target must be rejected");
      }
    }
    assert!(resolve_tool_in_dirs(ToolId::Ruff, None, &[PathBuf::from("bin")]).is_none(), "relative $PATH entries stay rejected");
    let _ = fs::remove_dir_all(&temp);
    Ok(())
  }

  #[test]
  fn probe_tool_version_reports_exec_failed_and_sanitizes_stderr() -> Result<(), Box<dyn std::error::Error>> {
    let nonce = std::time::SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let temp = std::env::temp_dir().join(format!("kv-tc-probe-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&temp)?;

    // Missing executable -> spawn failure detail
    let missing = temp.join("does-not-exist");
    match probe_tool_version(ToolId::Ruff, &missing) {
      VersionProbe::ExecFailed(msg) => assert!(msg.contains("spawn failed"), "got {msg}"),
      VersionProbe::Ok(v) => return Err(format!("expected ExecFailed, got Ok({v})").into()),
    }

    // Relative path rejected
    assert!(matches!(probe_tool_version(ToolId::Ruff, Path::new("ruff")), VersionProbe::ExecFailed(_)));

    // Broken stub returning non-zero exit with ANSI + bidi stderr -> sanitized & bounded
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let stub = temp.join("broken_stub");
      fs::write(&stub, "#!/bin/sh\nprintf '\\033[31m\\342\\200\\256missing ld-linux\\033[0m\\n' >&2\nexit 127\n")?;
      fs::set_permissions(&stub, fs::Permissions::from_mode(0o755))?;
      match probe_tool_version(ToolId::Ruff, &stub) {
        VersionProbe::ExecFailed(msg) => {
          assert_eq!(msg, "[31mmissing ld-linux[0m");
          assert!(msg.len() <= 256);
        }
        VersionProbe::Ok(v) => return Err(format!("expected ExecFailed, got Ok({v})").into()),
      }
    }
    #[cfg(windows)]
    {
      let stub = temp.join("broken_stub.cmd");
      let ps_err = "[Console]::Error.WriteLine([char]27 + '[31m' + [char]0x202E + 'missing dll' + [char]27 + '[0m'); exit 127";
      fs::write(&stub, format!("@echo off\r\npowershell -NoProfile -Command \"{ps_err}\"\r\n"))?;
      match probe_tool_version(ToolId::Ruff, &stub) {
        VersionProbe::ExecFailed(msg) => {
          assert_eq!(msg, "[31mmissing dll[0m");
          assert!(msg.len() <= 256);
        }
        VersionProbe::Ok(v) => return Err(format!("expected ExecFailed, got Ok({v})").into()),
      }
    }

    // Direct truncation/sanitization check on oversized UTF-8 + ANSI + bidi
    let long_raw = format!("\x1b[31m\u{202E}{}\x1b[0m", "é".repeat(200));
    let cleaned = first_clean_line(long_raw.as_bytes()).ok_or("expected line")?;
    assert!(cleaned.len() <= 256 && !cleaned.contains('\x1b') && !cleaned.contains('\u{202E}'));

    let rep = DoctorToolReport {
      tool: ToolId::Ruff,
      installed: true,
      status: ToolHealth::ExecFailed,
      exec_error: Some("spawn failed: not found".into()),
      executable: Some(missing),
      source: Some(ToolSource::SystemPath),
      version: None,
      lsp_args: ToolId::Ruff.default_lsp_args(),
      languages: ToolId::Ruff.languages_label(),
      workspace_active: None,
    };
    let json = rep.to_json();
    assert!(json.get("workspace_active").is_none());
    assert_eq!(json.get("status").and_then(JsonValue::as_str), Some("exec_failed"));
    assert_eq!(json.get("exec_error").and_then(JsonValue::as_str), Some("spawn failed: not found"));
    assert_eq!(json.get("installed").and_then(JsonValue::as_bool), Some(true));

    // Large stdout (>256 B) is drained safely while returning only the first 256 B.
    let big = format!("ruff 1.2.3\n{}", "x".repeat(4096));
    let drained = drain_probe_pipe(Some(std::io::Cursor::new(big.as_bytes())));
    assert_eq!(drained.len(), MAX_PROBE_BYTES);
    assert_eq!(first_clean_line(&drained).as_deref(), Some("ruff 1.2.3"));

    let _ = fs::remove_dir_all(&temp);
    Ok(())
  }

  #[cfg(unix)]
  #[test]
  fn unix_kvor_bin_rejects_symlinks_and_group_writable_dirs_or_bins() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let nonce = std::time::SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let temp = std::env::temp_dir().join(format!("kv-tc-kb-{}-{nonce}", std::process::id()));
    let kb = temp.join("bin");
    let sym_kb = temp.join("sym_bin");
    fs::create_dir_all(&kb)?;
    fs::set_permissions(&kb, fs::Permissions::from_mode(0o700))?;
    let exe = kb.join("ruff");
    fs::write(&exe, "#!/bin/sh\necho ruff 0.1.0\n")?;
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755))?;
    assert_eq!(resolve_tool_in_dirs(ToolId::Ruff, Some(&kb), &[]).map(|r| r.source), Some(ToolSource::KvorBin));

    // Group-writable binary rejected.
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o775))?;
    assert!(resolve_tool_in_dirs(ToolId::Ruff, Some(&kb), &[]).is_none());
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755))?;

    // Symlinked binary rejected.
    let target = temp.join("real_ruff");
    fs::rename(&exe, &target)?;
    std::os::unix::fs::symlink(&target, &exe)?;
    assert!(resolve_tool_in_dirs(ToolId::Ruff, Some(&kb), &[]).is_none());
    fs::remove_file(&exe)?;
    fs::rename(&target, &exe)?;

    // Group-writable bin directory rejected.
    fs::set_permissions(&kb, fs::Permissions::from_mode(0o775))?;
    assert!(resolve_tool_in_dirs(ToolId::Ruff, Some(&kb), &[]).is_none());
    fs::set_permissions(&kb, fs::Permissions::from_mode(0o700))?;

    // Symlinked bin directory rejected.
    std::os::unix::fs::symlink(&kb, &sym_kb)?;
    assert!(resolve_tool_in_dirs(ToolId::Ruff, Some(&sym_kb), &[]).is_none());

    // kvor_bin_dir_for checks kvor_dir against its parent (never itself) and rejects root / writable / symlinked kvor_dir.
    assert!(kvor_bin_dir_for(&crate::state::ResolvedStateDir {
      kvor_dir: PathBuf::from("/"),
      existing_ancestor: PathBuf::from("/"),
    }).is_none());
    let kvor = temp.join("kvor");
    let kvor_bin = kvor.join("bin");
    fs::create_dir_all(&kvor_bin)?;
    fs::set_permissions(&kvor, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&kvor_bin, fs::Permissions::from_mode(0o700))?;
    let resolved = crate::state::ResolvedStateDir {
      kvor_dir: kvor.clone(),
      existing_ancestor: kvor.clone(),
    };
    assert_eq!(kvor_bin_dir_for(&resolved), Some(kvor_bin.clone()));
    fs::set_permissions(&kvor, fs::Permissions::from_mode(0o775))?;
    assert!(kvor_bin_dir_for(&resolved).is_none());
    fs::set_permissions(&kvor, fs::Permissions::from_mode(0o700))?;
    let sym_kvor = temp.join("sym_kvor");
    std::os::unix::fs::symlink(&kvor, &sym_kvor)?;
    assert!(kvor_bin_dir_for(&crate::state::ResolvedStateDir {
      kvor_dir: sym_kvor.clone(),
      existing_ancestor: sym_kvor,
    }).is_none());

    let _ = fs::remove_dir_all(&temp);
    Ok(())
  }

  #[test]
  fn home_dir_and_clean_abs_path_reject_unc_and_double_slash() {
    for bad in [
      r"\\192.0.2.9\share",
      r"//192.0.2.9/share",
      r"/\192.0.2.9\share",
      r"\/192.0.2.9\share",
      r"\\?\UNC\192.0.2.9\share",
    ] {
      assert!(!is_clean_abs_path(Path::new(bad)), "must reject {bad}");
      assert!(home_dir_from(Some(std::ffi::OsString::from(bad))).is_none(), "home_dir must reject {bad}");
    }
  }

  #[test]
  fn role_parse_hints_and_doctor_for_profile() {
    for t in ToolId::ALL {
      assert_eq!(ToolId::parse_bin_name(t.bin_name()), Some(t));
      let is_managed = matches!(
        t,
        ToolId::Tvek | ToolId::Svol | ToolId::Ruff | ToolId::Ty | ToolId::Biome | ToolId::Taplo
      );
      assert_eq!(t.external_install_hint().is_none(), is_managed);
    }
    assert_eq!(ToolId::RustAnalyzer.role(), ToolRole::CodeStack(StackId::Rust));
    assert_eq!(ToolId::Taplo.role(), ToolRole::Companion(CompanionKind::Toml));

    // Cooperative rust-analyzer / gopls config & tiered heavy_rpc_timeout
    let ra_default = rust_analyzer_init_options(16, false);
    assert_eq!(ra_default.get("numThreads").and_then(JsonValue::as_u64), Some(8));
    assert_eq!(ra_default.get("cargo").and_then(|c| c.get("targetDir")).and_then(JsonValue::as_bool), Some(true));
    let ra_shared = rust_analyzer_init_options(2, true);
    assert_eq!(ra_shared.get("numThreads").and_then(JsonValue::as_u64), Some(1));
    assert!(ra_shared.get("cargo").is_none());

    let ra_cfg = ResolvedTool { tool: ToolId::RustAnalyzer, executable: PathBuf::from("/opt/ra"), source: ToolSource::SystemPath }
      .spawn_config("file:///w".into(), std::env::temp_dir());
    assert_eq!(ra_cfg.rpc_timeout, Duration::from_secs(5));
    assert_eq!(ra_cfg.heavy_rpc_timeout, Duration::from_secs(15));
    assert!(ra_cfg.initialization_options.is_some());

    let ruff_cfg = ResolvedTool { tool: ToolId::Ruff, executable: PathBuf::from("/opt/ruff"), source: ToolSource::SystemPath }
      .spawn_config("file:///w".into(), std::env::temp_dir());
    assert_eq!(ruff_cfg.rpc_timeout, Duration::from_secs(5));
    assert_eq!(ruff_cfg.heavy_rpc_timeout, Duration::from_secs(5));
    assert!(ToolId::RustAnalyzer.supports_workspace_symbols() && ToolId::Gopls.supports_workspace_symbols() && ToolId::Ty.supports_workspace_symbols());
    assert!(!ToolId::Ruff.supports_workspace_symbols() && !ToolId::Biome.supports_workspace_symbols() && !ToolId::Tvek.supports_workspace_symbols());

    let prof = WorkspaceProfile::from_scan(
      PathBuf::from("/tmp/rust_ws"),
      &crate::profile::ToolFilter::default(),
      crate::profile::MarkerScan {
        detected_stacks: [StackId::Rust].into_iter().collect(),
        ..crate::profile::MarkerScan::default()
      },
    );
    let reps = run_doctor_for_profile(&prof);
    assert_eq!(reps.len(), ToolId::ALL.len());
    for r in &reps {
      let expected_active = matches!(r.tool, ToolId::RustAnalyzer | ToolId::Taplo);
      assert_eq!(r.workspace_active, Some(expected_active), "tool={:?}", r.tool);
      assert_eq!(
        r.to_json().get("workspace_active").and_then(JsonValue::as_bool),
        Some(expected_active)
      );
    }
  }

  #[test]
  fn tool_id_version_args_and_probe_dispatch() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(ToolId::Gopls.version_args(), &["version"]);
    for tool in ToolId::ALL {
      if tool == ToolId::Gopls {
        assert_eq!(tool.version_args(), &["version"]);
      } else {
        assert_eq!(tool.version_args(), &["--version"], "tool={tool:?}");
      }
    }

    let nonce = std::time::SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let temp = std::env::temp_dir().join(format!("kv-tc-vargs-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&temp)?;
    #[cfg(unix)]
    let stub = {
      use std::os::unix::fs::PermissionsExt;
      let p = temp.join("echo_args");
      fs::write(&p, "#!/bin/sh\necho \"$*\"\n")?;
      fs::set_permissions(&p, fs::Permissions::from_mode(0o755))?;
      p
    };
    #[cfg(windows)]
    let stub = {
      let p = temp.join("echo_args.cmd");
      fs::write(&p, "@echo off\r\necho %*\r\n")?;
      p
    };

    assert_eq!(probe_tool_version(ToolId::Gopls, &stub), VersionProbe::Ok("version".into()));
    assert_eq!(probe_tool_version(ToolId::Ruff, &stub), VersionProbe::Ok("--version".into()));

    let _ = fs::remove_dir_all(&temp);
    Ok(())
  }
}
