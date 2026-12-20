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

  /// Returns `true` for the Node.js-based language servers (`typescript-language-server`, `svelteserver`, `astro-ls`).
  #[must_use]
  pub const fn is_node_lsp(self) -> bool {
    matches!(self, Self::TypeScriptLanguageServer | Self::SvelteServer | Self::AstroLs)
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
pub struct ResolvedTool {
  pub tool: ToolId,
  pub executable: PathBuf,
  pub prefix_args: Vec<String>,
  pub source: ToolSource,
}
impl ResolvedTool {
  #[must_use]
  pub fn lsp_args(&self) -> Vec<String> {
    self
      .prefix_args
      .iter()
      .cloned()
      .chain(self.tool.default_lsp_args().iter().map(|&a| a.to_owned()))
      .collect()
  }

  #[must_use]
  pub fn version_args(&self) -> Vec<String> {
    self
      .prefix_args
      .iter()
      .cloned()
      .chain(self.tool.version_args().iter().map(|&a| a.to_owned()))
      .collect()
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
  pub lsp_args: Vec<String>,
  pub languages: &'static str,
  pub workspace_active: Option<bool>,
}
impl DoctorToolReport {
  #[must_use]
  pub fn to_json(&self) -> JsonValue {
    let head = if self.lsp_args.len() > self.tool.default_lsp_args().len() {
      self.executable.as_ref().map_or_else(|| self.tool.bin_name().to_owned(), |p| p.display().to_string())
    } else {
      self.tool.bin_name().to_owned()
    };
    let cmd_a = std::iter::once(head)
      .chain(self.lsp_args.iter().cloned())
      .map(JsonValue::from)
      .collect();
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
    return Some(ResolvedTool { tool, executable: exe, prefix_args: Vec::new(), source: ToolSource::KvorBin });
  }
  dirs.iter().find_map(|d| {
    let canon_dir = canonicalize_clean_dir(d)?;
    if let Some(exe) = probe_canonical_dir(&canon_dir, tool.bin_name()) {
      return Some(ResolvedTool { tool, executable: exe, prefix_args: Vec::new(), source: ToolSource::SystemPath });
    }
    if cfg!(windows)
      && tool.is_node_lsp()
      && let Some(entry) = resolve_node_cmd_shim_in_dir(&canon_dir, tool.bin_name())
      && let Some(node_exe) = probe_canonical_dir(&canon_dir, "node")
        .or_else(|| dirs.iter().find_map(|nd| probe_dir(nd, "node")))
    {
      return Some(ResolvedTool {
        tool,
        executable: node_exe,
        prefix_args: vec![entry],
        source: ToolSource::SystemPath,
      });
    }
    None
  })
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
                lsp_args: t.default_lsp_args().iter().map(|&a| a.to_owned()).collect(),
                languages: t.languages_label(),
                workspace_active,
              },
              Some(r) => {
                let (status, version, exec_error) = match probe_tool_version(&r) {
                  VersionProbe::Ok(ver) => (ToolHealth::Ok, Some(ver), None),
                  VersionProbe::ExecFailed(err) => (ToolHealth::ExecFailed, None, Some(err)),
                };
                DoctorToolReport {
                  tool: t,
                  installed: true,
                  status,
                  exec_error,
                  lsp_args: r.lsp_args(),
                  executable: Some(r.executable),
                  source: Some(r.source),
                  version,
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
/// Maximum byte size accepted when reading a Windows npm/pnpm `.cmd` shim.
pub const MAX_CMD_SHIM_BYTES: usize = 8192;

const NPM_CMD_BOILERPLATE_PREFIX: &str = "endlocal & goto #_undefined_# 2>nul || title %comspec% & ";

fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
  if s.len() >= prefix.len() && s.is_char_boundary(prefix.len()) && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
    Some(&s[prefix.len()..])
  } else {
    None
  }
}

fn is_pathext_line(s: &str) -> bool {
  let Some(rest) = strip_prefix_ascii_ci(s, "set") else { return false };
  let rest = rest.trim_start_matches([' ', '\t']);
  if rest.len() == s.len().saturating_sub(3) {
    return false;
  }
  rest.eq_ignore_ascii_case("PATHEXT=%PATHEXT:;.JS;=;%")
    || rest.eq_ignore_ascii_case("\"PATHEXT=%PATHEXT:;.JS;=;%\"")
}

fn match_node_cmd_prefix(line: &str) -> Option<&str> {
  const PREFIXES: [&str; 10] = [
    "\"%_prog%\"",
    "%_prog%",
    "\"%~dp0\\node.exe\"",
    "\"%dp0%\\node.exe\"",
    "\"%~dp0/node.exe\"",
    "\"%dp0%/node.exe\"",
    "\"node.exe\"",
    "\"node\"",
    "node.exe",
    "node",
  ];
  for prefix in PREFIXES {
    if let Some(after) = strip_prefix_ascii_ci(line, prefix) {
      let trimmed = after.trim_start_matches([' ', '\t']);
      if trimmed.len() < after.len() {
        return Some(trimmed);
      }
    }
  }
  None
}

fn is_forbidden_shim_path_char(c: char) -> bool {
  matches!(
    c,
    '&' | '|' | ';' | '<' | '>' | '^' | '!' | '`' | '%' | '$' | '(' | ')' | '"' | '\'' | '\r' | '\n' | ':'
  ) || c.is_control()
}

fn has_node_script_extension(target: &Path) -> bool {
  target.extension().is_some_and(|e| {
    e.eq_ignore_ascii_case("js") || e.eq_ignore_ascii_case("mjs") || e.eq_ignore_ascii_case("cjs")
  })
}

fn validate_shim_entrypoint(raw: &str) -> Option<PathBuf> {
  let rel = strip_prefix_ascii_ci(raw, "%dp0%\\")
    .or_else(|| strip_prefix_ascii_ci(raw, "%~dp0\\"))?;
  if rel.is_empty()
    || rel.starts_with(['/', '\\'])
    || rel.ends_with(['/', '\\'])
    || rel.chars().any(is_forbidden_shim_path_char)
  {
    return None;
  }
  let mut parts = rel.split(['\\', '/']);
  let first = parts.next()?;
  if !first.eq_ignore_ascii_case("node_modules") {
    return None;
  }
  let mut out = PathBuf::from(first);
  let mut count = 1usize;
  for seg in parts {
    if seg.is_empty() || seg == "." || seg == ".." || seg.ends_with([' ', '.']) {
      return None;
    }
    out.push(seg);
    count = count.saturating_add(1);
  }
  if count < 2
    || out
      .components()
      .any(|c| matches!(c, Component::ParentDir | Component::CurDir | Component::Prefix(_) | Component::RootDir))
    || !has_node_script_extension(&out)
  {
    return None;
  }
  Some(out)
}

/// Parses a Windows npm/pnpm `.cmd` shim in pure safe Rust without spawning `cmd.exe`,
/// returning the validated relative `node_modules/.../*.{js,mjs,cjs}` entrypoint path.
#[must_use]
pub fn parse_npm_cmd_shim(content: &str) -> Option<PathBuf> {
  if content.is_empty() || content.len() > MAX_CMD_SHIM_BYTES {
    return None;
  }
  if content.bytes().any(|b| b == 0 || (b < 0x20 && !matches!(b, b'\r' | b'\n' | b'\t')) || b == 0x7F) {
    return None;
  }
  let mut found: Option<PathBuf> = None;
  for raw_line in content.lines() {
    if raw_line.contains('\r') {
      return None;
    }
    let line = raw_line.trim_matches(|c: char| matches!(c, ' ' | '\t'));
    if line.is_empty() {
      continue;
    }
    let no_at = line.strip_prefix('@').unwrap_or(line);
    if is_pathext_line(no_at) {
      continue;
    }
    let cmd_line = strip_prefix_ascii_ci(no_at, NPM_CMD_BOILERPLATE_PREFIX).unwrap_or(no_at);
    if cmd_line.chars().any(|c| matches!(c, '&' | '|' | ';' | '<' | '>' | '^' | '!')) {
      return None;
    }
    let Some(after_cmd) = match_node_cmd_prefix(cmd_line) else {
      continue;
    };
    let (raw_entry, rest) = if let Some(inner) = after_cmd.strip_prefix('"') {
      inner.split_once('"')?
    } else {
      after_cmd
        .find([' ', '\t'])
        .map_or((after_cmd, ""), |idx| (&after_cmd[..idx], &after_cmd[idx..]))
    };
    let trailing = rest.trim_matches(|c: char| matches!(c, ' ' | '\t'));
    if !trailing.is_empty() && trailing != "%*" {
      return None;
    }
    let candidate = validate_shim_entrypoint(raw_entry)?;
    match &found {
      None => found = Some(candidate),
      Some(prev) if prev == &candidate => {}
      Some(_) => return None,
    }
  }
  found
}

fn resolve_node_cmd_shim_in_dir(canon_dir: &Path, bin: &str) -> Option<String> {
  let shim_path = canon_dir.join(format!("{bin}.cmd"));
  let file = fs::File::open(&shim_path).ok()?;
  let meta = file.metadata().ok()?;
  if !meta.is_file() || meta.len() > MAX_CMD_SHIM_BYTES as u64 {
    return None;
  }
  let cap = usize::try_from(meta.len()).unwrap_or(0).min(MAX_CMD_SHIM_BYTES);
  let mut buf = Vec::with_capacity(cap);
  file.take((MAX_CMD_SHIM_BYTES + 1) as u64).read_to_end(&mut buf).ok()?;
  if buf.len() > MAX_CMD_SHIM_BYTES {
    return None;
  }
  let text = std::str::from_utf8(&buf).ok()?;
  let rel = parse_npm_cmd_shim(text)?;

  let canon_node_modules = strip_windows_verbatim_prefix(&fs::canonicalize(canon_dir.join("node_modules")).ok()?);
  if !is_clean_abs_path(&canon_node_modules) || !canon_node_modules.starts_with(canon_dir) {
    return None;
  }
  let canon_entry = strip_windows_verbatim_prefix(&fs::canonicalize(canon_dir.join(&rel)).ok()?);
  if !is_clean_abs_path(&canon_entry)
    || !canon_entry.starts_with(&canon_node_modules)
    || !has_node_script_extension(&canon_entry)
    || !fs::metadata(&canon_entry).is_ok_and(|m| m.is_file())
  {
    return None;
  }
  canon_entry.to_str().map(str::to_owned)
}

fn resolve_tool_in_canonical_dirs(tool: ToolId, kvor_bin: Option<&Path>, dirs: &[PathBuf]) -> Option<ResolvedTool> {
  if let Some(exe) = kvor_bin.and_then(|d| probe_canonical_kvor_bin_dir(d, tool.bin_name())) {
    return Some(ResolvedTool { tool, executable: exe, prefix_args: Vec::new(), source: ToolSource::KvorBin });
  }
  dirs.iter().find_map(|d| {
    if let Some(exe) = probe_canonical_dir(d, tool.bin_name()) {
      return Some(ResolvedTool { tool, executable: exe, prefix_args: Vec::new(), source: ToolSource::SystemPath });
    }
    if cfg!(windows)
      && tool.is_node_lsp()
      && let Some(entry) = resolve_node_cmd_shim_in_dir(d, tool.bin_name())
      && let Some(node_exe) = probe_canonical_dir(d, "node")
        .or_else(|| dirs.iter().find_map(|nd| probe_canonical_dir(nd, "node")))
    {
      return Some(ResolvedTool {
        tool,
        executable: node_exe,
        prefix_args: vec![entry],
        source: ToolSource::SystemPath,
      });
    }
    None
  })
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

fn probe_tool_version(resolved: &ResolvedTool) -> VersionProbe {
  if !resolved.executable.is_absolute() {
    return VersionProbe::ExecFailed("executable path is not absolute".into());
  }
  let mut cmd = Command::new(&resolved.executable);
  cmd
    .args(resolved.version_args())
    .current_dir(std::env::temp_dir())
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
  scrub_command_env(&mut cmd);
  let (env_set, env_remove) = resolved.tool.spawn_env();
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
      let resolved = ResolvedTool { tool, executable: PathBuf::from("/opt/lsp/bin"), prefix_args: Vec::new(), source: ToolSource::SystemPath };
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
    let resolved_astro = ResolvedTool { tool: ToolId::AstroLs, executable: PathBuf::from("/opt/astro-ls"), prefix_args: Vec::new(), source: ToolSource::SystemPath };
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
    let resolved_ts = ResolvedTool { tool: ToolId::TypeScriptLanguageServer, executable: PathBuf::from("/opt/tsls"), prefix_args: Vec::new(), source: ToolSource::SystemPath };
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

    let resolved_ruff = |exe: &Path| ResolvedTool {
      tool: ToolId::Ruff,
      executable: exe.to_path_buf(),
      prefix_args: Vec::new(),
      source: ToolSource::SystemPath,
    };

    // Missing executable -> spawn failure detail
    let missing = temp.join("does-not-exist");
    match probe_tool_version(&resolved_ruff(&missing)) {
      VersionProbe::ExecFailed(msg) => assert!(msg.contains("spawn failed"), "got {msg}"),
      VersionProbe::Ok(v) => return Err(format!("expected ExecFailed, got Ok({v})").into()),
    }

    // Relative path rejected
    assert!(matches!(probe_tool_version(&resolved_ruff(Path::new("ruff"))), VersionProbe::ExecFailed(_)));

    // Broken stub returning non-zero exit with ANSI + bidi stderr -> sanitized & bounded
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let stub = temp.join("broken_stub");
      fs::write(&stub, "#!/bin/sh\nprintf '\\033[31m\\342\\200\\256missing ld-linux\\033[0m\\n' >&2\nexit 127\n")?;
      fs::set_permissions(&stub, fs::Permissions::from_mode(0o755))?;
      match probe_tool_version(&resolved_ruff(&stub)) {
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
      match probe_tool_version(&resolved_ruff(&stub)) {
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
      lsp_args: ToolId::Ruff.default_lsp_args().iter().map(|&a| a.to_owned()).collect(),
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

    let ra_cfg = ResolvedTool { tool: ToolId::RustAnalyzer, executable: PathBuf::from("/opt/ra"), prefix_args: Vec::new(), source: ToolSource::SystemPath }
      .spawn_config("file:///w".into(), std::env::temp_dir());
    assert_eq!(ra_cfg.rpc_timeout, Duration::from_secs(5));
    assert_eq!(ra_cfg.heavy_rpc_timeout, Duration::from_secs(15));
    assert!(ra_cfg.initialization_options.is_some());

    let ruff_cfg = ResolvedTool { tool: ToolId::Ruff, executable: PathBuf::from("/opt/ruff"), prefix_args: Vec::new(), source: ToolSource::SystemPath }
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

    assert_eq!(
      probe_tool_version(&ResolvedTool { tool: ToolId::Gopls, executable: stub.clone(), prefix_args: Vec::new(), source: ToolSource::SystemPath }),
      VersionProbe::Ok("version".into())
    );
    assert_eq!(
      probe_tool_version(&ResolvedTool { tool: ToolId::Ruff, executable: stub, prefix_args: Vec::new(), source: ToolSource::SystemPath }),
      VersionProbe::Ok("--version".into())
    );

    let _ = fs::remove_dir_all(&temp);
    Ok(())
  }

  #[test]
  fn parse_npm_cmd_shim_accepts_npm_pnpm_and_rejects_injection_and_traversal() {
    // 1. Modern npm global shim (with exact boilerplate prefix and %dp0%\)
    let npm_modern = "\
@ECHO off\r\n\
GOTO start\r\n\
:find_dp0\r\n\
SET dp0=%~dp0\r\n\
EXIT /b\r\n\
:start\r\n\
SETLOCAL\r\n\
CALL :find_dp0\r\n\
IF EXIST \"%dp0%\\node.exe\" (\r\n\
  SET \"_prog=%dp0%\\node.exe\"\r\n\
) ELSE (\r\n\
  SET \"_prog=node\"\r\n\
  SET PATHEXT=%PATHEXT:;.JS;=;%\r\n\
)\r\n\
endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & \"%_prog%\"  \"%dp0%\\node_modules\\typescript-language-server\\lib\\cli.mjs\" %*\r\n";
    let expected_ts: PathBuf = ["node_modules", "typescript-language-server", "lib", "cli.mjs"].into_iter().collect();
    assert_eq!(parse_npm_cmd_shim(npm_modern), Some(expected_ts));

    // 2. Classic npm / pnpm shim with matching IF/ELSE branches (%~dp0\)
    let npm_classic = "\
@SETLOCAL\r\n\
@IF EXIST \"%~dp0\\node.exe\" (\r\n\
  \"%~dp0\\node.exe\"  \"%~dp0\\node_modules\\@astrojs\\language-server\\bin\\nodeServer.js\" %*\r\n\
) ELSE (\r\n\
  @SET PATHEXT=%PATHEXT:;.JS;=;%\r\n\
  node  \"%~dp0\\node_modules\\@astrojs\\language-server\\bin\\nodeServer.js\" %*\r\n\
)\r\n";
    let expected_astro: PathBuf = ["node_modules", "@astrojs", "language-server", "bin", "nodeServer.js"].into_iter().collect();
    assert_eq!(parse_npm_cmd_shim(npm_classic), Some(expected_astro));

    // 3. pnpm internal .pnpm layout inside node_modules (no `..`) + .cjs extension
    let pnpm_internal = "node \"%dp0%\\node_modules\\.pnpm\\svelte-language-server@0.17.0\\node_modules\\svelte-language-server\\bin\\server.cjs\" %*\r\n";
    let expected_svelte: PathBuf = [
      "node_modules", ".pnpm", "svelte-language-server@0.17.0", "node_modules",
      "svelte-language-server", "bin", "server.cjs",
    ].into_iter().collect();
    assert_eq!(parse_npm_cmd_shim(pnpm_internal), Some(expected_svelte));

    // 4. Case-insensitive anchor and node executable + no trailing %*
    let ci_shim = "NODE.EXE \"%DP0%\\NODE_MODULES\\svelte-language-server\\bin\\server.js\"\n";
    let expected_ci: PathBuf = ["NODE_MODULES", "svelte-language-server", "bin", "server.js"].into_iter().collect();
    assert_eq!(parse_npm_cmd_shim(ci_shim), Some(expected_ci));

    // 5. Reject oversized, empty, NUL, bare CR, injection, traversal, non-node_modules, bad ext, conflicting branches
    let oversized = format!("node \"%dp0%\\node_modules\\a\\b.js\" %*\n{}", " ".repeat(MAX_CMD_SHIM_BYTES));
    assert!(parse_npm_cmd_shim(&oversized).is_none());
    for bad in [
      "",
      "node \"%dp0%\\node_modules\\a\\b.js\0\" %*",
      "node \"%dp0%\\node_modules\\a\\b.js\" %*\rnode \"%dp0%\\node_modules\\a\\b.js\" %*",
      "node \"%dp0%\\node_modules\\a\\b.js\" & calc.exe",
      "node \"%dp0%\\node_modules\\a\\b.js\" | evil.exe",
      "node \"%dp0%\\node_modules\\a\\b.js\" ^& calc.exe",
      "node \"%dp0%\\node_modules\\a\\b.js\" --require evil.js",
      "endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & \"%_prog%\" \"%dp0%\\node_modules\\a\\b.js\" %* & calc.exe",
      "node \"%dp0%\\..\\global\\5\\node_modules\\pkg\\cli.js\" %*",
      "node \"%dp0%\\node_modules\\pkg\\..\\..\\evil.js\" %*",
      "node \"%dp0%\\node_modules\\pkg\\.\\cli.js\" %*",
      "node \"%dp0%\\node_modules\\\\pkg\\cli.js\" %*",
      "node \"%dp0%\\other\\cli.js\" %*",
      "node \"%dp0%\\node_modules\\pkg\\cli.exe\" %*",
      "node \"%dp0%\\node_modules\\pkg\\cli.bat\" %*",
      "node \"C:\\npm\\node_modules\\pkg\\cli.js\" %*",
      "node \"\\\\server\\share\\node_modules\\pkg\\cli.js\" %*",
      "node \"%dp0%\\node_modules\\pkg:ads\\cli.js\" %*",
      "node \"%dp0%\\node_modules\\pkg%VAR%\\cli.js\" %*",
      "node \"%dp0%\\node_modules\\pkg$foo\\cli.js\" %*",
      "node \"%dp0%\\node_modules\\pkg`id`\\cli.js\" %*",
      "node \"%dp0%\\node_modules\\pkg(1)\\cli.js\" %*",
      "node \"%dp0%\\node_modules\\pkg'a'\\cli.js\" %*",
      "node \"%dp0%\\node_modules\\pkg\\cli.js\" %*\nSET X=1 & calc.exe\n",
      "\"%~dp0\\node.exe\" \"%~dp0\\node_modules\\pkg\\a.js\" %*\nnode \"%~dp0\\node_modules\\pkg\\b.js\" %*\n",
    ] {
      assert!(parse_npm_cmd_shim(bad).is_none(), "must reject shim: {bad:?}");
    }
  }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn cmd_shim_confinement_prefix_args_and_platform_scope() -> Result<(), Box<dyn std::error::Error>> {
    // prefix_args always precede default_lsp_args and version_args
    let resolved = ResolvedTool {
      tool: ToolId::TypeScriptLanguageServer,
      executable: PathBuf::from("/opt/node/node.exe"),
      prefix_args: vec!["/opt/npm/node_modules/ts/cli.mjs".into()],
      source: ToolSource::SystemPath,
    };
    assert_eq!(resolved.lsp_args(), vec!["/opt/npm/node_modules/ts/cli.mjs", "--stdio"]);
    assert_eq!(resolved.version_args(), vec!["/opt/npm/node_modules/ts/cli.mjs", "--version"]);
    let rep = DoctorToolReport {
      tool: ToolId::TypeScriptLanguageServer,
      installed: true,
      status: ToolHealth::Ok,
      exec_error: None,
      executable: Some(PathBuf::from("/opt/node/node.exe")),
      source: Some(ToolSource::SystemPath),
      version: Some("4.3.3".into()),
      lsp_args: resolved.lsp_args(),
      languages: ToolId::TypeScriptLanguageServer.languages_label(),
      workspace_active: None,
    };
    assert_eq!(
      rep.to_json().get("lsp_command").and_then(JsonValue::as_array),
      Some(
        &[
          JsonValue::from("/opt/node/node.exe"),
          JsonValue::from("/opt/npm/node_modules/ts/cli.mjs"),
          JsonValue::from("--stdio"),
        ][..]
      )
    );

    assert!(ToolId::TypeScriptLanguageServer.is_node_lsp());
    assert!(ToolId::SvelteServer.is_node_lsp());
    assert!(ToolId::AstroLs.is_node_lsp());
    for non_node in [
      ToolId::Tvek, ToolId::Svol, ToolId::Ruff, ToolId::Ty,
      ToolId::RustAnalyzer, ToolId::Gopls, ToolId::Biome, ToolId::Taplo,
    ] {
      assert!(!non_node.is_node_lsp());
    }

    let nonce = std::time::SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let temp = std::env::temp_dir().join(format!("kv-tc-shim-{}-{nonce}", std::process::id()));
    let shim_dir = temp.join("npm");
    let outside = temp.join("outside");
    let entry_dir = shim_dir.join("node_modules/typescript-language-server/lib");
    fs::create_dir_all(&entry_dir)?;
    fs::create_dir_all(&outside)?;
    let entry_file = entry_dir.join("cli.mjs");
    fs::write(&entry_file, b"// tsls")?;
    fs::write(outside.join("evil.js"), b"// evil")?;
    let canon_shim_dir = canonicalize_clean_dir(&shim_dir).ok_or("canon shim_dir")?;

    let valid_shim = "node \"%dp0%\\node_modules\\typescript-language-server\\lib\\cli.mjs\" %*\r\n";
    fs::write(shim_dir.join("typescript-language-server.cmd"), valid_shim)?;
    let found = resolve_node_cmd_shim_in_dir(&canon_shim_dir, "typescript-language-server")
      .ok_or("expected confined entrypoint")?;
    assert!(Path::new(&found).ends_with(Path::new("node_modules/typescript-language-server/lib/cli.mjs")));

    // Oversized .cmd shim rejected by bounded reader
    fs::write(shim_dir.join("oversized.cmd"), format!("{valid_shim}{}", " ".repeat(MAX_CMD_SHIM_BYTES)))?;
    assert!(resolve_node_cmd_shim_in_dir(&canon_shim_dir, "oversized").is_none());

    // Symlink / junction escape inside node_modules rejected
    let esc_dir = temp.join("npm_esc");
    fs::create_dir_all(esc_dir.join("node_modules"))?;
    fs::write(esc_dir.join("node_modules_link.cmd"), "node \"%dp0%\\node_modules\\evil-pkg\\evil.js\" %*\r\n")?;
    #[cfg(windows)]
    let esc_ok = std::process::Command::new("cmd")
      .args(["/C", "mklink", "/J"])
      .arg(esc_dir.join("node_modules/evil-pkg"))
      .arg(&outside)
      .output()
      .is_ok_and(|o| o.status.success());
    #[cfg(unix)]
    let esc_ok = std::os::unix::fs::symlink(&outside, esc_dir.join("node_modules/evil-pkg")).is_ok();
    if esc_ok {
      let canon_esc = canonicalize_clean_dir(&esc_dir).ok_or("canon esc")?;
      assert!(resolve_node_cmd_shim_in_dir(&canon_esc, "node_modules_link").is_none(), "escaped node_modules symlink must be rejected");
    }

    // Windows end-to-end resolution checks: ~/.kvor/bin ignored, missing node.exe returns None, .exe beats .cmd, valid .cmd resolves via node.exe
    #[cfg(windows)]
    {
      let kvor_bin = temp.join("kvor_bin");
      fs::create_dir_all(&kvor_bin)?;
      fs::write(kvor_bin.join("typescript-language-server.cmd"), valid_shim)?;
      assert!(resolve_tool_in_dirs(ToolId::TypeScriptLanguageServer, Some(&kvor_bin), &[]).is_none(), ".cmd in ~/.kvor/bin must be ignored");

      // Missing node.exe -> None
      assert!(resolve_tool_in_dirs(ToolId::TypeScriptLanguageServer, None, std::slice::from_ref(&shim_dir)).is_none());

      // node.exe in separate $PATH dir -> resolves to node.exe with prefix_args=[canon_entry]
      let node_dir = temp.join("nodejs");
      fs::create_dir_all(&node_dir)?;
      fs::write(node_dir.join("node.exe"), b"stub")?;
      let resolved_shim = resolve_tool_in_dirs(
        ToolId::TypeScriptLanguageServer,
        None,
        &[shim_dir.clone(), node_dir.clone()],
      ).ok_or("expected .cmd resolution with node.exe on PATH")?;
      assert_eq!(resolved_shim.source, ToolSource::SystemPath);
      assert!(resolved_shim.executable.ends_with("node.exe"));
      assert_eq!(resolved_shim.prefix_args, vec![found]);

      // Non-Node LSP .cmd shim is ignored even when node.exe is present
      fs::write(shim_dir.join("biome.cmd"), valid_shim)?;
      assert!(resolve_tool_in_dirs(ToolId::Biome, None, &[shim_dir.clone(), node_dir.clone()]).is_none());

      // <bin>.exe takes precedence over <bin>.cmd
      fs::write(shim_dir.join("typescript-language-server.exe"), b"stub")?;
      let resolved_exe = resolve_tool_in_dirs(
        ToolId::TypeScriptLanguageServer,
        None,
        &[shim_dir, node_dir],
      ).ok_or("expected .exe resolution")?;
      assert!(resolved_exe.executable.ends_with("typescript-language-server.exe"));
      assert_eq!(resolved_exe.prefix_args, Vec::<String>::new());
    }

    let _ = fs::remove_dir_all(&temp);
    Ok(())
  }
}
