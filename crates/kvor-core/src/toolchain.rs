use crate::path::strip_windows_verbatim_prefix;
use kvor_json::{JsonValue, obj};
use kvor_lsp::{LspSpawnConfig, apply_env_overrides, scrub_command_env};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ToolId { Tvek, Svol, Ruff, Ty, RustAnalyzer, Gopls }
impl ToolId {
  pub const ALL: [Self; 6] = [Self::Tvek, Self::Svol, Self::Ruff, Self::Ty, Self::RustAnalyzer, Self::Gopls];
  #[must_use]
  pub const fn bin_name(self) -> &'static str {
    match self {
      Self::Tvek => "tvek", Self::Svol => "svol", Self::Ruff => "ruff", Self::Ty => "ty",
      Self::RustAnalyzer => "rust-analyzer", Self::Gopls => "gopls",
    }
  }
  #[must_use]
  pub const fn default_lsp_args(self) -> &'static [&'static str] {
    match self {
      Self::Tvek | Self::Svol | Self::Ruff | Self::Ty => &["server"],
      Self::RustAnalyzer => &[],
      Self::Gopls => &["serve"],
    }
  }
  #[must_use]
  pub const fn weight(self) -> u8 {
    match self {
      Self::Tvek | Self::Svol | Self::Ruff | Self::Ty => 1,
      Self::RustAnalyzer | Self::Gopls => 2,
    }
  }
  #[must_use]
  pub const fn idle_ttl(self) -> Duration {
    if self.weight() == 1 { Duration::from_secs(30 * 60) } else { Duration::from_secs(15 * 60) }
  }
  #[must_use]
  pub const fn languages_label(self) -> &'static str {
    match self {
      Self::Tvek => "json, jsonc", Self::Svol => "xml, xsd, svg",
      Self::Ruff => "python (lint/fix)", Self::Ty => "python (types)",
      Self::RustAnalyzer => "rust", Self::Gopls => "go",
    }
  }

  /// Servers that execute repository-controlled code on startup (build scripts, proc-macros).
  /// They only spawn in trusted subroots.
  #[must_use]
  pub const fn executes_repo_code(self) -> bool {
    match self {
      Self::RustAnalyzer => true,
      Self::Tvek | Self::Svol | Self::Ruff | Self::Ty | Self::Gopls => false,
    }
  }

  /// Servers that perform asynchronous workspace indexing after `initialized`.
  #[must_use]
  pub const fn has_background_indexing(self) -> bool {
    match self {
      Self::RustAnalyzer | Self::Gopls | Self::Ty => true,
      Self::Tvek | Self::Svol | Self::Ruff => false,
    }
  }

  /// Environment hardening applied to every spawn of this server, regardless of trust: `(set, remove)`.
  #[must_use]
  pub const fn spawn_env(self) -> (&'static [(&'static str, &'static str)], &'static [&'static str]) {
    match self {
      Self::Gopls => (&[("GOTOOLCHAIN", "local")], &["GOFLAGS"]),
      Self::Tvek | Self::Svol | Self::Ruff | Self::Ty | Self::RustAnalyzer => (&[], &[]),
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

  /// Spawn configuration for this tool rooted at `subroot`, with [`ToolId::spawn_env`] hardening applied.
  #[must_use]
  pub fn spawn_config(&self, root_uri: String, subroot: PathBuf) -> LspSpawnConfig {
    let (env_set, env_remove) = self.tool.spawn_env();
    LspSpawnConfig::new(self.tool.bin_name(), self.executable.clone(), self.lsp_args(), root_uri, subroot)
      .with_env_overrides(env_set, env_remove)
  }
}

#[derive(Clone, Debug)]
pub struct DoctorToolReport {
  pub tool: ToolId, pub installed: bool, pub executable: Option<PathBuf>,
  pub source: Option<ToolSource>, pub version: Option<String>,
  pub lsp_args: &'static [&'static str], pub languages: &'static str,
}
impl DoctorToolReport {
  #[must_use]
  pub fn to_json(&self) -> JsonValue {
    let cmd_a = std::iter::once(self.tool.bin_name()).chain(self.lsp_args.iter().copied()).map(JsonValue::from).collect();
    obj([
      ("tool", self.tool.bin_name().into()), ("installed", self.installed.into()),
      ("executable", self.executable.as_ref().map_or(JsonValue::Null, |p| p.display().to_string().into())),
      ("source", self.source.map_or(JsonValue::Null, |s| s.as_str().into())),
      ("version", self.version.as_deref().map_or(JsonValue::Null, JsonValue::from)),
      ("lsp_command", JsonValue::Array(cmd_a)), ("languages", self.languages.into()),
    ])
  }
}

#[must_use]
pub fn resolve_tool(tool: ToolId) -> Option<ResolvedTool> {
  let kb = kvor_bin_dir();
  let dirs: Vec<PathBuf> = std::env::var_os("PATH").map(|r| std::env::split_paths(&r).collect()).unwrap_or_default();
  resolve_tool_in_dirs(tool, kb.as_deref(), &dirs)
}

#[must_use]
pub fn resolve_tool_in_dirs(tool: ToolId, kvor_bin: Option<&Path>, dirs: &[PathBuf]) -> Option<ResolvedTool> {
  if let Some(exe) = kvor_bin.and_then(|d| probe_dir(d, tool.bin_name())) {
    return Some(ResolvedTool { tool, executable: exe, source: ToolSource::KvorBin });
  }
  dirs.iter().find_map(|d| probe_dir(d, tool.bin_name()).map(|exe| ResolvedTool { tool, executable: exe, source: ToolSource::SystemPath }))
}

#[must_use]
pub fn run_doctor() -> Vec<DoctorToolReport> {
  thread::scope(|s| {
    let hs: Vec<_> = ToolId::ALL.into_iter().map(|t| s.spawn(move || match resolve_tool(t) {
      None => DoctorToolReport { tool: t, installed: false, executable: None, source: None, version: None, lsp_args: t.default_lsp_args(), languages: t.languages_label() },
      Some(r) => DoctorToolReport { version: probe_ver(t, &r.executable), tool: t, installed: true, executable: Some(r.executable), source: Some(r.source), lsp_args: t.default_lsp_args(), languages: t.languages_label() },
    })).collect();
    hs.into_iter().filter_map(|h| h.join().ok()).collect()
  })
}

fn kvor_bin_dir() -> Option<PathBuf> {
  home_dir().map(|home| home.join(".kvor").join("bin"))
}

/// The user's home directory from `USERPROFILE`/`HOME`, only when it is a clean absolute path.
pub(crate) fn home_dir() -> Option<PathBuf> {
  let h = if cfg!(windows) { std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) } else { std::env::var_os("HOME") }?;
  let p = PathBuf::from(h);
  is_clean_abs_path(&p).then_some(p)
}

pub(crate) fn is_clean_abs_path(p: &Path) -> bool {
  !p.as_os_str().is_empty() && p.is_absolute() && !p.components().any(|c| matches!(c, Component::CurDir | Component::ParentDir))
}

/// Probes a user-trusted executable directory (`~/.kvor/bin` or an absolute `$PATH` entry) for `bin`.
///
/// Symlinks are followed here on purpose: Homebrew and `uv tool` install tools as symlinks. The link
/// target must canonicalise to a clean absolute path naming a regular executable file (an `.exe` on Windows).
/// The returned path keeps the link's own file name under the canonical directory, so multi-call binaries
/// that dispatch on `argv[0]` (e.g. rustup proxies) keep working.
fn probe_dir(dir: &Path, bin: &str) -> Option<PathBuf> {
  if !is_clean_abs_path(dir) { return None; }
  let canon_dir = strip_windows_verbatim_prefix(&fs::canonicalize(dir).ok()?);
  if !is_clean_abs_path(&canon_dir) || !fs::metadata(&canon_dir).is_ok_and(|m| m.is_dir()) { return None; }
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

fn probe_ver(tool: ToolId, exe: &Path) -> Option<String> {
  if !exe.is_absolute() { return None; }
  let mut cmd = Command::new(exe);
  cmd.arg("--version").current_dir(std::env::temp_dir()).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
  scrub_command_env(&mut cmd);
  let (env_set, env_remove) = tool.spawn_env();
  apply_env_overrides(&mut cmd, env_set, env_remove);
  let mut ch = cmd.spawn().ok()?;
  let so = ch.stdout.take()?;
  let dl = Instant::now() + Duration::from_secs(2);
  loop {
    if let Ok(Some(st)) = ch.try_wait() {
      if !st.success() { return None; }
      let mut raw = Vec::with_capacity(128);
      so.take(256).read_to_end(&mut raw).ok()?;
      let ln = String::from_utf8_lossy(&raw).lines().next()?.trim().to_owned();
      return (!ln.is_empty()).then_some(ln);
    }
    if Instant::now() >= dl { let _ = ch.kill(); let _ = ch.wait(); return None; }
    thread::sleep(Duration::from_millis(10));
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::time::UNIX_EPOCH;

  #[test]
  fn presets_weights_and_ttls() {
    assert_eq!(ToolId::ALL.len(), 6);
    assert!(resolve_tool_in_dirs(ToolId::Tvek, Some(Path::new(".")), &[PathBuf::new(), PathBuf::from(".")]).is_none());
    for t in [ToolId::Tvek, ToolId::Svol, ToolId::Ruff, ToolId::Ty] {
      assert_eq!((t.weight(), t.idle_ttl(), t.default_lsp_args()), (1, Duration::from_secs(1800), &["server"][..]));
    }
    assert_eq!((ToolId::RustAnalyzer.weight(), ToolId::RustAnalyzer.idle_ttl(), ToolId::RustAnalyzer.default_lsp_args()), (2, Duration::from_secs(900), &[][..]));
    assert_eq!((ToolId::Gopls.weight(), ToolId::Gopls.idle_ttl(), ToolId::Gopls.default_lsp_args()), (2, Duration::from_secs(900), &["serve"][..]));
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
    assert_eq!(gated, vec![ToolId::RustAnalyzer]);

    let command_for = |tool: ToolId| {
      let resolved = ResolvedTool { tool, executable: PathBuf::from("/opt/lsp/bin"), source: ToolSource::SystemPath };
      kvor_lsp::LspServerHandle::build_command(&resolved.spawn_config("file:///w".into(), std::env::temp_dir()))
    };
    let gopls = command_for(ToolId::Gopls);
    assert_eq!(env_of(&gopls, "GOTOOLCHAIN"), EnvState::Set("local".into()));
    assert_eq!(env_of(&gopls, "GOFLAGS"), EnvState::Removed);

    for untouched in [ToolId::Tvek, ToolId::Svol, ToolId::Ruff, ToolId::Ty, ToolId::RustAnalyzer] {
      let cmd = command_for(untouched);
      assert_eq!((env_of(&cmd, "GOTOOLCHAIN"), env_of(&cmd, "GOFLAGS")), (EnvState::Untouched, EnvState::Untouched));
    }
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
}
