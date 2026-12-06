use crate::path::strip_windows_verbatim_prefix;
use kvor_json::{JsonValue, obj};
use kvor_lsp::scrub_command_env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ToolId { Tvek, Svol, Ruff, Ty }
impl ToolId {
  pub const ALL: [Self; 4] = [Self::Tvek, Self::Svol, Self::Ruff, Self::Ty];
  #[must_use] pub const fn bin_name(self) -> &'static str { match self { Self::Tvek => "tvek", Self::Svol => "svol", Self::Ruff => "ruff", Self::Ty => "ty" } }
  #[must_use] pub const fn default_lsp_args(self) -> &'static [&'static str] { &["server"] }
  #[must_use] pub const fn languages_label(self) -> &'static str { match self { Self::Tvek => "json, jsonc", Self::Svol => "xml, xsd, svg", Self::Ruff => "python (lint/fix)", Self::Ty => "python (types)" } }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ToolSource { KvorBin, SystemPath }
impl ToolSource { #[must_use] pub const fn as_str(self) -> &'static str { match self { Self::KvorBin => "~/.kvor/bin", Self::SystemPath => "$PATH" } } }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedTool { pub tool: ToolId, pub executable: PathBuf, pub source: ToolSource }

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
  if let Some(exe) = kvor_bin.and_then(|d| probe_dir(d, tool.bin_name())) { return Some(ResolvedTool { tool, executable: exe, source: ToolSource::KvorBin }); }
  dirs.iter().find_map(|d| probe_dir(d, tool.bin_name()).map(|exe| ResolvedTool { tool, executable: exe, source: ToolSource::SystemPath }))
}

#[must_use]
pub fn run_doctor() -> Vec<DoctorToolReport> {
  thread::scope(|s| {
    let hs: Vec<_> = ToolId::ALL.into_iter().map(|t| s.spawn(move || match resolve_tool(t) {
      None => DoctorToolReport { tool: t, installed: false, executable: None, source: None, version: None, lsp_args: t.default_lsp_args(), languages: t.languages_label() },
      Some(r) => DoctorToolReport { version: probe_ver(&r.executable), tool: t, installed: true, executable: Some(r.executable), source: Some(r.source), lsp_args: t.default_lsp_args(), languages: t.languages_label() },
    })).collect();
    hs.into_iter().filter_map(|h| h.join().ok()).collect()
  })
}

fn kvor_bin_dir() -> Option<PathBuf> {
  let h = if cfg!(windows) { std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) } else { std::env::var_os("HOME") }?;
  let p = PathBuf::from(h);
  p.is_absolute().then(|| p.join(".kvor").join("bin"))
}

fn probe_dir(dir: &Path, bin: &str) -> Option<PathBuf> {
  if dir.as_os_str().is_empty() || !dir.is_absolute() { return None; }
  let c = dir.join(if cfg!(windows) { format!("{bin}.exe") } else { bin.to_owned() });
  let m = fs::metadata(&c).ok()?;
  if !m.is_file() || !is_exe(&m) { return None; }
  let clean = strip_windows_verbatim_prefix(&fs::canonicalize(&c).unwrap_or(c));
  clean.is_absolute().then_some(clean)
}

#[cfg(unix)] fn is_exe(m: &fs::Metadata) -> bool { use std::os::unix::fs::PermissionsExt; (m.permissions().mode() & 0o111) != 0 }
#[cfg(not(unix))] fn is_exe(_: &fs::Metadata) -> bool { true }

fn probe_ver(exe: &Path) -> Option<String> {
  if !exe.is_absolute() { return None; }
  let mut cmd = Command::new(exe);
  cmd.arg("--version").current_dir(std::env::temp_dir()).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
  scrub_command_env(&mut cmd);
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
  #[test]
  fn no_cwd_and_server_args() {
    assert!(resolve_tool_in_dirs(ToolId::Tvek, Some(Path::new(".")), &[PathBuf::new(), PathBuf::from(".")]).is_none());
    for t in ToolId::ALL { assert_eq!(t.default_lsp_args(), &["server"]); }
  }
}
