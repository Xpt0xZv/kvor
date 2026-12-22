use crate::path::{is_secret_or_vcs_path, strip_windows_verbatim_prefix};
use crate::scanner::{IgnoreRule, MAX_TOTAL_RULES, is_ignored_rules_chain, is_pruned_dir_name, push_dir_ignore_rules};
use crate::state::is_inside_protected_state_dir;
use crate::toolchain::ToolId;
use crate::trust::strip_control_and_bidi;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

pub const MAX_MARKER_SCAN_DEPTH: usize = 4;
pub const MAX_MARKER_SCAN_ENTRIES: usize = 4_096;
pub const MAX_MARKER_SCAN_DIRS: usize = 512;
pub const MAX_CSV_ITEMS: usize = 32;
pub const MAX_CSV_BYTES: usize = 512;

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StackId {
  Rust,
  Go,
  Python,
  JsTs,
  Svelte,
  Astro,
}

impl StackId {
  pub const ALL: [Self; 6] = [
    Self::Rust,
    Self::Go,
    Self::Python,
    Self::JsTs,
    Self::Svelte,
    Self::Astro,
  ];

  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Rust => "rust",
      Self::Go => "go",
      Self::Python => "python",
      Self::JsTs => "js_ts",
      Self::Svelte => "svelte",
      Self::Astro => "astro",
    }
  }

  #[must_use]
  pub const fn tools(self) -> &'static [ToolId] {
    match self {
      Self::Rust => &[ToolId::RustAnalyzer],
      Self::Go => &[ToolId::Gopls],
      Self::Python => &[ToolId::Ruff, ToolId::Ty],
      Self::JsTs => &[ToolId::Biome, ToolId::TypeScriptLanguageServer],
      Self::Svelte => &[ToolId::SvelteServer],
      Self::Astro => &[ToolId::AstroLs],
    }
  }

  #[must_use]
  pub const fn languages(self) -> &'static [&'static str] {
    match self {
      Self::Rust => &["rust"],
      Self::Go => &["go"],
      Self::Python => &["python"],
      Self::JsTs => &[
        "typescript",
        "typescriptreact",
        "javascript",
        "javascriptreact",
        "css",
      ],
      Self::Svelte => &["svelte"],
      Self::Astro => &["astro"],
    }
  }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompanionKind {
  Toml,
  Json,
  Xml,
}

impl CompanionKind {
  pub const ALL: [Self; 3] = [Self::Toml, Self::Json, Self::Xml];

  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Toml => "toml",
      Self::Json => "json",
      Self::Xml => "xml",
    }
  }

  #[must_use]
  pub const fn tools(self) -> &'static [ToolId] {
    match self {
      Self::Toml => &[ToolId::Taplo],
      Self::Json => &[ToolId::Tvek],
      Self::Xml => &[ToolId::Svol],
    }
  }

  #[must_use]
  pub const fn languages(self) -> &'static [&'static str] {
    match self {
      Self::Toml => &["toml"],
      Self::Json => &["json", "jsonc"],
      Self::Xml => &["xml"],
    }
  }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ToolRole {
  CodeStack(StackId),
  Companion(CompanionKind),
}

impl ToolRole {
  #[must_use]
  pub const fn label(self) -> &'static str {
    match self {
      Self::CodeStack(s) => s.as_str(),
      Self::Companion(c) => c.as_str(),
    }
  }

  #[must_use]
  pub const fn stack(self) -> Option<StackId> {
    match self {
      Self::CodeStack(s) => Some(s),
      Self::Companion(_) => None,
    }
  }

  #[must_use]
  pub const fn companion(self) -> Option<CompanionKind> {
    match self {
      Self::Companion(c) => Some(c),
      Self::CodeStack(_) => None,
    }
  }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ToolActivation {
  /// Primary code-stack tool, explicit CLI override, markerless fallback, or `ToolScope::All`.
  Required,
  /// Companion affiliated with a detected stack or explicit companion marker.
  /// Active in `doctor --workspace` & `install --for-workspace`; missing binary skips cleanly in workspace checks.
  CompanionActive,
  /// Unaffiliated companion (`tvek` in non-JS repos): runs only if already installed;
  /// never reported missing, never installed by `--for-workspace`, never crashes checks.
  OpportunisticIfInstalled,
}

impl ToolActivation {
  #[must_use]
  pub const fn is_plan_active(self) -> bool {
    matches!(self, Self::Required | Self::CompanionActive)
  }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum ToolScope {
  #[default]
  Auto,
  Strict,
  All,
}

fn clean_error_sample(raw: &str) -> String {
  let clean = strip_control_and_bidi(raw);
  if clean.len() <= 64 {
    return clean;
  }
  let mut end = 64;
  while end > 0 && !clean.is_char_boundary(end) {
    end -= 1;
  }
  clean[..end].to_owned()
}

impl ToolScope {
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Auto => "auto",
      Self::Strict => "strict",
      Self::All => "all",
    }
  }

  /// Parses a `--tool-scope` value (`auto`, `strict`, `all`).
  ///
  /// # Errors
  /// Returns a user-facing hint when `raw` is not one of `auto`, `strict`, or `all`.
  pub fn parse(raw: &str) -> Result<Self, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
      "auto" => Ok(Self::Auto),
      "strict" => Ok(Self::Strict),
      "all" => Ok(Self::All),
      _ => {
        let clean = clean_error_sample(raw);
        Err(format!("unknown --tool-scope `{clean}` (expected: auto, strict, all)"))
      }
    }
  }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LangSpec {
  Stack(StackId),
  Companion(CompanionKind),
}

impl LangSpec {
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Stack(s) => s.as_str(),
      Self::Companion(c) => c.as_str(),
    }
  }

  #[must_use]
  pub const fn tools(self) -> &'static [ToolId] {
    match self {
      Self::Stack(s) => s.tools(),
      Self::Companion(c) => c.tools(),
    }
  }

  #[must_use]
  pub const fn languages(self) -> &'static [&'static str] {
    match self {
      Self::Stack(s) => s.languages(),
      Self::Companion(c) => c.languages(),
    }
  }

  /// Parses a single `--lang` item (case-insensitive ASCII).
  ///
  /// # Errors
  /// Returns a user-facing error with valid names if `raw` is unknown.
  pub fn parse_name(raw: &str) -> Result<Self, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
      "rust" | "rs" => Ok(Self::Stack(StackId::Rust)),
      "go" | "golang" => Ok(Self::Stack(StackId::Go)),
      "python" | "py" => Ok(Self::Stack(StackId::Python)),
      "js_ts" | "js" | "ts" | "javascript" | "typescript" | "css" => Ok(Self::Stack(StackId::JsTs)),
      "svelte" => Ok(Self::Stack(StackId::Svelte)),
      "astro" => Ok(Self::Stack(StackId::Astro)),
      "toml" => Ok(Self::Companion(CompanionKind::Toml)),
      "json" | "jsonc" => Ok(Self::Companion(CompanionKind::Json)),
      "xml" | "xsd" | "svg" => Ok(Self::Companion(CompanionKind::Xml)),
      _ => {
        let clean = clean_error_sample(raw);
        Err(format!(
          "unknown --lang `{clean}` (expected: rust, go, python, js_ts, svelte, astro, toml, json, xml)"
        ))
      }
    }
  }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolFilter {
  pub scope: ToolScope,
  pub langs: BTreeSet<LangSpec>,
  pub include_tools: BTreeSet<ToolId>,
  pub exclude_tools: BTreeSet<ToolId>,
}

impl ToolFilter {
  #[must_use]
  pub fn strict() -> Self {
    Self { scope: ToolScope::Strict, ..Self::default() }
  }

  #[must_use]
  pub fn all() -> Self {
    Self { scope: ToolScope::All, ..Self::default() }
  }

  #[must_use]
  pub fn for_langs(langs: impl IntoIterator<Item = LangSpec>) -> Self {
    Self { langs: langs.into_iter().collect(), ..Self::default() }
  }

  #[must_use]
  pub fn has_explicit_selector(&self) -> bool {
    !self.langs.is_empty() || !self.include_tools.is_empty()
  }

  /// Validates that `include_tools` and `exclude_tools` do not overlap.
  ///
  /// # Errors
  /// Returns an error naming the conflicting tool(s).
  pub fn validate(&self) -> Result<(), String> {
    let overlap: Vec<&'static str> = self
      .include_tools
      .intersection(&self.exclude_tools)
      .map(|t| t.bin_name())
      .collect();
    if overlap.is_empty() {
      Ok(())
    } else {
      Err(format!(
        "tool(s) cannot appear in both --tools and --exclude-tools: {}",
        overlap.join(", ")
      ))
    }
  }
}

/// Parses a bounded comma-separated `--lang` list.
///
/// # Errors
/// Rejects empty inputs, empty items, unknown language names, or inputs exceeding [`MAX_CSV_ITEMS`] / [`MAX_CSV_BYTES`].
pub fn parse_lang_csv(raw: &str) -> Result<BTreeSet<LangSpec>, String> {
  let items = split_bounded_csv(raw, "--lang")?;
  let mut out = BTreeSet::new();
  for item in items {
    out.insert(LangSpec::parse_name(item)?);
  }
  Ok(out)
}

/// Parses a bounded comma-separated `--tools` or `--exclude-tools` list of canonical binary names.
///
/// # Errors
/// Rejects empty inputs, empty items, unknown tool names, or inputs exceeding [`MAX_CSV_ITEMS`] / [`MAX_CSV_BYTES`].
pub fn parse_tools_csv(raw: &str, flag_name: &str) -> Result<BTreeSet<ToolId>, String> {
  let items = split_bounded_csv(raw, flag_name)?;
  let mut out = BTreeSet::new();
  for item in items {
    let Some(tool) = ToolId::parse_bin_name(item) else {
      let clean = clean_error_sample(item);
      let valid: Vec<&'static str> = ToolId::ALL.iter().map(|t| t.bin_name()).collect();
      return Err(format!(
        "unknown tool `{clean}` in {flag_name} (expected: {})",
        valid.join(", ")
      ));
    };
    out.insert(tool);
  }
  Ok(out)
}

fn split_bounded_csv<'a>(raw: &'a str, flag_name: &str) -> Result<Vec<&'a str>, String> {
  if raw.len() > MAX_CSV_BYTES {
    return Err(format!("{flag_name} exceeds {MAX_CSV_BYTES} bytes"));
  }
  if raw.trim().is_empty() {
    return Err(format!("{flag_name} must not be empty"));
  }
  let mut out = Vec::new();
  for part in raw.split(',') {
    let trimmed = part.trim();
    if trimmed.is_empty() {
      return Err(format!("{flag_name} contains an empty item"));
    }
    if out.len() >= MAX_CSV_ITEMS {
      return Err(format!("{flag_name} exceeds {MAX_CSV_ITEMS} items"));
    }
    out.push(trimmed);
  }
  Ok(out)
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MarkerScan {
  pub detected_stacks: BTreeSet<StackId>,
  pub has_toml_marker: bool,
  pub has_json_marker: bool,
  pub has_xml_marker: bool,
  pub scan_truncated: bool,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceProfile {
  pub workspace: PathBuf,
  pub scope: ToolScope,
  pub detected_stacks: BTreeSet<StackId>,
  pub has_toml_marker: bool,
  pub has_json_marker: bool,
  pub has_xml_marker: bool,
  pub markerless_fallback: bool,
  pub active_tools: BTreeMap<ToolId, ToolActivation>,
  /// Code-stack tools that MUST resolve to `SubrootResolution::Anchored` per file.
  pub require_subroot_anchor: BTreeSet<ToolId>,
  pub active_stacks: BTreeSet<StackId>,
  pub inactive_stacks: BTreeSet<StackId>,
  pub scan_truncated: bool,
  pub markerless_tools: Option<BTreeSet<ToolId>>,
}

impl WorkspaceProfile {
  #[must_use]
  pub fn from_scan(ws: PathBuf, filter: &ToolFilter, scan: MarkerScan) -> Self {
    let mut active_tools: BTreeMap<ToolId, ToolActivation> = BTreeMap::new();
    let mut require_subroot_anchor: BTreeSet<ToolId> = BTreeSet::new();
    let mut markerless_fallback = false;

    if filter.has_explicit_selector() {
      for &lang in &filter.langs {
        for &tool in lang.tools() {
          active_tools.insert(tool, ToolActivation::Required);
        }
      }
      for &tool in &filter.include_tools {
        active_tools.insert(tool, ToolActivation::Required);
      }
    } else if filter.scope == ToolScope::All {
      for tool in ToolId::ALL {
        active_tools.insert(tool, ToolActivation::Required);
      }
    } else {
      let has_any_marker = !scan.detected_stacks.is_empty()
        || scan.has_toml_marker
        || scan.has_json_marker
        || scan.has_xml_marker;
      if filter.scope == ToolScope::Auto && !has_any_marker {
        markerless_fallback = true;
        for tool in ToolId::ALL {
          active_tools.insert(tool, ToolActivation::Required);
        }
      } else {
        for &stack in &scan.detected_stacks {
          for &tool in stack.tools() {
            active_tools.insert(tool, ToolActivation::Required);
            require_subroot_anchor.insert(tool);
          }
        }
        let taplo_active = scan.has_toml_marker
          || scan.detected_stacks.contains(&StackId::Rust)
          || scan.detected_stacks.contains(&StackId::Python);
        if taplo_active {
          active_tools.insert(ToolId::Taplo, ToolActivation::CompanionActive);
        }
        let tvek_affiliated = scan.has_json_marker
          || scan.detected_stacks.contains(&StackId::JsTs)
          || scan.detected_stacks.contains(&StackId::Svelte)
          || scan.detected_stacks.contains(&StackId::Astro);
        if tvek_affiliated {
          active_tools.insert(ToolId::Tvek, ToolActivation::CompanionActive);
        } else if filter.scope == ToolScope::Auto {
          active_tools.insert(ToolId::Tvek, ToolActivation::OpportunisticIfInstalled);
        }
        if scan.has_xml_marker {
          active_tools.insert(ToolId::Svol, ToolActivation::CompanionActive);
        }
      }
    }

    for &excluded in &filter.exclude_tools {
      active_tools.remove(&excluded);
      require_subroot_anchor.remove(&excluded);
    }

    let mut active_stacks = BTreeSet::new();
    let mut inactive_stacks = BTreeSet::new();
    for stack in StackId::ALL {
      if stack.tools().iter().any(|t| active_tools.contains_key(t)) {
        active_stacks.insert(stack);
      } else {
        inactive_stacks.insert(stack);
      }
    }

    Self {
      workspace: ws,
      scope: filter.scope,
      detected_stacks: scan.detected_stacks,
      has_toml_marker: scan.has_toml_marker,
      has_json_marker: scan.has_json_marker,
      has_xml_marker: scan.has_xml_marker,
      markerless_fallback,
      active_tools,
      require_subroot_anchor,
      active_stacks,
      inactive_stacks,
      scan_truncated: scan.scan_truncated,
      markerless_tools: None,
    }
  }

  #[must_use]
  pub fn from_filter_only(ws: PathBuf, filter: &ToolFilter) -> Self {
    Self::from_scan(ws, filter, MarkerScan::default())
  }

  #[must_use]
  pub fn detected_stack_labels(&self) -> Vec<&'static str> {
    self.detected_stacks.iter().map(|s| s.as_str()).collect()
  }

  #[must_use]
  pub fn active_stack_labels(&self) -> Vec<&'static str> {
    self.active_stacks.iter().map(|s| s.as_str()).collect()
  }

  #[must_use]
  pub fn inactive_stack_labels(&self) -> Vec<&'static str> {
    self.inactive_stacks.iter().map(|s| s.as_str()).collect()
  }

  #[must_use]
  pub fn active_plan_tool_names(&self) -> Vec<&'static str> {
    self
      .active_tools
      .iter()
      .filter(|(_, a)| a.is_plan_active())
      .map(|(t, _)| t.bin_name())
      .collect()
  }

  #[must_use]
  pub fn detected_languages_from_profile(&self) -> Vec<String> {
    let mut langs = BTreeSet::new();
    for (&tool, &act) in &self.active_tools {
      if !act.is_plan_active() {
        continue;
      }
      let items = match tool.role() {
        ToolRole::CodeStack(s) => s.languages(),
        ToolRole::Companion(c) => c.languages(),
      };
      for &l in items {
        langs.insert(l.to_owned());
      }
    }
    langs.into_iter().collect()
  }

  #[must_use]
  pub fn inactive_language_labels(&self) -> Vec<&'static str> {
    let mut labels: BTreeSet<&'static str> = self.inactive_stacks.iter().map(|s| s.as_str()).collect();
    for comp in CompanionKind::ALL {
      let active = comp
        .tools()
        .iter()
        .any(|t| self.active_tools.get(t).is_some_and(|a| a.is_plan_active()));
      if !active {
        labels.insert(comp.as_str());
      }
    }
    labels.into_iter().collect()
  }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum MarkerHit {
  Stack(StackId),
  Toml,
  Json,
  Xml,
}

fn classify_marker_name(name: &str) -> Option<MarkerHit> {
  match name {
    "Cargo.toml" => Some(MarkerHit::Stack(StackId::Rust)),
    "go.mod" | "go.work" => Some(MarkerHit::Stack(StackId::Go)),
    "pyproject.toml"
    | "ruff.toml"
    | ".ruff.toml"
    | "ty.toml"
    | "setup.py"
    | "setup.cfg"
    | "requirements.txt"
    | "Pipfile" => Some(MarkerHit::Stack(StackId::Python)),
    "package.json" | "tsconfig.json" | "jsconfig.json" | "biome.json" | "biome.jsonc" => {
      Some(MarkerHit::Stack(StackId::JsTs))
    }
    "svelte.config.js" | "svelte.config.ts" | "svelte.config.mjs" | "svelte.config.cjs" => {
      Some(MarkerHit::Stack(StackId::Svelte))
    }
    "astro.config.mjs" | "astro.config.ts" | "astro.config.js" | "astro.config.cjs" => {
      Some(MarkerHit::Stack(StackId::Astro))
    }
    ".taplo.toml" | "taplo.toml" => Some(MarkerHit::Toml),
    ".tvek.toml" | "tvek.toml" => Some(MarkerHit::Json),
    "pom.xml"
    | ".svol.toml"
    | "svol.toml"
    | "AndroidManifest.xml"
    | "Directory.Build.props"
    | "Directory.Build.targets"
    | "packages.config" => Some(MarkerHit::Xml),
    _ => {
      let ext = Path::new(name).extension()?.to_str()?;
      if ["csproj", "fsproj", "vbproj", "vcxproj", "props", "targets", "xsd", "wsdl"]
        .iter()
        .any(|allowed_ext| ext.eq_ignore_ascii_case(allowed_ext))
      {
        Some(MarkerHit::Xml)
      } else {
        None
      }
    }
  }
}

struct IgnoreLayer {
  parent: Option<usize>,
  rules: Vec<IgnoreRule>,
}

struct IgnoreArena {
  ws: PathBuf,
  layers: Vec<IgnoreLayer>,
  total_rules: usize,
}

impl IgnoreArena {
  fn new(ws: &Path) -> Self {
    Self {
      ws: ws.to_path_buf(),
      layers: Vec::new(),
      total_rules: 0,
    }
  }

  fn push_dir(&mut self, parent: Option<usize>, dir: &Path) -> Option<usize> {
    if self.total_rules >= MAX_TOTAL_RULES {
      return parent;
    }
    let mut rules = Vec::new();
    push_dir_ignore_rules(&self.ws, dir, &mut rules, MAX_TOTAL_RULES - self.total_rules);
    if rules.is_empty() {
      return parent;
    }
    self.total_rules = self.total_rules.saturating_add(rules.len());
    let idx = self.layers.len();
    self.layers.push(IgnoreLayer { parent, rules });
    Some(idx)
  }

  fn is_ignored_child(&self, head: Option<usize>, candidate: &Path, is_dir: bool, approved_anc_len: usize) -> bool {
    is_ignored_rules_chain(&self.ws, candidate, is_dir, approved_anc_len, true, head, |idx| {
      let layer = &self.layers[idx];
      (layer.parent, layer.rules.as_slice())
    })
  }
}

fn is_marker_already_detected(scan: &MarkerScan, hit: MarkerHit) -> bool {
  match hit {
    MarkerHit::Stack(stack) => scan.detected_stacks.contains(&stack),
    MarkerHit::Toml => scan.has_toml_marker,
    MarkerHit::Json => scan.has_json_marker,
    MarkerHit::Xml => scan.has_xml_marker,
  }
}

fn all_markers_detected(scan: &MarkerScan) -> bool {
  scan.detected_stacks.len() == StackId::ALL.len()
    && scan.has_toml_marker
    && scan.has_json_marker
    && scan.has_xml_marker
}

#[allow(clippy::too_many_arguments)]
fn enqueue_subdirs(
  ws: &Path,
  protected: &[PathBuf],
  arena: &IgnoreArena,
  layer: Option<usize>,
  child_approved_len: usize,
  depth: usize,
  dirs_visited: usize,
  subdirs: Vec<(OsString, PathBuf)>,
  queue: &mut VecDeque<(PathBuf, usize, Option<usize>)>,
) -> bool {
  let remaining = MAX_MARKER_SCAN_DIRS.saturating_sub(dirs_visited + queue.len());
  if remaining == 0 {
    for (_, path) in subdirs {
      if path.starts_with(ws)
        && !is_secret_or_vcs_path(&path)
        && !is_inside_protected_state_dir(&path, protected)
        && !arena.is_ignored_child(layer, &path, true, child_approved_len)
      {
        return true;
      }
    }
    return false;
  }
  let mut kept: Vec<(OsString, PathBuf)> = subdirs
    .into_iter()
    .filter(|(_, path)| {
      path.starts_with(ws)
        && !is_secret_or_vcs_path(path)
        && !is_inside_protected_state_dir(path, protected)
        && !arena.is_ignored_child(layer, path, true, child_approved_len)
    })
    .collect();
  let mut truncated = false;
  if kept.len() > remaining {
    kept.select_nth_unstable_by(remaining, |a, b| a.0.cmp(&b.0));
    kept.truncate(remaining);
    truncated = true;
  }
  kept.sort_unstable_by(|a, b| a.0.cmp(&b.0));
  for (_, path) in kept {
    queue.push_back((path, depth + 1, layer));
  }
  truncated
}

fn canonical_scan_inputs(ws: &Path, protected: &[PathBuf]) -> (PathBuf, Option<Vec<PathBuf>>) {
  if !fs::symlink_metadata(ws).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
    return (ws.to_path_buf(), None);
  }
  let scan_root = fs::canonicalize(ws).map_or_else(|_| ws.to_path_buf(), |c| strip_windows_verbatim_prefix(&c));
  if protected.is_empty() || scan_root == ws {
    return (scan_root, None);
  }
  let mut expanded = Vec::with_capacity(protected.len().saturating_mul(2));
  for p in protected {
    if !expanded.contains(p) {
      expanded.push(p.clone());
    }
    if let Ok(c) = fs::canonicalize(p) {
      let clean = strip_windows_verbatim_prefix(&c);
      if !expanded.contains(&clean) {
        expanded.push(clean);
      }
    }
  }
  (scan_root, Some(expanded))
}

/// Scans `ws` with a bounded level-order BFS (`depth <= 4`, `entries <= 4096`, `dirs <= 512`)
/// using metadata-only marker filenames, never following symlinks and skipping `PRUNED`,
/// secret/VCS paths, `protected` state dirs, and `.gitignore`/`.kvorignore` rules.
#[must_use]
pub fn scan_workspace_profile(ws: &Path, filter: &ToolFilter, protected: &[PathBuf]) -> WorkspaceProfile {
  if is_secret_or_vcs_path(ws) || is_inside_protected_state_dir(ws, protected) {
    return WorkspaceProfile::from_scan(ws.to_path_buf(), &ToolFilter::strict(), MarkerScan::default());
  }
  let (scan_root, protected_owned) = canonical_scan_inputs(ws, protected);
  let protected_eff = protected_owned.as_deref().unwrap_or(protected);
  if scan_root != ws
    && (is_secret_or_vcs_path(&scan_root) || is_inside_protected_state_dir(&scan_root, protected_eff))
  {
    return WorkspaceProfile::from_scan(ws.to_path_buf(), &ToolFilter::strict(), MarkerScan::default());
  }

  let mut scan = MarkerScan::default();
  let mut arena = IgnoreArena::new(&scan_root);
  let mut queue: VecDeque<(PathBuf, usize, Option<usize>)> = VecDeque::new();
  queue.push_back((scan_root.clone(), 0, None));

  let mut entries_seen = 0usize;
  let mut dirs_visited = 0usize;

  while let Some((dir, depth, parent_layer)) = queue.pop_front() {
    if dirs_visited >= MAX_MARKER_SCAN_DIRS {
      scan.scan_truncated = true;
      break;
    }
    dirs_visited += 1;

    if !fs::symlink_metadata(&dir).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
      continue;
    }
    let Ok(rd) = fs::read_dir(&dir) else { continue };
    let mut subdirs: Vec<(OsString, PathBuf)> = Vec::new();
    let mut marker_candidates: Vec<(MarkerHit, PathBuf)> = Vec::new();
    let mut has_ignore_file = false;
    let mut hit_entry_cap = false;

    for entry_res in rd {
      entries_seen += 1;
      if entries_seen > MAX_MARKER_SCAN_ENTRIES {
        scan.scan_truncated = true;
        hit_entry_cap = true;
        break;
      }
      let Ok(entry) = entry_res else { continue };
      let Ok(ft) = entry.file_type() else { continue };
      if ft.is_symlink() {
        continue;
      }
      let name = entry.file_name();
      if ft.is_dir() {
        if depth >= MAX_MARKER_SCAN_DEPTH || is_pruned_dir_name(&name.to_string_lossy()) {
          continue;
        }
        subdirs.push((name, strip_windows_verbatim_prefix(&entry.path())));
        continue;
      }
      if !ft.is_file() {
        continue;
      }
      let Some(name_str) = name.to_str() else { continue };
      if matches!(name_str, ".gitignore" | ".kvorignore") {
        has_ignore_file = true;
      }
      if let Some(hit) = classify_marker_name(name_str)
        && !is_marker_already_detected(&scan, hit)
      {
        marker_candidates.push((hit, strip_windows_verbatim_prefix(&entry.path())));
      }
    }

    let needs_ignore_eval = !marker_candidates.is_empty() || (!subdirs.is_empty() && depth < MAX_MARKER_SCAN_DEPTH);
    let layer = if has_ignore_file && needs_ignore_eval {
      arena.push_dir(parent_layer, &dir)
    } else {
      parent_layer
    };

    let child_approved_len = depth + 1;
    for (hit, path) in marker_candidates {
      if is_marker_already_detected(&scan, hit)
        || is_secret_or_vcs_path(&path)
        || is_inside_protected_state_dir(&path, protected_eff)
        || arena.is_ignored_child(layer, &path, false, child_approved_len)
      {
        continue;
      }
      match hit {
        MarkerHit::Stack(stack) => {
          scan.detected_stacks.insert(stack);
        }
        MarkerHit::Toml => scan.has_toml_marker = true,
        MarkerHit::Json => scan.has_json_marker = true,
        MarkerHit::Xml => scan.has_xml_marker = true,
      }
    }

    if all_markers_detected(&scan) {
      break;
    }
    if enqueue_subdirs(&scan_root, protected_eff, &arena, layer, child_approved_len, depth, dirs_visited, subdirs, &mut queue) {
      scan.scan_truncated = true;
    }
    if hit_entry_cap {
      break;
    }
  }

  WorkspaceProfile::from_scan(ws.to_path_buf(), filter, scan)
}

#[must_use]
pub fn stack_inactive_hint(inactive_stacks: &[&str], active_stacks: &[&str]) -> String {
  let inactive = if inactive_stacks.is_empty() {
    "unknown".to_owned()
  } else {
    inactive_stacks.join(", ")
  };
  if active_stacks.is_empty() {
    format!(
      "Inactive stack ({inactive}) in this workspace (no active stacks). Use normal file tools, or pass --tool-scope all / --lang to override."
    )
  } else {
    let active = active_stacks.join(", ");
    format!(
      "Inactive stack ({inactive}) in this workspace (active: {active}). Use normal file tools for inactive stacks, or pass --tool-scope all / --lang to override."
    )
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::time::{SystemTime, UNIX_EPOCH};

  struct TmpDir(PathBuf);
  impl TmpDir {
    fn new(tag: &str) -> std::io::Result<Self> {
      let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
      let dir = std::env::temp_dir().join(format!("kv-prof-{tag}-{}-{nanos}", std::process::id()));
      fs::create_dir_all(&dir)?;
      Ok(Self(dir))
    }
  }
  impl Drop for TmpDir {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  #[test]
  fn stack_taxonomy_and_csv_parsers() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(StackId::ALL.len(), 6);
    assert_eq!(StackId::Rust.as_str(), "rust");
    assert_eq!(StackId::JsTs.as_str(), "js_ts");

    assert_eq!(ToolScope::parse("AUTO")?, ToolScope::Auto);
    assert_eq!(ToolScope::parse("strict")?, ToolScope::Strict);
    assert_eq!(ToolScope::parse("All")?, ToolScope::All);
    assert!(ToolScope::parse("bogus").is_err());

    let langs = parse_lang_csv("RS,golang,py,typescript,svelte,astro,toml,jsonc,svg")?;
    assert_eq!(langs.len(), 9);
    assert!(langs.contains(&LangSpec::Stack(StackId::Rust)));
    assert!(langs.contains(&LangSpec::Stack(StackId::Go)));
    assert!(langs.contains(&LangSpec::Stack(StackId::Python)));
    assert!(langs.contains(&LangSpec::Stack(StackId::JsTs)));
    assert!(langs.contains(&LangSpec::Companion(CompanionKind::Xml)));

    let tools = parse_tools_csv("ruff,typescript-language-server", "--tools")?;
    assert_eq!(tools.len(), 2);

    // Reject empty items, unknowns, oversized CSV, and include/exclude overlap.
    assert!(parse_lang_csv("").is_err());
    assert!(parse_lang_csv("rust,").is_err());
    assert!(parse_lang_csv("cobol").is_err());
    assert!(parse_lang_csv(&"rust,".repeat(33)).is_err());
    assert!(parse_lang_csv(&"a".repeat(MAX_CSV_BYTES + 1)).is_err());
    assert!(parse_tools_csv("Ruff", "--tools").is_err());
    assert!(parse_tools_csv("ruff,", "--tools").is_err());

    let overlap = ToolFilter {
      include_tools: [ToolId::Ruff].into_iter().collect(),
      exclude_tools: [ToolId::Ruff].into_iter().collect(),
      ..ToolFilter::default()
    };
    assert!(overlap.validate().is_err());
    Ok(())
  }

  #[test]
  fn profile_resolution_precedence_and_bounds() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TmpDir::new("scan")?;
    let ws = tmp.0.join("ws");
    fs::create_dir_all(ws.join("src"))?;
    fs::create_dir_all(ws.join("a/b/c/d/e"))?;
    fs::create_dir_all(ws.join("target/fake"))?;
    fs::create_dir_all(ws.join("ignored_dir"))?;
    fs::create_dir_all(ws.join("protected_state"))?;

    // Root Rust marker + stray .svg/.py/.js -> only Rust + Taplo active + Tvek opportunistic.
    fs::write(ws.join("Cargo.toml"), "[package]\nname=\"x\"\n")?;
    fs::write(ws.join("docs_logo.svg"), "<svg/>\n")?;
    fs::write(ws.join("plain.xml"), "<r/>\n")?;
    // Depth 5 marker must NOT be scanned (depth > 4).
    fs::write(ws.join("a/b/c/d/e/go.mod"), "module too_deep\n")?;
    // Pruned dir marker must NOT be scanned.
    fs::write(ws.join("target/fake/package.json"), "{}\n")?;
    // Gitignored dir marker must NOT be scanned.
    fs::write(ws.join(".gitignore"), "ignored_dir/\n")?;
    fs::write(ws.join("ignored_dir/pyproject.toml"), "[project]\n")?;
    // Protected state dir marker must NOT be scanned.
    fs::write(ws.join("protected_state/astro.config.mjs"), "export default {};\n")?;

    // Symlinked go.mod at root must be ignored.
    let outside = tmp.0.join("outside_go.mod");
    fs::write(&outside, "module evil\n")?;
    #[cfg(windows)]
    let _ = std::os::windows::fs::symlink_file(&outside, ws.join("go.mod"));
    #[cfg(unix)]
    let _ = std::os::unix::fs::symlink(&outside, ws.join("go.mod"));

    let protected = vec![strip_windows_verbatim_prefix(&fs::canonicalize(ws.join("protected_state"))?)];
    let prof = scan_workspace_profile(&ws, &ToolFilter::default(), &protected);
    assert_eq!(prof.detected_stacks, [StackId::Rust].into_iter().collect());
    assert!(!prof.markerless_fallback);
    assert!(!prof.has_xml_marker);
    assert_eq!(prof.active_tools.get(&ToolId::RustAnalyzer), Some(&ToolActivation::Required));
    assert_eq!(prof.active_tools.get(&ToolId::Taplo), Some(&ToolActivation::CompanionActive));
    assert_eq!(prof.active_tools.get(&ToolId::Tvek), Some(&ToolActivation::OpportunisticIfInstalled));
    assert!(!prof.active_tools.contains_key(&ToolId::Svol));
    assert!(!prof.active_tools.contains_key(&ToolId::Ruff));
    assert!(prof.require_subroot_anchor.contains(&ToolId::RustAnalyzer));

    // Depth 4 marker IS scanned.
    fs::write(ws.join("a/b/c/d/svelte.config.js"), "export default {};\n")?;
    let prof_d4 = scan_workspace_profile(&ws, &ToolFilter::default(), &protected);
    assert!(prof_d4.detected_stacks.contains(&StackId::Svelte));

    // Markerless dir: Auto falls back, Strict activates 0 tools.
    let empty_ws = tmp.0.join("empty");
    fs::create_dir_all(&empty_ws)?;
    fs::write(empty_ws.join("a.py"), "x = 1\n")?;
    fs::write(empty_ws.join("logo.svg"), "<svg/>\n")?;
    let auto_empty = scan_workspace_profile(&empty_ws, &ToolFilter::default(), &[]);
    assert!(auto_empty.markerless_fallback);
    assert_eq!(auto_empty.active_tools.len(), ToolId::ALL.len());
    assert!(auto_empty.require_subroot_anchor.is_empty());

    let strict_empty = scan_workspace_profile(&empty_ws, &ToolFilter::strict(), &[]);
    assert!(!strict_empty.markerless_fallback);
    assert!(strict_empty.active_tools.is_empty());

    // Explicit --lang python overrides and does NOT require subroot anchor.
    let py_override = scan_workspace_profile(
      &ws,
      &ToolFilter::for_langs([LangSpec::Stack(StackId::Python)]),
      &protected,
    );
    assert_eq!(py_override.active_tools.get(&ToolId::Ruff), Some(&ToolActivation::Required));
    assert_eq!(py_override.active_tools.get(&ToolId::Ty), Some(&ToolActivation::Required));
    assert!(!py_override.active_tools.contains_key(&ToolId::RustAnalyzer));
    assert!(py_override.require_subroot_anchor.is_empty());

    // BFS entry cap test: 4100 files in one subdir still stops at MAX_MARKER_SCAN_ENTRIES.
    let big = tmp.0.join("big");
    fs::create_dir_all(&big)?;
    for idx in 0..4_150usize {
      fs::write(big.join(format!("f_{idx:04}.txt")), b"")?;
    }
    let big_prof = scan_workspace_profile(&big, &ToolFilter::strict(), &[]);
    assert!(big_prof.scan_truncated);

    // BFS dir queue cap test: > MAX_MARKER_SCAN_DIRS subdirs truncates cleanly.
    let many_dirs = tmp.0.join("many_dirs");
    fs::create_dir_all(&many_dirs)?;
    for idx in 0..=(MAX_MARKER_SCAN_DIRS + 10) {
      fs::create_dir_all(many_dirs.join(format!("d_{idx:04}")))?;
    }
    let dirs_prof = scan_workspace_profile(&many_dirs, &ToolFilter::strict(), &[]);
    assert!(dirs_prof.scan_truncated);
    Ok(())
  }

  #[test]
  fn secret_root_returns_strict_empty_profile_without_markerless_fallback() -> std::io::Result<()> {
    let tmp = TmpDir::new("secret-root")?;
    let secret = tmp.0.join(".ssh");
    fs::create_dir_all(&secret)?;
    let prof = scan_workspace_profile(&secret, &ToolFilter::default(), &[]);
    assert!(!prof.markerless_fallback);
    assert!(prof.active_tools.is_empty());
    assert!(prof.active_stacks.is_empty());
    assert_eq!(prof.scope, ToolScope::Strict);

    let prof_all = scan_workspace_profile(&secret, &ToolFilter::all(), &[]);
    assert!(!prof_all.markerless_fallback);
    assert!(prof_all.active_tools.is_empty());
    assert_eq!(prof_all.scope, ToolScope::Strict);
    Ok(())
  }

  #[test]
  fn canonical_scan_inputs_canonicalizes_with_empty_protected_and_dedups() -> std::io::Result<()> {
    let tmp = TmpDir::new("canon-inputs")?;
    let ws = tmp.0.join("proj");
    fs::create_dir_all(&ws)?;
    let (scan_root, exp_empty) = canonical_scan_inputs(&ws, &[]);
    assert_eq!(scan_root, strip_windows_verbatim_prefix(&fs::canonicalize(&ws)?));
    assert!(exp_empty.is_none());

    let p = tmp.0.join("state");
    fs::create_dir_all(&p)?;
    let ws_noncanon = tmp.0.join("a").join("..").join("proj");
    let (_, exp_dup) = canonical_scan_inputs(&ws_noncanon, &[p.clone(), p.clone()]);
    if let Some(list) = exp_dup {
      let mut uniq = list.clone();
      uniq.sort();
      uniq.dedup();
      assert_eq!(list.len(), uniq.len(), "expanded protected dirs must be deduplicated");
    }
    Ok(())
  }
}
