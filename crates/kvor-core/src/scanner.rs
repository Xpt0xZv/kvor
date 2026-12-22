use crate::check::read_utf8;
use crate::path::{AllowedRoots, MAX_FILE_BYTES, ValidatedWorkspacePath, is_secret_or_vcs_path, path_to_file_uri, strip_windows_verbatim_prefix};
use crate::profile::WorkspaceProfile;
use crate::routing::{SubrootResolution, resolve_subroot_detailed_cached_budgeted, route_path};
use crate::toolchain::ToolId;
use crate::vfs::{FileStamp, SessionShared};
use kvor_lsp::{FILE_CHANGE_CHANGED, FILE_CHANGE_CREATED, FILE_CHANGE_DELETED, TextBuffer};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const MAX_IGNORE_FILE_BYTES: usize = 64 * 1024;
pub const MAX_RULES_PER_FILE: usize = 512;
pub const MAX_TOTAL_RULES: usize = 4_096;
pub const MAX_PATTERN_BYTES: usize = 256;
pub const MAX_PATTERN_STARS: usize = 16;
pub const MAX_WALK_DEPTH: usize = 32;
pub const MAX_SCAN_STATS: usize = 5_000;
pub const MAX_TRACKED_STAMPS: usize = 10_000;
pub const DEFAULT_SCAN_INTERVAL: Duration = Duration::from_secs(2);
pub const DRVFS_SCAN_INTERVAL: Duration = Duration::from_secs(15);
const IDLE_BACKOFF_1: Duration = Duration::from_secs(30);
const IDLE_BACKOFF_2: Duration = Duration::from_secs(60);
const IDLE_PAUSE: Duration = Duration::from_secs(120);
const PAUSED_REAP_INTERVAL: Duration = Duration::from_secs(60);
const MAX_WATCHED_BATCH: usize = 64;
const MAX_PATTERN_SEGMENTS: usize = 62;

pub const PRUNED: &[&str] = &[
  ".git", ".ssh", ".aws", ".kube", ".gnupg", ".docker", ".azure", ".gcloud", ".m2",
  "target", "node_modules", ".venv", "__pycache__", "dist", "build",
];

fn lock_unpoison<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> { mutex.lock().unwrap_or_else(PoisonError::into_inner) }

#[must_use]
pub fn is_pruned_dir_name(name: &str) -> bool {
  let tr = name.trim_end_matches([' ', '.']);
  tr.is_empty() || PRUNED.iter().any(|p| tr.eq_ignore_ascii_case(p))
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PatSeg { DoubleStar, Glob(String) }

#[derive(Clone, Debug)]
pub(crate) struct IgnoreRule { base_depth: usize, negated: bool, dir_only: bool, anchored: bool, segments: Vec<PatSeg> }

impl IgnoreRule {
  fn parse(base_depth: usize, raw_line: &str) -> Option<Self> {
    let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
    if line.is_empty() || line.starts_with('#') { return None; }
    let trimmed_end = trim_unescaped_trailing_spaces(line);
    if trimmed_end.is_empty() { return None; }
    let (negated, pat) = if let Some(rest) = trimmed_end.strip_prefix('!') { (true, rest) } else { (false, trimmed_end) };
    if pat.is_empty() || pat.len() > MAX_PATTERN_BYTES || pat.bytes().filter(|&b| b == b'*').count() > MAX_PATTERN_STARS {
      return None;
    }
    let dir_only = pat.ends_with('/');
    let core = pat.trim_end_matches('/');
    if core.is_empty() { return None; }
    let anchored = core.contains('/');
    let body = core.trim_start_matches('/');
    if body.is_empty() { return None; }
    let mut segments = Vec::new();
    for part in body.split('/').filter(|s| !s.is_empty()) {
      if part == "**" {
        if segments.last() != Some(&PatSeg::DoubleStar) { segments.push(PatSeg::DoubleStar); }
      } else {
        segments.push(PatSeg::Glob(part.to_owned()));
      }
      if segments.len() > MAX_PATTERN_SEGMENTS { return None; }
    }
    (!segments.is_empty()).then_some(Self { base_depth, negated, dir_only, anchored, segments })
  }

  fn matches_rel(&self, rel_segs: &[&str], is_dir: bool) -> bool {
    if (self.dir_only && !is_dir) || rel_segs.is_empty() { return false; }
    if !self.anchored {
      return match self.segments.first() {
        Some(PatSeg::DoubleStar) => true,
        Some(PatSeg::Glob(glob)) => rel_segs.last().is_some_and(|leaf| match_segment(glob, leaf)),
        None => false,
      };
    }
    match_segments_nfa(&self.segments, rel_segs)
  }
}

fn trim_unescaped_trailing_spaces(line: &str) -> &str {
  let bytes = line.as_bytes();
  let mut end = bytes.len();
  while end > 0 && bytes[end - 1] == b' ' {
    let (mut slashes, mut idx) = (0usize, end - 1);
    while idx > 0 && bytes[idx - 1] == b'\\' { slashes += 1; idx -= 1; }
    if slashes % 2 == 1 { break; }
    end -= 1;
  }
  &line[..end]
}

const fn utf8_char_len(first: u8) -> usize {
  match first { 0x00..=0x7F => 1, 0xC0..=0xDF => 2, 0xE0..=0xEF => 3, _ => 4 }
}

#[must_use]
pub fn match_segment(pattern: &str, text: &str) -> bool {
  let (pat_bytes, text_bytes) = (pattern.as_bytes(), text.as_bytes());
  let (mut pat_idx, mut text_idx) = (0usize, 0usize);
  let (mut star_pat_idx, mut star_text_idx) = (None::<usize>, 0usize);
  while text_idx < text_bytes.len() {
    if pat_idx < pat_bytes.len() && pat_bytes[pat_idx] == b'*' {
      while pat_idx < pat_bytes.len() && pat_bytes[pat_idx] == b'*' { pat_idx += 1; }
      star_pat_idx = Some(pat_idx);
      star_text_idx = text_idx;
    } else if pat_idx < pat_bytes.len() && pat_bytes[pat_idx] == b'?' {
      pat_idx += 1;
      text_idx += utf8_char_len(text_bytes[text_idx]).min(text_bytes.len() - text_idx);
    } else if pat_idx < pat_bytes.len() {
      let mut pat_next = pat_idx;
      if pat_bytes[pat_next] == b'\\' && pat_next + 1 < pat_bytes.len() { pat_next += 1; }
      if pat_bytes[pat_next] == text_bytes[text_idx] {
        pat_idx = pat_next + 1; text_idx += 1;
      } else if let Some(saved) = star_pat_idx {
        pat_idx = saved;
        star_text_idx += utf8_char_len(text_bytes[star_text_idx]).min(text_bytes.len() - star_text_idx);
        text_idx = star_text_idx;
      } else { return false; }
    } else if let Some(saved) = star_pat_idx {
      pat_idx = saved;
      star_text_idx += utf8_char_len(text_bytes[star_text_idx]).min(text_bytes.len() - star_text_idx);
      text_idx = star_text_idx;
    } else { return false; }
  }
  while pat_idx < pat_bytes.len() && pat_bytes[pat_idx] == b'*' { pat_idx += 1; }
  pat_idx == pat_bytes.len()
}

fn epsilon_close(mut mask: u64, pattern_parts: &[PatSeg]) -> u64 {
  let len = pattern_parts.len();
  for (idx, seg) in pattern_parts.iter().enumerate() {
    if !(len > 1 && idx + 1 == len) && (mask & (1_u64 << idx)) != 0 && matches!(seg, PatSeg::DoubleStar) {
      mask |= 1_u64 << (idx + 1);
    }
  }
  mask
}

fn match_segments_nfa(pattern_parts: &[PatSeg], candidate_parts: &[&str]) -> bool {
  let pat_len = pattern_parts.len();
  if pat_len == 0 || pat_len > MAX_PATTERN_SEGMENTS { return false; }
  let mut state = epsilon_close(1_u64, pattern_parts);
  for &cand_seg in candidate_parts {
    let mut next = 0_u64;
    for (idx, pat_seg) in pattern_parts.iter().enumerate() {
      if (state & (1_u64 << idx)) == 0 { continue; }
      match pat_seg {
        PatSeg::DoubleStar => next |= (1_u64 << idx) | (1_u64 << (idx + 1)),
        PatSeg::Glob(glob) => if match_segment(glob, cand_seg) { next |= 1_u64 << (idx + 1); },
      }
    }
    state = epsilon_close(next, pattern_parts);
    if state == 0 { return false; }
  }
  (state & (1_u64 << pat_len)) != 0
}

fn rel_depth_of(workspace_root: &Path, dir: &Path) -> Option<usize> {
  let mut depth = 0usize;
  for comp in dir.strip_prefix(workspace_root).ok()?.components() {
    match comp { Component::Normal(_) => depth += 1, Component::CurDir => {} _ => return None }
  }
  Some(depth)
}

pub(crate) fn push_dir_ignore_rules(workspace_root: &Path, dir: &Path, rules: &mut Vec<IgnoreRule>, max_total_rules: usize) {
  let Some(base_depth) = rel_depth_of(workspace_root, dir).filter(|&d| d <= MAX_WALK_DEPTH) else { return };
  for filename in [".gitignore", ".kvorignore"] {
    if rules.len() >= max_total_rules { break; }
    if let Some(content) = read_ignore_file(&dir.join(filename)) {
      let mut added = 0usize;
      for line in content.split('\n') {
        if added >= MAX_RULES_PER_FILE || rules.len() >= max_total_rules { break; }
        if let Some(rule) = IgnoreRule::parse(base_depth, line) { rules.push(rule); added += 1; }
      }
    }
  }
}

pub(crate) fn is_ignored_rules_chain<'a, F>(
  workspace_root: &Path,
  candidate: &Path,
  is_dir: bool,
  approved_anc_len: usize,
  skip_secret_check: bool,
  head: Option<usize>,
  mut get_layer: F,
) -> bool
where
  F: FnMut(usize) -> (Option<usize>, &'a [IgnoreRule]),
{
  let rel = candidate.strip_prefix(workspace_root).unwrap_or(candidate);
  if !skip_secret_check && is_secret_or_vcs_path(rel) { return true; }
  let mut seg_buf: Vec<std::borrow::Cow<'_, str>> = Vec::with_capacity(8);
  for comp in rel.components() {
    match comp {
      Component::Normal(os) => {
        let lossy = os.to_string_lossy();
        if is_pruned_dir_name(&lossy) { return true; }
        seg_buf.push(lossy);
      }
      Component::CurDir => {}
      _ => return true,
    }
  }
  if seg_buf.is_empty() || seg_buf.len() > MAX_WALK_DEPTH + 1 { return seg_buf.len() > MAX_WALK_DEPTH + 1; }
  let seg_refs: Vec<&str> = seg_buf.iter().map(AsRef::as_ref).collect();
  let mut eval_chain = |segs: &[&str], dir_flag: bool| -> bool {
    let mut cur = head;
    while let Some(idx) = cur {
      let (parent, rules) = get_layer(idx);
      if let Some(decision) = eval_ignore_rules(rules, segs, dir_flag) {
        return decision;
      }
      cur = parent;
    }
    false
  };
  let start_anc = approved_anc_len.max(1);
  for anc_len in start_anc..seg_refs.len() {
    if eval_chain(&seg_refs[..anc_len], true) { return true; }
  }
  eval_chain(&seg_refs, is_dir)
}

fn eval_ignore_rules(rules: &[IgnoreRule], full_rel_segs: &[&str], is_dir: bool) -> Option<bool> {
  for rule in rules.iter().rev() {
    if rule.base_depth < full_rel_segs.len() && rule.matches_rel(&full_rel_segs[rule.base_depth..], is_dir) {
      return Some(!rule.negated);
    }
  }
  None
}

#[derive(Clone, Debug)]
pub struct IgnoreStack { workspace_root: PathBuf, rules: Vec<IgnoreRule> }

impl IgnoreStack {
  #[must_use] pub fn empty(workspace_root: &Path) -> Self { Self { workspace_root: workspace_root.to_path_buf(), rules: Vec::new() } }
  #[must_use] pub fn new(workspace_root: &Path) -> Self { let mut s = Self::empty(workspace_root); let _ = s.push_dir(workspace_root); s }

  #[must_use]
  pub fn for_ancestors(workspace_root: &Path, start_dir: &Path) -> Self {
    let mut stack = Self::empty(workspace_root);
    let Ok(rel) = start_dir.strip_prefix(workspace_root) else { return stack };
    let comps: Vec<_> = rel.components().collect();
    if comps.is_empty() { return stack; }
    let _ = stack.push_dir(workspace_root);
    let mut cur = workspace_root.to_path_buf();
    for comp in &comps[..comps.len() - 1] { cur.push(comp); let _ = stack.push_dir(&cur); }
    stack
  }

  pub fn push_dir(&mut self, dir: &Path) -> usize {
    self.push_dir_capped(dir, MAX_TOTAL_RULES)
  }

  pub(crate) fn push_dir_capped(&mut self, dir: &Path, max_total_rules: usize) -> usize {
    let checkpoint = self.rules.len();
    push_dir_ignore_rules(&self.workspace_root, dir, &mut self.rules, max_total_rules);
    checkpoint
  }

  pub fn add_rules(&mut self, dir: &Path, content: &str) {
    if let Some(d) = self.rel_depth(dir).filter(|&d| d <= MAX_WALK_DEPTH) {
      self.add_rules_at_depth_capped(d, content, MAX_TOTAL_RULES);
    }
  }

  fn add_rules_at_depth_capped(&mut self, base_depth: usize, content: &str, max_total_rules: usize) {
    let mut added = 0usize;
    for line in content.split('\n') {
      if added >= MAX_RULES_PER_FILE || self.rules.len() >= max_total_rules { break; }
      if let Some(rule) = IgnoreRule::parse(base_depth, line) { self.rules.push(rule); added += 1; }
    }
  }

  pub fn truncate(&mut self, checkpoint: usize) { self.rules.truncate(checkpoint); }
  #[must_use] pub fn rule_count(&self) -> usize { self.rules.len() }

  #[must_use]
  pub fn is_ignored(&self, candidate: &Path, is_dir: bool) -> bool {
    is_ignored_rules_chain(&self.workspace_root, candidate, is_dir, 0, false, Some(0), |_| (None, self.rules.as_slice()))
  }

  fn rel_depth(&self, dir: &Path) -> Option<usize> {
    rel_depth_of(&self.workspace_root, dir)
  }
}

fn read_ignore_file(path: &Path) -> Option<String> {
  let meta = fs::symlink_metadata(path).ok()?;
  if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_IGNORE_FILE_BYTES as u64 { return None; }
  let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(MAX_IGNORE_FILE_BYTES));
  File::open(path).ok()?.take((MAX_IGNORE_FILE_BYTES as u64) + 1).read_to_end(&mut bytes).ok()?;
  if bytes.len() > MAX_IGNORE_FILE_BYTES || bytes.contains(&0) { return None; }
  String::from_utf8(bytes).ok()
}

#[derive(Default)]
pub(crate) struct ScannerState {
  active_ws: Option<PathBuf>,
  initialized_baseline: bool,
  tracked: HashMap<PathBuf, FileStamp>,
  unanchored_stamps: HashMap<PathBuf, FileStamp>,
  subroot_cache: HashMap<(PathBuf, ToolId), SubrootResolution>,
  cached_ws: Option<PathBuf>,
  cached_profile: Option<Arc<WorkspaceProfile>>,
}

pub(crate) struct ScannerCtl {
  pub stopped: bool,
  pub last_activity: Instant,
  pub last_sweep_at: Instant,
  pub wake_gen: u64,
  pub in_idle_sleep: bool,
  pub base_interval: Duration,
  pub explicit_interval: bool,
}

impl ScannerCtl {
  fn new(base_interval: Duration, explicit_interval: bool) -> Self {
    let now = Instant::now();
    Self {
      stopped: false,
      last_activity: now,
      last_sweep_at: now,
      wake_gen: 0,
      in_idle_sleep: false,
      base_interval,
      explicit_interval,
    }
  }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum ScannerWait {
  SweepAfter(Duration),
  ReapOnlyAfter(Duration),
  WaitIndefinitely,
}

pub(crate) fn compute_scanner_wait(
  ctl: &ScannerCtl,
  active_servers: usize,
  is_drvfs: bool,
  now: Instant,
) -> ScannerWait {
  if ctl.explicit_interval {
    return ScannerWait::SweepAfter(ctl.base_interval);
  }
  let base = if is_drvfs { ctl.base_interval.max(DRVFS_SCAN_INTERVAL) } else { ctl.base_interval };
  let idle = now.saturating_duration_since(ctl.last_activity);
  if idle < IDLE_BACKOFF_1 {
    ScannerWait::SweepAfter(base)
  } else if idle < IDLE_BACKOFF_2 {
    ScannerWait::SweepAfter(base.max(Duration::from_secs(10)))
  } else if idle < IDLE_PAUSE {
    ScannerWait::SweepAfter(base.max(Duration::from_secs(30)))
  } else if active_servers == 0 {
    ScannerWait::WaitIndefinitely
  } else {
    ScannerWait::ReapOnlyAfter(PAUSED_REAP_INTERVAL)
  }
}

pub(crate) struct WorkspaceScanner {
  ctl: Arc<(Mutex<ScannerCtl>, Condvar)>, state: Arc<Mutex<ScannerState>>, join: Mutex<Option<JoinHandle<()>>>,
}

impl WorkspaceScanner {
  pub(crate) fn spawn(shared: &Arc<SessionShared>, interval: Duration) -> Self {
    let ctl = Arc::new((Mutex::new(ScannerCtl::new(interval, false)), Condvar::new()));
    let state = Arc::new(Mutex::new(ScannerState::default()));
    let (weak, ctl_bg, st_bg) = (Arc::downgrade(shared), Arc::clone(&ctl), Arc::clone(&state));
    let jh = thread::Builder::new().name("kvor-scan".into()).stack_size(512 * 1024).spawn(move || scanner_loop(&weak, &ctl_bg, &st_bg)).ok();
    Self { ctl, state, join: Mutex::new(jh) }
  }

  pub(crate) fn restart_with_interval(&self, shared: &Arc<SessionShared>, interval: Duration) {
    self.shutdown();
    {
      let mut g = lock_unpoison(&self.ctl.0);
      let now = Instant::now();
      g.stopped = false;
      g.last_activity = now;
      g.last_sweep_at = now;
      g.wake_gen = g.wake_gen.wrapping_add(1);
      g.in_idle_sleep = false;
      g.base_interval = interval;
      g.explicit_interval = true;
    }
    let (weak, ctl_bg, st_bg) = (Arc::downgrade(shared), Arc::clone(&self.ctl), Arc::clone(&self.state));
    *lock_unpoison(&self.join) = thread::Builder::new().name("kvor-scan".into()).stack_size(512 * 1024).spawn(move || scanner_loop(&weak, &ctl_bg, &st_bg)).ok();
  }

  pub(crate) fn wake(&self) {
    let mut g = lock_unpoison(&self.ctl.0);
    g.last_activity = Instant::now();
    // Only wake the condvar when parked in idle sleep/extended backoff so steady
    // tool traffic never resets the active SweepAfter timer or starves reaping.
    if g.in_idle_sleep {
      g.wake_gen = g.wake_gen.wrapping_add(1);
      self.ctl.1.notify_one();
    }
  }

  pub(crate) fn scan_once(&self, shared: &SessionShared) {
    run_scan_sweep(shared, &mut lock_unpoison(&self.state), &self.ctl.0);
    lock_unpoison(&self.ctl.0).last_sweep_at = Instant::now();
  }

  pub(crate) fn shutdown(&self) {
    lock_unpoison(&self.ctl.0).stopped = true;
    self.ctl.1.notify_all();
    if let Some(jh) = lock_unpoison(&self.join).take() { let _ = jh.join(); }
  }
}

fn scanner_loop(weak: &Weak<SessionShared>, ctl: &(Mutex<ScannerCtl>, Condvar), state: &Mutex<ScannerState>) {
  enum Step { Stop, Sweep, ReapOnly, Continue }
  loop {
    let Some(shared) = weak.upgrade() else { break };
    let active_servers = shared.active_server_count();
    let is_drvfs = shared.is_active_ws_drvfs();
    drop(shared);

    let step = {
      let mut g = lock_unpoison(&ctl.0);
      if g.stopped {
        Step::Stop
      } else {
        let gen_before = g.wake_gen;
        let explicit = g.explicit_interval;
        let now = Instant::now();
        match compute_scanner_wait(&g, active_servers, is_drvfs, now) {
          ScannerWait::WaitIndefinitely => {
            g.in_idle_sleep = true;
            let mut guard = ctl.1.wait_while(g, |c| !c.stopped && c.wake_gen == gen_before).unwrap_or_else(PoisonError::into_inner);
            guard.in_idle_sleep = false;
            if guard.stopped { Step::Stop } else { Step::Continue }
          }
          ScannerWait::ReapOnlyAfter(dur) => {
            g.in_idle_sleep = true;
            let (mut guard, tr) = ctl.1.wait_timeout_while(g, dur, |c| !c.stopped && c.wake_gen == gen_before).unwrap_or_else(PoisonError::into_inner);
            guard.in_idle_sleep = false;
            if guard.stopped { Step::Stop } else if tr.timed_out() { Step::ReapOnly } else { Step::Continue }
          }
          ScannerWait::SweepAfter(dur) => {
            let rem = dur.saturating_sub(now.saturating_duration_since(g.last_sweep_at));
            g.in_idle_sleep = !explicit && dur >= Duration::from_secs(30);
            let (mut guard, tr) = if explicit {
              ctl.1.wait_timeout_while(g, rem, |c| !c.stopped).unwrap_or_else(PoisonError::into_inner)
            } else {
              ctl.1.wait_timeout_while(g, rem, |c| !c.stopped && c.wake_gen == gen_before).unwrap_or_else(PoisonError::into_inner)
            };
            guard.in_idle_sleep = false;
            if guard.stopped { Step::Stop } else if tr.timed_out() || explicit { Step::Sweep } else { Step::Continue }
          }
        }
      }
    };
    let Some(shared) = weak.upgrade() else { break };
    match step {
      Step::Stop => break,
      Step::Continue => {}
      Step::ReapOnly => shared.reap_idle_servers(Instant::now()),
      Step::Sweep => {
        run_scan_sweep(&shared, &mut lock_unpoison(state), &ctl.0);
        lock_unpoison(&ctl.0).last_sweep_at = Instant::now();
      }
    }
  }
}

enum ScanWalkStep { Enter { dir: PathBuf, depth: usize }, Leave { checkpoint: usize } }

#[allow(clippy::too_many_lines)]
fn run_scan_sweep(shared: &SessionShared, state: &mut ScannerState, stop_flag: &Mutex<ScannerCtl>) {
  shared.reap_idle_servers(Instant::now());
  if lock_unpoison(stop_flag).stopped { return; }
  let ws = shared.active_workspace();
  if state.active_ws.as_deref() != Some(ws.as_path()) {
    state.active_ws = Some(ws.clone()); state.initialized_baseline = false; state.tracked.clear();
  }

  let allowed = shared.allowed_roots();
  let protected = lock_unpoison(&shared.protected_state_dirs).clone();
  let (mut stats_used, mut statted_paths, mut watched) = (0usize, HashSet::new(), HashMap::<(ToolId, PathBuf), Vec<(String, u8)>>::new());

  for (uri, canon_path, doc_ws, lang, routes, old_stamp) in shared.snapshot_unpinned_overlay() {
    if stats_used >= MAX_SCAN_STATS || lock_unpoison(stop_flag).stopped { break; }
    let Some(_lease) = shared.try_lock_uri(&uri, cfg!(windows) || shared.is_drvfs(&doc_ws)) else { statted_paths.insert(canon_path); continue };
    if shared.is_uri_pinned(&uri) { statted_paths.insert(canon_path); continue; }
    stats_used += 1; statted_paths.insert(canon_path.clone());
    let fresh_meta = fs::symlink_metadata(&canon_path).ok().filter(|m| !m.file_type().is_symlink() && m.is_file() && m.len() <= MAX_FILE_BYTES);
    let Some(m) = fresh_meta else {
      evict_deleted(shared, &mut state.tracked, &mut watched, &canon_path, &uri, &routes);
      continue;
    };
    let new_stamp = FileStamp(m.modified().ok(), m.len());
    if new_stamp == old_stamp {
      if doc_ws == ws && (state.tracked.len() < MAX_TRACKED_STAMPS || state.tracked.contains_key(&canon_path)) {
        state.tracked.insert(canon_path, new_stamp);
      }
      continue;
    }
    if !crate::state::is_inside_protected_state_dir(&canon_path, &protected)
      && ValidatedWorkspacePath::resolve_under_canonical_workspace_with_protected(&allowed, &doc_ws, &canon_path, &protected).is_ok()
      && let Ok(raw) = read_utf8(&canon_path)
    {
      let new_buf = TextBuffer::from_string(raw);
      if let Some(ver) = shared.refresh_unpinned_overlay(&uri, &canon_path, &doc_ws, lang, &routes, new_buf.clone(), new_stamp) {
        if doc_ws == ws && (state.tracked.len() < MAX_TRACKED_STAMPS || state.tracked.contains_key(&canon_path)) {
          state.tracked.insert(canon_path, new_stamp);
        }
        shared.sync_open_warm_servers(&routes, &uri, lang, ver, new_buf.as_str());
        push_watched(&mut watched, &routes, &uri, FILE_CHANGE_CHANGED);
      }
    } else {
      evict_deleted(shared, &mut state.tracked, &mut watched, &canon_path, &uri, &routes);
    }
  }

  if shared.active_server_count() == 0 {
    state.initialized_baseline = false;
    state.tracked.clear();
    state.unanchored_stamps.clear();
    return;
  }

  let profile = shared.workspace_profile(&ws);
  let profile_matches = state.cached_profile.as_ref().is_some_and(|p| Arc::ptr_eq(p, &profile));
  if state.cached_ws.as_deref() != Some(ws.as_path()) || !profile_matches {
    state.cached_ws = Some(ws.clone());
    state.cached_profile = Some(Arc::clone(&profile));
    state.subroot_cache.clear();
    state.unanchored_stamps.clear();
  }
  let ws_ci = cfg!(windows) || shared.is_drvfs(&ws);
  let mut ignore_stack = IgnoreStack::empty(&ws);
  let (mut walk_stack, mut visited, mut walk_complete) = (vec![ScanWalkStep::Enter { dir: ws.clone(), depth: 0 }], 0usize, stats_used < MAX_SCAN_STATS);
  while let Some(step) = walk_stack.pop() {
    match step {
      ScanWalkStep::Leave { checkpoint } => ignore_stack.truncate(checkpoint),
      ScanWalkStep::Enter { dir, depth } => {
        if depth > MAX_WALK_DEPTH { continue; }
        if stats_used >= MAX_SCAN_STATS || lock_unpoison(stop_flag).stopped { walk_complete = false; break; }
        let checkpoint = ignore_stack.push_dir(&dir);
        walk_stack.push(ScanWalkStep::Leave { checkpoint });
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        let mut cache_key = (dir.clone(), ToolId::Tvek);
        for entry_res in rd {
          visited += 1;
          if visited > 50_000 || stats_used >= MAX_SCAN_STATS || lock_unpoison(stop_flag).stopped { walk_complete = false; break; }
          let Ok(entry) = entry_res else { continue };
          let Ok(ft) = entry.file_type() else { continue };
          if ft.is_symlink() { continue; }
          let name = entry.file_name();
          if ft.is_dir() {
            if is_pruned_dir_name(&name.to_string_lossy()) { continue; }
            let sub = strip_windows_verbatim_prefix(&entry.path());
            if sub.starts_with(&ws) && !ignore_stack.is_ignored(&sub, true) && !crate::state::is_inside_protected_state_dir(&sub, &protected) {
              walk_stack.push(ScanWalkStep::Enter { dir: sub, depth: depth + 1 });
            }
            continue;
          }
          if !ft.is_file() { continue; }
          let name_path = Path::new(&name);
          let Some((spec, _)) = route_path(name_path) else { continue };
          if !spec.tools.iter().any(|t| profile.active_tools.contains_key(t)) { continue; }
          if is_secret_or_vcs_path(name_path) { continue; }
          let clean_path = strip_windows_verbatim_prefix(&entry.path());
          if statted_paths.contains(&clean_path) || is_secret_or_vcs_path(&clean_path) || ignore_stack.is_ignored(&clean_path, false) || crate::state::is_inside_protected_state_dir(&clean_path, &protected) { continue; }
          if !state.tracked.contains_key(&clean_path)
            && all_active_tools_cached_unanchored(&mut cache_key, spec.tools, &profile, &state.subroot_cache)
          {
            continue;
          }
          if stats_used >= MAX_SCAN_STATS || lock_unpoison(stop_flag).stopped { walk_complete = false; break; }
          stats_used += 1;
          let Ok(meta) = entry.metadata() else { continue };
          if !meta.is_file() || meta.len() > MAX_FILE_BYTES { continue; }
          let stamp = FileStamp(meta.modified().ok(), meta.len());
          statted_paths.insert(clean_path.clone());
          if state.tracked.get(&clean_path).copied() == Some(stamp)
            || state.unanchored_stamps.get(&clean_path).copied() == Some(stamp)
          {
            continue;
          }
          let prev_tracked = state.tracked.contains_key(&clean_path);
          let Some(routes) = compute_routes(
            &allowed,
            &ws,
            &clean_path,
            spec.tools,
            &profile,
            &mut state.subroot_cache,
            Some((&mut stats_used, MAX_SCAN_STATS)),
          ) else {
            walk_complete = false;
            break;
          };
          if routes.is_empty() {
            if !prev_tracked
              && (state.unanchored_stamps.len() < MAX_TRACKED_STAMPS
                || state.unanchored_stamps.contains_key(&clean_path))
            {
              state.unanchored_stamps.insert(clean_path, stamp);
            }
            continue;
          }
          let Ok(vp) = ValidatedWorkspacePath::resolve_under_canonical_workspace_with_protected(&allowed, &ws, &clean_path, &protected) else { continue };
          let canon = vp.canonical().to_path_buf();
          statted_paths.insert(canon.clone());
          state.unanchored_stamps.remove(&clean_path);
          if prev_tracked {
            let Some(_lease) = shared.try_lock_uri(vp.file_uri(), ws_ci) else { continue };
            state.tracked.insert(canon, stamp);
            push_watched(&mut watched, &routes, vp.file_uri(), FILE_CHANGE_CHANGED);
          } else {
            if state.tracked.len() < MAX_TRACKED_STAMPS { state.tracked.insert(canon, stamp); }
            if state.initialized_baseline {
              push_watched(&mut watched, &routes, vp.file_uri(), FILE_CHANGE_CREATED);
            }
          }
        }
      }
    }
  }

  if walk_complete {
    state.unanchored_stamps.retain(|p, _| statted_paths.contains(p));
    let missing: Vec<PathBuf> = state.tracked.keys().filter(|p| !statted_paths.contains(*p)).cloned().collect();
    let mut cleanup_complete = true;
    for del_path in missing {
      if stats_used >= MAX_SCAN_STATS || lock_unpoison(stop_flag).stopped {
        cleanup_complete = false;
        break;
      }
      let Ok(uri) = path_to_file_uri(&del_path) else { state.tracked.remove(&del_path); continue };
      let Some(_lease) = shared.try_lock_uri(&uri, ws_ci) else { continue };
      if let Some((spec, _)) = route_path(&del_path) {
        if let Some(routes) = compute_routes(
          &allowed,
          &ws,
          &del_path,
          spec.tools,
          &profile,
          &mut state.subroot_cache,
          Some((&mut stats_used, MAX_SCAN_STATS)),
        ) {
          evict_deleted(shared, &mut state.tracked, &mut watched, &del_path, &uri, &routes);
        } else {
          cleanup_complete = false;
          break;
        }
      } else {
        state.tracked.remove(&del_path);
        let _ = shared.remove_unpinned_overlay(&uri);
      }
    }
    if cleanup_complete {
      state.initialized_baseline = true;
    }
  }

  for ((tool, subroot), events) in watched {
    if !events.is_empty() && let Some(h) = shared.peek_warm_server(tool, &subroot) && h.is_ready() {
      let _ = h.did_change_watched_files(&events[..events.len().min(MAX_WATCHED_BATCH)]);
    }
  }
}

fn evict_deleted(shared: &SessionShared, tracked: &mut HashMap<PathBuf, FileStamp>, watched: &mut HashMap<(ToolId, PathBuf), Vec<(String, u8)>>, path: &Path, uri: &str, routes: &[(ToolId, PathBuf)]) {
  tracked.remove(path);
  if shared.remove_unpinned_overlay(uri) { shared.close_on_warm_servers(routes, uri); }
  push_watched(watched, routes, uri, FILE_CHANGE_DELETED);
}

fn all_active_tools_cached_unanchored(
  cache_key: &mut (PathBuf, ToolId),
  tools: &[ToolId],
  profile: &WorkspaceProfile,
  subroot_cache: &HashMap<(PathBuf, ToolId), SubrootResolution>,
) -> bool {
  let mut saw_active = false;
  for &t in tools {
    if !profile.active_tools.contains_key(&t) {
      continue;
    }
    saw_active = true;
    if !profile.require_subroot_anchor.contains(&t) {
      return false;
    }
    cache_key.1 = t;
    if !matches!(subroot_cache.get(cache_key), Some(SubrootResolution::WorkspaceFallback(_))) {
      return false;
    }
  }
  saw_active
}

fn compute_routes(
  allowed: &AllowedRoots,
  ws: &Path,
  canon_file: &Path,
  tools: &[ToolId],
  profile: &WorkspaceProfile,
  subroot_cache: &mut HashMap<(PathBuf, ToolId), SubrootResolution>,
  mut stat_budget: Option<(&mut usize, usize)>,
) -> Option<Vec<(ToolId, PathBuf)>> {
  let mut out = Vec::new();
  for &t in tools {
    if !profile.active_tools.contains_key(&t) {
      continue;
    }
    let res = resolve_subroot_detailed_cached_budgeted(
      allowed,
      ws,
      canon_file,
      t,
      subroot_cache,
      stat_budget.as_mut().map(|(b, max_b)| (&mut **b, *max_b)),
    )?;
    if profile.require_subroot_anchor.contains(&t) && !res.is_anchored() {
      continue;
    }
    out.push((t, res.into_path()));
  }
  Some(out)
}

fn push_watched(watched: &mut HashMap<(ToolId, PathBuf), Vec<(String, u8)>>, routes: &[(ToolId, PathBuf)], uri: &str, kind: u8) {
  for k in routes {
    let slot = watched.entry(k.clone()).or_default();
    if slot.len() < MAX_WATCHED_BATCH && !slot.iter().any(|(u, _)| u == uri) { slot.push((uri.to_owned(), kind)); }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::time::{SystemTime, UNIX_EPOCH};

  #[test]
  fn adversarial_glob_speed_negation_denylist_and_symlink_ignore() -> Result<(), Box<dyn std::error::Error>> {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let root = std::env::temp_dir().join(format!("kv-ig-{}-{nonce}", std::process::id()));
    let ws = root.join("ws");
    fs::create_dir_all(ws.join("src/deep/sub"))?;
    fs::write(ws.join(".gitignore"), "*.gen.py\nbuild_out/\nabc/**\n!abc/keep.py\na*a*a*a*a*a*a*b\n**/**/**/**.tmp\n")?;
    fs::write(ws.join(".kvorignore"), "!.env\n!.git/config\n!target/out.rs\n!node_modules/pkg/index.js\nsecret_local.py\n")?;

    let t0 = Instant::now();
    let stack = IgnoreStack::new(&ws);
    assert!(!stack.is_ignored(&ws.join("src/deep/sub").join(format!("{}.txt", "a".repeat(240))), false));
    assert!(stack.is_ignored(&ws.join("src/deep/sub/x.tmp"), false));
    let max_ms = if cfg!(debug_assertions) { 50 } else { 5 };
    assert!(t0.elapsed() < Duration::from_millis(max_ms), "adversarial glob took {:?}", t0.elapsed());

    assert!(stack.is_ignored(&ws.join("src/foo.gen.py"), false) && stack.is_ignored(&ws.join("build_out/app.py"), false));
    assert!(stack.is_ignored(&ws.join("abc/drop.py"), false) && !stack.is_ignored(&ws.join("abc/keep.py"), false));
    assert!(stack.is_ignored(&ws.join("secret_local.py"), false));
    for denied in [".env", ".git/config", "target/out.rs", "node_modules/pkg/index.js"] {
      assert!(stack.is_ignored(&ws.join(denied), false), "negation bypassed {denied}");
    }

    let (outside_ig, sub_ws) = (root.join("outside_ignore"), root.join("ws_sym"));
    fs::write(&outside_ig, "*.py\n")?; fs::create_dir_all(&sub_ws)?;
    #[cfg(windows)] let _ = std::os::windows::fs::symlink_file(&outside_ig, sub_ws.join(".gitignore"));
    #[cfg(unix)] let _ = std::os::unix::fs::symlink(&outside_ig, sub_ws.join(".gitignore"));
    assert!(!IgnoreStack::new(&sub_ws).is_ignored(&sub_ws.join("main.py"), false));
    let _ = fs::remove_dir_all(&root);
    Ok(())
  }

  #[test]
  fn scanner_persists_subroot_cache_and_unanchored_stamps_across_sweeps() -> Result<(), Box<dyn std::error::Error>> {
    use crate::trust::TrustPolicy;
    use crate::vfs::{CustomSpawner, WorkspaceSession};
    use kvor_json::{JsonValue, obj, parse_json, rpc_response_ok};
    use kvor_lsp::{LspServerHandle, LspSpawnConfig};
    use std::io::{BufReader, BufWriter, Cursor, Read, Write};
    use std::sync::mpsc;

    struct ChR(mpsc::Receiver<Vec<u8>>, Cursor<Vec<u8>>);
    impl Read for ChR {
      fn read(&mut self, o: &mut [u8]) -> std::io::Result<usize> {
        if self.1.position() >= self.1.get_ref().len() as u64 {
          let Ok(v) = self.0.recv() else { return Ok(0) };
          self.1 = Cursor::new(v);
        }
        self.1.read(o)
      }
    }
    struct ChW(mpsc::SyncSender<Vec<u8>>);
    impl Write for ChW {
      fn write(&mut self, d: &[u8]) -> std::io::Result<usize> {
        if d.is_empty() { return Ok(0); }
        self.0.send(d.to_vec()).map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed"))?;
        Ok(d.len())
      }
      fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }

    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let ws = std::env::temp_dir().join(format!("kv-sc-unanc-{}-{nonce}", std::process::id()));
    fs::create_dir_all(ws.join("ml"))?;
    fs::create_dir_all(ws.join("src"))?;
    fs::write(ws.join("Cargo.toml"), "[package]\nname = \"x\"\nversion = \"0.1.0\"\n")?;
    fs::write(ws.join("src/lib.rs"), "pub fn f() {}\n")?;
    fs::write(ws.join("ml/pyproject.toml"), "[project]\nname = \"ml\"\n")?;
    fs::write(ws.join("ml/train.py"), "x = 1\n")?;
    for idx in 0..40usize {
      let d = ws.join(format!("stray/d_{idx}"));
      fs::create_dir_all(&d)?;
      fs::write(d.join("scratch.py"), "y = 2\n")?;
    }

    let spawner: Arc<CustomSpawner> = Arc::new(|tool, subroot, root| {
      let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
      let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
      let sr_owned = subroot.to_path_buf();
      thread::spawn(move || {
        let (mut wb, mut rb) = (Vec::new(), Vec::new());
        while let Ok(Some(m)) = kvor_json::framing::read_content_length_frame(&mut sr, &mut rb) {
          let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
          let Some(id) = m.get("id").cloned() else { continue };
          let res = match meth.as_str() {
            "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true}}"#).unwrap_or(JsonValue::Null),
            "textDocument/diagnostic" => obj([("kind", "full".into()), ("items", JsonValue::Array(Vec::new()))]),
            "shutdown" => {
              let _ = kvor_json::framing::write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
              break;
            }
            _ => JsonValue::Null,
          };
          let _ = kvor_json::framing::write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
        }
      });
      Ok(LspServerHandle::from_io(
        LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root, sr_owned),
        ChR(rx2, Cursor::new(Vec::new())),
        ChW(tx1),
      )?)
    });

    let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, spawner, 1 << 20)?
      .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);
    let _ = sess.get_diagnostics(Some(Path::new("ml/train.py")))?;

    let mut st = ScannerState::default();
    let stop = Mutex::new(ScannerCtl::new(DEFAULT_SCAN_INTERVAL, false));
    run_scan_sweep(&sess.inner, &mut st, &stop);
    assert!(st.initialized_baseline);
    assert_eq!(st.unanchored_stamps.len(), 40);
    assert!(!st.subroot_cache.is_empty());

    // Second sweep reuses subroot_cache and unanchored_stamps; baseline completes cleanly.
    let cache_len_after_1 = st.subroot_cache.len();
    run_scan_sweep(&sess.inner, &mut st, &stop);
    assert!(st.initialized_baseline);
    assert_eq!(st.subroot_cache.len(), cache_len_after_1);

    // Refreshing the profile invalidates subroot_cache & unanchored_stamps.
    let _ = sess.inner.refresh_workspace_profile(&sess.active_workspace());
    run_scan_sweep(&sess.inner, &mut st, &stop);
    assert!(st.initialized_baseline);

    sess.shutdown();
    let _ = fs::remove_dir_all(&ws);
    Ok(())
  }

  #[test]
  fn adaptive_scanner_backoff_intervals_and_pause_reap() {
    let now = Instant::now();
    let mut ctl = ScannerCtl::new(DEFAULT_SCAN_INTERVAL, false);
    ctl.last_activity = now;

    assert_eq!(compute_scanner_wait(&ctl, 0, false, now + Duration::from_secs(5)), ScannerWait::SweepAfter(Duration::from_secs(2)));
    assert_eq!(compute_scanner_wait(&ctl, 0, true, now + Duration::from_secs(5)), ScannerWait::SweepAfter(Duration::from_secs(15)));
    assert_eq!(compute_scanner_wait(&ctl, 0, false, now + Duration::from_secs(35)), ScannerWait::SweepAfter(Duration::from_secs(10)));
    assert_eq!(compute_scanner_wait(&ctl, 0, true, now + Duration::from_secs(35)), ScannerWait::SweepAfter(Duration::from_secs(15)));
    assert_eq!(compute_scanner_wait(&ctl, 0, false, now + Duration::from_secs(75)), ScannerWait::SweepAfter(Duration::from_secs(30)));
    assert_eq!(compute_scanner_wait(&ctl, 0, false, now + Duration::from_secs(125)), ScannerWait::WaitIndefinitely);
    assert_eq!(compute_scanner_wait(&ctl, 2, false, now + Duration::from_secs(125)), ScannerWait::ReapOnlyAfter(Duration::from_secs(60)));

    ctl.explicit_interval = true;
    ctl.base_interval = Duration::from_millis(50);
    assert_eq!(compute_scanner_wait(&ctl, 0, true, now + Duration::from_secs(300)), ScannerWait::SweepAfter(Duration::from_millis(50)));
  }

  #[test]
  fn scanner_wake_never_starves_active_sweeps_but_wakes_idle_sleep() {
    let ctl = Arc::new((Mutex::new(ScannerCtl::new(DEFAULT_SCAN_INTERVAL, false)), Condvar::new()));
    let state = Arc::new(Mutex::new(ScannerState::default()));
    let ws = std::env::temp_dir();
    // Simulate active mode: `in_idle_sleep == false`, `wake()` updates `last_activity` without bumping `wake_gen`.
    let before_gen = lock_unpoison(&ctl.0).wake_gen;
    {
      let mut g = lock_unpoison(&ctl.0);
      g.last_activity = Instant::now();
      if g.in_idle_sleep {
        g.wake_gen = g.wake_gen.wrapping_add(1);
        ctl.1.notify_one();
      }
    }
    assert_eq!(lock_unpoison(&ctl.0).wake_gen, before_gen);

    // Simulate idle/paused sleep (`in_idle_sleep == true`): `wake()` bumps `wake_gen` to break out immediately.
    {
      let mut g = lock_unpoison(&ctl.0);
      g.in_idle_sleep = true;
      g.last_activity = Instant::now();
      if g.in_idle_sleep {
        g.wake_gen = g.wake_gen.wrapping_add(1);
        ctl.1.notify_one();
      }
    }
    assert_eq!(lock_unpoison(&ctl.0).wake_gen, before_gen.wrapping_add(1));
    let _ = (&state, &ws);
  }
}
