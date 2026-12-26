use crate::check::KvorError;
use crate::path::{
  AllowedRoots, has_reserved_device_name, is_secret_or_vcs_path_allowing_kvor_state, lex_norm,
  strip_windows_verbatim_prefix, validate_raw_path_with_roots,
};
#[cfg(any(not(unix), test))]
use crate::path::strip_windows_verbatim_prefix_str;
use kvor_json::{JsonValue, obj, parse_json_bytes, write_json};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const STATS_SCHEMA_VERSION: u32 = 1;
pub const MAX_STATS_FILE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_SHARD_FILES: usize = 128;
pub const MAX_HISTORY_WORKSPACES: usize = 256;
pub const MAX_BUCKETS_PER_WORKSPACE: usize = 128;
pub const FLUSH_INTERVAL: Duration = Duration::from_secs(2);
const MAX_READ_DIR_ENTRIES: usize = 4096;

const TOOLS: [&str; 9] = [
  "set_workspace",
  "get_diagnostics",
  "apply_safe_fixes",
  "inspect_symbol",
  "validate_edit",
  "file_outline",
  "find_symbol",
  "explore_graph",
  "invalid_call",
];
pub const LSPS: [&str; 13] = [
  "-",
  "tvek",
  "svol",
  "ruff",
  "ty",
  "rust-analyzer",
  "gopls",
  "biome",
  "taplo",
  "typescript-language-server",
  "svelteserver",
  "astro-ls",
  "multi",
];
pub const LANGS: [&str; 16] = [
  "-",
  "json",
  "jsonc",
  "xml",
  "python",
  "rust",
  "go",
  "typescript",
  "typescriptreact",
  "javascript",
  "javascriptreact",
  "css",
  "toml",
  "svelte",
  "astro",
  "multi",
];
const ROW_KEYS: [&str; 10] = [
  "calls",
  "errors",
  "vfs_cache_hits",
  "vfs_cache_misses",
  "total_latency_us",
  "max_latency_us",
  "wire_bytes_in",
  "wire_bytes_out",
  "tokens_used",
  "tokens_saved",
];
static SEQ: AtomicU64 = AtomicU64::new(1);

pub type StatsError = io::Error;
pub type BucketKey = (&'static str, &'static str, &'static str);
pub use self::estimate_tokens_bytes as estimate_tokens;

fn io_err(msg: &'static str) -> StatsError {
  io::Error::other(msg)
}
fn lock_guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
fn json_u64(val: u64) -> JsonValue {
  JsonValue::from(val.min(9_007_199_254_740_992))
}
fn json_array(iter: impl Iterator<Item = JsonValue>) -> JsonValue {
  JsonValue::Array(iter.collect())
}
fn pick_closed(raw: &str, allowed: &[&'static str]) -> Option<&'static str> {
  allowed.iter().copied().find(|&candidate| candidate == raw)
}
fn is_leaf_byte(byte: u8) -> bool {
  byte.is_ascii_alphanumeric() || b"._-".contains(&byte)
}
fn is_hex16(raw: &str) -> bool {
  raw.len() == 16 && raw.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}
fn ratio_pct(num: u64, den: u64) -> f64 {
  if den == 0 {
    0.0
  } else {
    let scaled = ((u128::from(num) * 10_000 + u128::from(den) / 2) / u128::from(den)).min(10_000);
    f64::from(u32::try_from(scaled).unwrap_or(10_000)) / 100.0
  }
}

#[must_use]
pub fn estimate_tokens_bytes(bytes: &[u8]) -> u64 {
  let (mut tokens, mut run_len) = (0_u64, 0_u8);
  for &byte in bytes {
    match byte {
      b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' => {
        if run_len == 0 || run_len == 5 {
          tokens = tokens.saturating_add(1);
          run_len = 1;
        } else {
          run_len += 1;
        }
      }
      b' ' | b'\t' | b'\r' | b'\n' => run_len = 0,
      0..=0x7F => {
        run_len = 0;
        tokens = tokens.saturating_add(1);
      }
      _ => {
        run_len = 0;
        if (byte & 0xC0) != 0x80 {
          tokens = tokens.saturating_add(1);
        }
      }
    }
  }
  tokens
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkspaceId {
  pub leaf: String,
  pub hash: String,
}

impl WorkspaceId {
  #[must_use]
  pub fn from_canonical_dir(canonical: &Path) -> Self {
    let clean = strip_windows_verbatim_prefix(canonical);
    let leaf: String = clean
      .file_name()
      .map(|name| name.to_string_lossy())
      .unwrap_or_default()
      .bytes()
      .take(32)
      .map(|byte| if is_leaf_byte(byte) { char::from(byte) } else { '_' })
      .collect();
    #[cfg(unix)]
    let norm_bytes = {
      use std::os::unix::ffi::OsStrExt;
      let mut raw = clean.as_os_str().as_bytes().to_vec();
      while raw.len() > 1 && raw.ends_with(b"/") {
        raw.pop();
      }
      raw
    };
    #[cfg(not(unix))]
    let norm_bytes = norm_win(&clean.to_string_lossy());
    let fnv = norm_bytes
      .into_iter()
      .fold(0xcbf2_9ce4_8422_2325_u64, |acc, byte| (acc ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3));
    Self {
      leaf: if leaf.is_empty() { "root".into() } else { leaf },
      hash: format!("{fnv:016x}"),
    }
  }

  /// # Errors
  /// Returns [`KvorError`] if `dir` is invalid or fails workspace confinement validation.
  pub fn resolve_dir(dir: &Path) -> Result<Self, KvorError> {
    let canonical = AllowedRoots::new([dir])?.validate_workspace_dir(dir)?;
    Ok(Self::from_canonical_dir(&canonical))
  }

  fn parse(leaf: &str, hash: &str) -> Option<Self> {
    ((1..=32).contains(&leaf.len()) && leaf.bytes().all(is_leaf_byte) && is_hex16(hash))
      .then(|| Self { leaf: leaf.into(), hash: hash.into() })
  }
}

#[cfg(any(not(unix), test))]
fn norm_win(raw: &str) -> Vec<u8> {
  let mut bytes: Vec<u8> = strip_windows_verbatim_prefix_str(raw)
    .bytes()
    .map(|ch| if ch == b'/' { b'\\' } else { ch })
    .collect();
  let min_len = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
    bytes[0] = bytes[0].to_ascii_uppercase();
    3
  } else {
    1
  };
  while bytes.len() > min_len && bytes.ends_with(b"\\") {
    bytes.pop();
  }
  bytes
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CounterRow(pub [u64; 10]);

impl CounterRow {
  pub fn merge(&mut self, other: &Self) {
    for idx in 0..10 {
      self.0[idx] = if idx == 5 {
        self.0[idx].max(other.0[idx])
      } else {
        self.0[idx].saturating_add(other.0[idx])
      };
    }
  }

  #[must_use]
  pub fn rates(self) -> (f64, u64, f64) {
    let hit_pct = ratio_pct(self.0[2], self.0[2].saturating_add(self.0[3]));
    let avg_us = self.0[4].checked_div(self.0[0]).unwrap_or(0);
    let reduction_pct = ratio_pct(self.0[9], self.0[8].saturating_add(self.0[9]));
    (hit_pct, avg_us, reduction_pct)
  }

  fn to_json_with(self, header: &[(&str, &str)]) -> JsonValue {
    let (hit_pct, avg_us, reduction_pct) = self.rates();
    let mut fields: Vec<_> = header
      .iter()
      .map(|&(key, val)| (key.into(), val.into()))
      .chain(ROW_KEYS.into_iter().zip(self.0).map(|(key, val)| (key.into(), json_u64(val))))
      .collect();
    fields.extend([
      ("vfs_cache_hit_pct".into(), JsonValue::Num(hit_pct)),
      ("avg_latency_us".into(), json_u64(avg_us)),
      ("net_token_reduction_pct".into(), JsonValue::Num(reduction_pct)),
    ]);
    JsonValue::Object(fields)
  }
}

#[derive(Clone, Debug)]
pub struct CallTraceState {
  pub workspace_id: WorkspaceId,
  pub lsp_tool: &'static str,
  pub language: &'static str,
  pub hits: u64,
  pub misses: u64,
  pub baseline_tokens: u64,
}

pub type Trace = Mutex<CallTraceState>;
thread_local! { static CUR_TRACE: RefCell<Option<Arc<Trace>>> = const { RefCell::new(None) }; }

pub(crate) struct TraceGuard(Option<Arc<Trace>>);
impl Drop for TraceGuard {
  fn drop(&mut self) {
    CUR_TRACE.with(|cell| *cell.borrow_mut() = self.0.take());
  }
}

pub(crate) fn bind_trace(trace: Option<Arc<Trace>>) -> TraceGuard {
  TraceGuard(CUR_TRACE.with(|cell| std::mem::replace(&mut *cell.borrow_mut(), trace)))
}

pub(crate) fn cur_trace() -> Option<Arc<Trace>> {
  CUR_TRACE.with(|cell| cell.borrow().clone())
}

pub fn with_call_trace<T>(workspace_id: WorkspaceId, f: impl FnOnce() -> T) -> (T, Arc<Trace>) {
  let trace = Arc::new(Mutex::new(CallTraceState {
    workspace_id,
    lsp_tool: "-",
    language: "-",
    hits: 0,
    misses: 0,
    baseline_tokens: 0,
  }));
  let _guard = bind_trace(Some(Arc::clone(&trace)));
  (f(), trace)
}

fn mutate_trace(f: impl FnOnce(&mut CallTraceState)) {
  CUR_TRACE.with(|cell| {
    if let Some(trace) = cell.borrow().as_ref() {
      f(&mut lock_guard(trace));
    }
  });
}

pub(crate) fn trace_ws(workspace_dir: &Path) {
  mutate_trace(|state| state.workspace_id = WorkspaceId::from_canonical_dir(workspace_dir));
}

pub(crate) fn trace_route(lsp_tool: &str, language: &str, force: bool) {
  mutate_trace(|state| {
    if force || state.lsp_tool == "-" {
      state.lsp_tool = pick_closed(lsp_tool, &LSPS).unwrap_or("-");
      state.language = pick_closed(language, &LANGS).unwrap_or("-");
    }
  });
}

pub fn trace_base(tokens: u64) {
  mutate_trace(|state| state.baseline_tokens = state.baseline_tokens.saturating_add(tokens));
}

pub(crate) fn trace_hit(hit: bool) {
  mutate_trace(|state| {
    if hit {
      state.hits += 1;
    } else {
      state.misses += 1;
    }
  });
}

type WsMap = BTreeMap<WorkspaceId, (u64, BTreeMap<BucketKey, CounterRow>)>;

fn put_bucket(map: &mut WsMap, workspace_id: WorkspaceId, key: BucketKey, row: &CounterRow, seen_s: u64) {
  let entry = map.entry(workspace_id).or_default();
  entry.0 = entry.0.max(seen_s);
  if let Some(existing) = entry.1.get_mut(&key) {
    existing.merge(row);
  } else if entry.1.len() < MAX_BUCKETS_PER_WORKSPACE {
    entry.1.insert(key, *row);
  }
}

fn merge_ws_map(dst: &mut WsMap, src: WsMap) {
  for (workspace_id, (seen_s, buckets)) in src {
    for (key, row) in buckets {
      put_bucket(dst, workspace_id.clone(), key, &row, seen_s);
    }
  }
}

pub type StatsReportWs = (WorkspaceId, u64, CounterRow);

#[derive(Clone, Debug)]
pub struct StatsReport {
  pub workspace_filter: Option<WorkspaceId>,
  pub totals: CounterRow,
  pub by_mcp_tool: BTreeMap<&'static str, CounterRow>,
  pub by_lsp_language: BTreeMap<(&'static str, &'static str), CounterRow>,
  pub workspaces: Vec<StatsReportWs>,
}

impl StatsReport {
  #[must_use]
  pub fn to_json(&self) -> JsonValue {
    let ws_fields = |ws: &WorkspaceId| [("leaf", (&*ws.leaf).into()), ("hash", (&*ws.hash).into())];
    obj([
      ("schema_version", STATS_SCHEMA_VERSION.into()),
      ("workspace_filter", self.workspace_filter.as_ref().map_or(JsonValue::Null, |ws| obj(ws_fields(ws)))),
      ("workspace_count", self.workspaces.len().into()),
      ("totals", self.totals.to_json_with(&[])),
      ("by_mcp_tool", json_array(self.by_mcp_tool.iter().map(|(tool, row)| row.to_json_with(&[("mcp_tool", tool)])))),
      (
        "by_lsp_language",
        json_array(
          self
            .by_lsp_language
            .iter()
            .map(|((lsp, lang), row)| row.to_json_with(&[("lsp_tool", lsp), ("language", lang)])),
        ),
      ),
      (
        "workspaces",
        json_array(self.workspaces.iter().map(|(ws, seen_s, totals)| {
          let [leaf, hash] = ws_fields(ws);
          obj([leaf, hash, ("last_seen_unix_s", json_u64(*seen_s)), ("totals", totals.to_json_with(&[]))])
        })),
      ),
    ])
  }
}

#[derive(Clone, Debug)]
pub struct StatsStore {
  dir: PathBuf,
  base: PathBuf,
}

struct LockFileGuard(PathBuf);
impl Drop for LockFileGuard {
  fn drop(&mut self) {
    let _ = fs::remove_file(&self.0);
  }
}

impl StatsStore {
  /// # Errors
  /// Returns [`StatsError`] if `raw` contains traversal components, symlinks, reserved devices, or secret paths.
  pub fn new(raw: PathBuf) -> io::Result<Self> {
    if raw.as_os_str().is_empty()
      || crate::state::is_unc_or_leading_double_slash(&raw)
      || raw.components().any(|comp| matches!(comp, Component::ParentDir))
    {
      return Err(io_err("invalid stats directory path"));
    }
    let abs = if raw.is_absolute() { raw } else { std::env::current_dir()?.join(raw) };
    if crate::state::is_unc_or_leading_double_slash(&abs) {
      return Err(io_err("disallowed stats directory path"));
    }
    let clean = lex_norm(&strip_windows_verbatim_prefix(&abs))
      .ok_or_else(|| io_err("invalid stats directory path"))?;
    if validate_raw_path_with_roots(&clean, None).is_err()
      || has_reserved_device_name(&clean)
      || is_secret_or_vcs_path_allowing_kvor_state(&clean)
    {
      return Err(io_err("disallowed stats directory path"));
    }
    let (mut tail, mut cur) = (Vec::new(), clean.as_path());
    loop {
      if let Some(meta) = lstat_non_symlink(cur)? {
        if !meta.is_dir() {
          return Err(io_err("stats path is not a directory"));
        }
        break;
      }
      let Some(seg) = cur.file_name() else {
        return Err(io_err("invalid stats directory path"));
      };
      tail.push(seg.to_os_string());
      cur = cur.parent().ok_or_else(|| io_err("invalid stats directory path"))?;
    }
    for anc in cur.ancestors().skip(1) {
      if let Ok(meta) = fs::metadata(anc)
        && !meta.is_dir()
      {
        return Err(io_err("stats path is not a directory"));
      }
    }
    let canon_anc = strip_windows_verbatim_prefix(&fs::canonicalize(cur)?);
    if validate_raw_path_with_roots(&canon_anc, None).is_err()
      || has_reserved_device_name(&canon_anc)
      || is_secret_or_vcs_path_allowing_kvor_state(&canon_anc)
    {
      return Err(io_err("disallowed stats directory path"));
    }
    let mut canon_dir = canon_anc.clone();
    for seg in tail.into_iter().rev() {
      canon_dir.push(seg);
    }
    if !canon_dir.starts_with(&canon_anc)
      || validate_raw_path_with_roots(&canon_dir, None).is_err()
      || has_reserved_device_name(&canon_dir)
      || is_secret_or_vcs_path_allowing_kvor_state(&canon_dir)
    {
      return Err(io_err("disallowed stats directory path"));
    }
    Ok(Self { dir: canon_dir, base: canon_anc })
  }

  /// # Errors
  /// Returns [`StatsError`] if `KVOR_STATS_DIR` or `~/.kvor/stats` cannot be validated.
  pub fn from_env() -> io::Result<Self> {
    if let Some(override_dir) = std::env::var_os("KVOR_STATS_DIR") {
      return Self::new(override_dir.into());
    }
    let resolved = crate::state::resolve_kvor_dir()
      .ok_or_else(|| io_err("kvor state directory is unavailable"))?;
    if resolved.kvor_dir == resolved.existing_ancestor
      && let Some(kvor_meta) = lstat_non_symlink(&resolved.kvor_dir)?
    {
      if !kvor_meta.is_dir() {
        return Err(io_err("stats path is not a directory"));
      }
      verify_stats_dir_unix(&resolved.kvor_dir, &kvor_meta)?;
    }
    let mut store = Self::new(resolved.kvor_dir.join("stats"))?;
    if !store.dir.starts_with(&resolved.existing_ancestor) {
      return Err(io_err("disallowed stats directory path"));
    }
    store.base = resolved.existing_ancestor;
    store.check_dirs(false)?;
    Ok(store)
  }

  pub(crate) fn dir(&self) -> &Path { &self.dir }

  fn check_dirs(&self, create: bool) -> io::Result<bool> {
    if !ensure_dir(&self.base, false, false)? {
      return if create { Err(io_err("stats base directory missing")) } else { Ok(false) };
    }
    let rel = self.dir.strip_prefix(&self.base).map_err(|_| io_err("disallowed stats directory path"))?;
    let mut step = self.base.clone();
    for comp in rel.components() {
      step.push(comp);
      if !ensure_dir(&step, create, true)? {
        return Ok(false);
      }
    }
    let Some(dir_meta) = lstat_non_symlink(&self.dir)? else {
      return Ok(false);
    };
    if !dir_meta.is_dir() {
      return Err(io_err("stats path is not a directory"));
    }
    verify_stats_dir_unix(&self.dir, &dir_meta)?;
    let actual = strip_windows_verbatim_prefix(&fs::canonicalize(&self.dir)?);
    if !actual.starts_with(&self.base)
      || has_reserved_device_name(&actual)
      || is_secret_or_vcs_path_allowing_kvor_state(&actual)
    {
      return Err(io_err("disallowed stats directory path"));
    }
    Ok(true)
  }

  fn read_bounded(&self, name: &str, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
    let path = self.dir.join(name);
    let Some(meta) = lstat_non_symlink(&path)? else {
      return Ok(None);
    };
    if !meta.is_file() || meta.len() > max_bytes as u64 {
      return Err(io_err("invalid or oversized stats file"));
    }
    let mut buf = Vec::new();
    File::open(&path)?.take((max_bytes as u64) + 1).read_to_end(&mut buf)?;
    if buf.len() <= max_bytes {
      Ok(Some(buf))
    } else {
      Err(io_err("stats file exceeded byte limit"))
    }
  }

  fn read_epoch(&self) -> u64 {
    self
      .read_bounded("epoch", 32)
      .ok()
      .flatten()
      .and_then(|bytes| std::str::from_utf8(&bytes).ok()?.trim_ascii().parse().ok())
      .unwrap_or(0)
  }

  fn try_lock(&self) -> Option<LockFileGuard> {
    let lock_path = self.dir.join(".compact.lock");
    let is_stale = lstat_non_symlink(&lock_path)
      .ok()
      .flatten()
      .and_then(|meta| meta.modified().ok())
      .is_some_and(|mtime| mtime.elapsed().is_ok_and(|age| age.as_secs() > 30));
    if is_stale {
      let _ = fs::remove_file(&lock_path);
    }
    create_new_file(&lock_path).ok().map(|_| LockFileGuard(lock_path))
  }

  /// # Errors
  /// Returns [`StatsError`] if the stats directory is busy, symlinked, or cannot be updated.
  pub fn reset(&self) -> io::Result<()> {
    self.check_dirs(true)?;
    let _lock = (0..25)
      .find_map(|_| {
        self.try_lock().or_else(|| {
          thread::sleep(Duration::from_millis(20));
          None
        })
      })
      .ok_or_else(|| io_err("stats compaction lock busy"))?;
    let next_epoch = now_ns().max(self.read_epoch().saturating_add(1));
    self.write_atomic("epoch", format!("{next_epoch}\n").as_bytes(), true)?;
    for entry in fs::read_dir(&self.dir)?.take(MAX_READ_DIR_ENTRIES).flatten() {
      let path = entry.path();
      let should_remove = path
        .file_name()
        .and_then(|os| os.to_str())
        .is_some_and(|name| name == "history.json" || name.starts_with("live-") || name.starts_with(".tmp-"));
      if should_remove {
        lstat_non_symlink(&path)?;
        remove_with_retry(&path);
      }
    }
    if now_ns() <= next_epoch {
      thread::sleep(Duration::from_millis(1));
    }
    Ok(())
  }

  /// # Errors
  /// Returns [`StatsError`] on symlink violations or directory I/O errors.
  pub fn query(&self, filter: Option<&WorkspaceId>) -> io::Result<StatsReport> {
    let map = if self.check_dirs(false)? {
      let lock = self.try_lock();
      self.load_merged(lock.as_ref().map(|_| MAX_SHARD_FILES))?
    } else {
      WsMap::new()
    };
    let mut totals = CounterRow::default();
    let mut by_mcp_tool = BTreeMap::<&'static str, CounterRow>::new();
    let mut by_lsp_language = BTreeMap::<(&'static str, &'static str), CounterRow>::new();
    let mut workspaces = Vec::new();
    for (workspace_id, (seen_s, bucket_map)) in map {
      if filter.is_some_and(|wanted| wanted != &workspace_id) {
        continue;
      }
      let mut ws_totals = CounterRow::default();
      for (&key, &row) in &bucket_map {
        ws_totals.merge(&row);
        totals.merge(&row);
        by_mcp_tool.entry(key.0).or_default().merge(&row);
        by_lsp_language.entry((key.1, key.2)).or_default().merge(&row);
      }
      if ws_totals.0[0] > 0 {
        workspaces.push((workspace_id, seen_s, ws_totals));
      }
    }
    Ok(StatsReport {
      workspace_filter: filter.cloned(),
      totals,
      by_mcp_tool,
      by_lsp_language,
      workspaces,
    })
  }

  fn load_merged(&self, keep_live_cap: Option<usize>) -> io::Result<WsMap> {
    lstat_non_symlink(&self.dir.join("epoch"))?;
    lstat_non_symlink(&self.dir.join("history.json"))?;
    let (epoch, now_secs) = (self.read_epoch(), now_ns() / 1_000_000_000);
    let read_doc = |name: &str| {
      parse_doc(&self.read_bounded(name, MAX_STATS_FILE_BYTES).ok()??)
        .filter(|&(doc_ep, ..)| epoch == 0 || doc_ep == epoch)
    };
    let (mut compacted_ids, mut history_ws) = read_doc("history.json")
      .map_or_else(|| (Vec::new(), WsMap::new()), |(.., cids, ws)| (cids, ws));
    let (mut shards, mut to_unlink, mut live_maps, mut dirty) = (Vec::new(), Vec::new(), Vec::new(), false);
    for entry in fs::read_dir(&self.dir)?.take(MAX_READ_DIR_ENTRIES).flatten() {
      if !entry.file_type().is_ok_and(|ft| ft.is_file()) {
        continue;
      }
      let os_name = entry.file_name();
      let Some(name) = os_name.to_str() else {
        continue;
      };
      let mtime = entry.metadata().and_then(|meta| meta.modified()).ok();
      if name.starts_with(".tmp-") {
        if mtime.is_some_and(|ts| ts.elapsed().is_ok_and(|age| age.as_secs() > 60)) {
          let _ = fs::remove_file(entry.path());
        }
      } else if is_valid_shard_name(name) {
        shards.push((mtime, name.to_owned()));
      }
    }
    shards.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    shards.truncate(MAX_SHARD_FILES);
    for (_, name) in shards {
      let shard_path = self.dir.join(&name);
      if compacted_ids.contains(&name) {
        if keep_live_cap.is_some() {
          to_unlink.push(shard_path);
        }
        continue;
      }
      let Some((_, finished, updated_s, _, shard_ws)) = read_doc(&name) else {
        if keep_live_cap.is_some() {
          to_unlink.push(shard_path);
        }
        continue;
      };
      if let Some(cap) = keep_live_cap
        && (finished || now_secs.saturating_sub(updated_s) > 86_400 || live_maps.len() >= cap)
      {
        merge_ws_map(&mut history_ws, shard_ws);
        if compacted_ids.len() >= 128 {
          compacted_ids.remove(0);
        }
        compacted_ids.push(name);
        to_unlink.push(shard_path);
        dirty = true;
      } else {
        live_maps.push(shard_ws);
      }
    }
    if keep_live_cap.is_some() {
      if dirty {
        let encoded = encode_doc(epoch, false, &compacted_ids, &mut history_ws);
        self.write_atomic("history.json", &encoded, true)?;
      }
      for path in to_unlink {
        if lstat_non_symlink(&path).ok().flatten().is_some_and(|meta| meta.is_file()) {
          remove_with_retry(&path);
        }
      }
    }
    for live_ws in live_maps {
      merge_ws_map(&mut history_ws, live_ws);
    }
    Ok(history_ws)
  }

  fn write_atomic(&self, name: &str, bytes: &[u8], sync: bool) -> io::Result<()> {
    if bytes.len() > MAX_STATS_FILE_BYTES {
      return Err(io_err("stats document exceeds max size"));
    }
    let dst = self.dir.join(name);
    let tmp = self.dir.join(format!(".tmp-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    lstat_non_symlink(&dst)?;
    let write_res = create_new_file(&tmp).and_then(|mut file| {
      file.write_all(bytes)?;
      if sync {
        file.sync_all()?;
      }
      Ok(())
    });
    if let Err(err) = write_res {
      let _ = fs::remove_file(&tmp);
      return Err(err);
    }
    if retry_io(|| fs::rename(&tmp, &dst).is_ok()) {
      Ok(())
    } else {
      let _ = fs::remove_file(&tmp);
      Err(io_err("atomic rename failed"))
    }
  }
}

fn cap_workspaces(workspaces: &mut WsMap) {
  let Some(excess) = workspaces.len().checked_sub(MAX_HISTORY_WORKSPACES).filter(|&n| n > 0) else {
    return;
  };
  let mut order: Vec<(u64, WorkspaceId)> = workspaces
    .iter()
    .map(|(key, (seen, _))| (*seen, key.clone()))
    .collect();
  order.sort_unstable();
  for (_, key) in order.into_iter().take(excess) {
    workspaces.remove(&key);
  }
}

fn encode_doc(epoch: u64, finished: bool, compacted_ids: &[String], workspaces: &mut WsMap) -> Vec<u8> {
  cap_workspaces(workspaces);
  let mut evict_order: Option<std::vec::IntoIter<(u64, WorkspaceId)>> = None;
  loop {
    let mut payload = format!(
      "{epoch}\t{}\t{}\t{}",
      u8::from(finished),
      now_ns() / 1_000_000_000,
      compacted_ids.join(",")
    );
    for (ws, (seen_s, buckets)) in &*workspaces {
      for (key, row) in buckets {
        let _ = write!(payload, "\n{}\t{}\t{seen_s}\t{}\t{}\t{}", ws.leaf, ws.hash, key.0, key.1, key.2);
        for val in row.0 {
          let _ = write!(payload, "\t{val}");
        }
      }
    }
    let mut out = Vec::with_capacity(512);
    write_json(&mut out, &JsonValue::Array(vec![STATS_SCHEMA_VERSION.into(), payload.into()]));
    if out.len() <= MAX_STATS_FILE_BYTES || workspaces.is_empty() {
      return out;
    }
    let iter = evict_order.get_or_insert_with(|| {
      let mut order: Vec<(u64, WorkspaceId)> = workspaces
        .iter()
        .map(|(key, (seen, _))| (*seen, key.clone()))
        .collect();
      order.sort_unstable();
      order.into_iter()
    });
    if let Some((_, oldest_key)) = iter.next() {
      workspaces.remove(&oldest_key);
    } else {
      return out;
    }
  }
}

struct HotState {
  closed: bool,
  last_flush_attempt: Option<Instant>,
  pending: Vec<(u64, WorkspaceId, BucketKey, CounterRow)>,
}

struct FlushState {
  session_id: String,
  epoch: u64,
  has_live_shard: bool,
  last_io_err: Option<Instant>,
  workspaces: WsMap,
}

pub struct TelemetryRecorder {
  store: Option<StatsStore>,
  state: Mutex<HotState>,
  flush_gate: Mutex<FlushState>,
}

impl Drop for TelemetryRecorder {
  fn drop(&mut self) {
    self.shutdown();
  }
}

impl TelemetryRecorder {
  #[must_use]
  pub fn new(store: Option<StatsStore>) -> Self {
    let epoch = store
      .as_ref()
      .filter(|st| st.check_dirs(false).unwrap_or(false))
      .map_or(0, StatsStore::read_epoch);
    Self {
      store,
      state: Mutex::new(HotState {
        closed: false,
        last_flush_attempt: None,
        pending: Vec::new(),
      }),
      flush_gate: Mutex::new(FlushState {
        session_id: new_session_id(),
        epoch,
        has_live_shard: false,
        last_io_err: None,
        workspaces: BTreeMap::new(),
      }),
    }
  }

  pub fn record_mcp(
    &self,
    trace: &Trace,
    is_error: bool,
    duration: Duration,
    raw_req: Option<&[u8]>,
    request_json: &JsonValue,
    response_json: &JsonValue,
  ) {
    self.record_mcp_wire(trace, is_error, duration, raw_req, request_json, None, response_json);
  }

  #[allow(clippy::too_many_arguments)]
  pub fn record_mcp_wire(
    &self,
    trace: &Trace,
    is_error: bool,
    duration: Duration,
    raw_req: Option<&[u8]>,
    request_json: &JsonValue,
    raw_resp: Option<&[u8]>,
    response_json: &JsonValue,
  ) {
    if self.store.is_none() {
      return;
    }
    let (mut request_buf, mut response_buf) = (Vec::new(), Vec::new());
    let in_bytes = if let Some(raw) = raw_req {
      raw
    } else {
      write_json(&mut request_buf, request_json);
      &request_buf
    };
    let out_bytes = if let Some(raw) = raw_resp {
      raw
    } else {
      write_json(&mut response_buf, response_json);
      &response_buf
    };
    let tool_name = request_json
      .get("params")
      .and_then(|params| params.get("name"))
      .and_then(JsonValue::as_str)
      .and_then(|name| pick_closed(name, &TOOLS[..TOOLS.len() - 1]))
      .unwrap_or("invalid_call");
    let latency_us = u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);
    let tokens_used = estimate_tokens(in_bytes).saturating_add(estimate_tokens(out_bytes));
    let snapshot = lock_guard(trace).clone();
    let tokens_saved = if is_error {
      0
    } else {
      snapshot.baseline_tokens.saturating_sub(tokens_used)
    };
    let row = CounterRow([
      1,
      u64::from(is_error),
      snapshot.hits,
      snapshot.misses,
      latency_us,
      latency_us,
      in_bytes.len() as u64,
      out_bytes.len() as u64,
      tokens_used,
      tokens_saved,
    ]);
    self.record(snapshot.workspace_id, (tool_name, snapshot.lsp_tool, snapshot.language), row);
  }

  pub fn record(&self, workspace_id: WorkspaceId, key: BucketKey, row: CounterRow) {
    if self.store.is_none() {
      return;
    }
    let should_flush = {
      let mut state = lock_guard(&self.state);
      if state.closed {
        return;
      }
      state.pending.push((now_ns(), workspace_id, key, row));
      state.last_flush_attempt.is_none_or(|ts| ts.elapsed() >= FLUSH_INTERVAL) || state.pending.len() >= 256
    };
    if should_flush {
      self.flush(false);
    }
  }

  pub fn shutdown(&self) {
    if self.store.is_none() {
      lock_guard(&self.state).closed = true;
      return;
    }
    if !std::mem::replace(&mut lock_guard(&self.state).closed, true) {
      self.flush(true);
    }
  }

  fn flush(&self, finished: bool) {
    let Some(store) = &self.store else {
      return;
    };
    let mut fg = lock_guard(&self.flush_gate);
    let mut pending = {
      let mut state = lock_guard(&self.state);
      if state.pending.is_empty() && !finished {
        return;
      }
      state.last_flush_attempt = Some(Instant::now());
      std::mem::take(&mut state.pending)
    };
    if !finished && fg.last_io_err.is_some_and(|ts| ts.elapsed() < FLUSH_INTERVAL) {
      for (ts_ns, ws_id, key, row) in pending {
        put_bucket(&mut fg.workspaces, ws_id, key, &row, ts_ns / 1_000_000_000);
      }
      cap_workspaces(&mut fg.workspaces);
      return;
    }
    let dirs_ok = store.check_dirs(true).is_ok();
    let disk_epoch = if dirs_ok { store.read_epoch() } else { fg.epoch };
    let shard_missing = dirs_ok
      && fg.has_live_shard
      && fs::symlink_metadata(store.dir.join(format!("live-{}.json", fg.session_id))).is_err();
    if disk_epoch != fg.epoch || shard_missing {
      if disk_epoch != fg.epoch {
        pending.retain(|(ts, ..)| *ts > disk_epoch);
        fg.epoch = disk_epoch;
      }
      fg.workspaces.clear();
      fg.session_id = new_session_id();
      fg.has_live_shard = false;
    }
    if pending.is_empty() && !finished {
      return;
    }
    for (ts_ns, ws_id, key, row) in pending {
      put_bucket(&mut fg.workspaces, ws_id, key, &row, ts_ns / 1_000_000_000);
    }
    cap_workspaces(&mut fg.workspaces);
    if !dirs_ok {
      fg.last_io_err = Some(Instant::now());
      return;
    }
    if fg.workspaces.is_empty() && !fg.has_live_shard {
      return;
    }
    let encoded = encode_doc(fg.epoch, finished, &[], &mut fg.workspaces);
    if !fg.has_live_shard && let Some(_lock) = store.try_lock() {
      let _ = store.load_merged(Some(MAX_SHARD_FILES - 1));
    }
    if store.write_atomic(&format!("live-{}.json", fg.session_id), &encoded, false).is_ok() {
      fg.has_live_shard = true;
      fg.last_io_err = None;
    } else {
      fg.last_io_err = Some(Instant::now());
    }
  }
}

fn parse_doc(bytes: &[u8]) -> Option<(u64, bool, u64, Vec<String>, WsMap)> {
  let doc = parse_json_bytes(bytes).ok()?;
  let top = doc.as_array()?;
  if top.len() != 2 || top[0].as_u32()? != STATS_SCHEMA_VERSION {
    return None;
  }
  let mut lines = top[1].as_str()?.split('\n');
  let mut hdr = lines.next()?.split('\t');
  let (epoch, finished, updated_s, cids_raw) = (
    hdr.next()?.parse().ok()?,
    hdr.next()? == "1",
    hdr.next()?.parse().ok()?,
    hdr.next()?,
  );
  if hdr.next().is_some() {
    return None;
  }
  let compacted_ids = cids_raw
    .split(',')
    .filter(|item| is_valid_shard_name(item))
    .take(128)
    .map(str::to_owned)
    .collect();
  let mut workspaces = WsMap::new();
  for line in lines.take(MAX_HISTORY_WORKSPACES * MAX_BUCKETS_PER_WORKSPACE) {
    let mut parts = line.split('\t');
    let workspace_id = WorkspaceId::parse(parts.next()?, parts.next()?)?;
    let seen_s = parts.next()?.parse().ok()?;
    let key = (
      pick_closed(parts.next()?, &TOOLS)?,
      pick_closed(parts.next()?, &LSPS)?,
      pick_closed(parts.next()?, &LANGS)?,
    );
    let mut counts = [0_u64; 10];
    for slot in &mut counts {
      *slot = parts.next()?.parse().ok()?;
    }
    if parts.next().is_some() {
      return None;
    }
    if workspaces.len() < MAX_HISTORY_WORKSPACES || workspaces.contains_key(&workspace_id) {
      put_bucket(&mut workspaces, workspace_id, key, &CounterRow(counts), seen_s);
    }
  }
  Some((epoch, finished, updated_s, compacted_ids, workspaces))
}

fn is_valid_shard_name(name: &str) -> bool {
  name
    .strip_prefix("live-")
    .and_then(|rest| rest.strip_suffix(".json"))
    .and_then(|rest| rest.split_once('-'))
    .is_some_and(|(pid, nonce)| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()) && is_hex16(nonce))
}

fn lstat_non_symlink(path: &Path) -> io::Result<Option<fs::Metadata>> {
  match fs::symlink_metadata(path) {
    Ok(meta) if meta.is_symlink() => Err(io_err("symlink rejected in stats path")),
    Ok(meta) => Ok(Some(meta)),
    Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
    Err(err) => Err(err),
  }
}

#[cfg(unix)]
fn verify_stats_dir_unix(path: &Path, meta: &fs::Metadata) -> io::Result<()> {
  use std::os::unix::fs::MetadataExt;
  use std::sync::atomic::AtomicBool;
  static WARNED_READABLE: AtomicBool = AtomicBool::new(false);
  let mode = meta.mode();
  if mode & 0o022 != 0 {
    return Err(io_err("stats directory is group/world-writable; chmod 700 or set KVOR_HOME to a private POSIX path"));
  }
  let parent = path.parent().ok_or_else(|| io_err("stats directory has no parent"))?;
  if !crate::state::verify_owner_uid(parent, meta.uid())? {
    return Err(io_err("stats directory is not owned by the current user or home directory owner"));
  }
  if mode & 0o044 != 0 && !WARNED_READABLE.swap(true, Ordering::Relaxed) {
    let label = if std::env::var_os("KVOR_STATS_DIR").is_some_and(|v| !v.is_empty()) {
      "KVOR_STATS_DIR"
    } else {
      "kvor stats directory"
    };
    eprintln!(
      "kvor: warning: {label} is group/world-readable (mode {:04o}); consider chmod 700",
      mode & 0o777
    );
  }
  Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn verify_stats_dir_unix(_path: &Path, _meta: &fs::Metadata) -> io::Result<()> {
  Ok(())
}

fn ensure_dir(path: &Path, create: bool, verify_private: bool) -> io::Result<bool> {
  if lstat_non_symlink(path)?.is_none() {
    if !create {
      return Ok(false);
    }
    #[cfg(unix)]
    let builder = {
      use std::os::unix::fs::DirBuilderExt;
      let mut b = DirBuilder::new();
      b.mode(0o700);
      b
    };
    #[cfg(not(unix))]
    let builder = DirBuilder::new();
    match builder.create(path) {
      Ok(()) => {}
      Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
      Err(err) => return Err(err),
    }
  }
  let Some(meta) = lstat_non_symlink(path)? else {
    return Ok(false);
  };
  if !meta.is_dir() {
    return Err(io_err("stats path is not a directory"));
  }
  if verify_private {
    verify_stats_dir_unix(path, &meta)?;
  }
  #[cfg(unix)]
  if create && verify_private {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
  }
  Ok(true)
}

fn create_new_file(path: &Path) -> io::Result<File> {
  let mut opts = OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600);
  }
  opts.open(path)
}

fn retry_io(mut op: impl FnMut() -> bool) -> bool {
  (0..5).any(|attempt| {
    op() || {
      if attempt < 4 {
        thread::sleep(Duration::from_millis(10));
      }
      false
    }
  })
}

fn remove_with_retry(path: &Path) {
  let _ = retry_io(|| fs::remove_file(path).is_ok() || fs::symlink_metadata(path).is_err());
}

fn now_ns() -> u64 {
  u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |dur| dur.as_nanos())).unwrap_or(u64::MAX)
}

fn new_session_id() -> String {
  let mut mix = now_ns()
    ^ u64::from(std::process::id()).rotate_left(17)
    ^ SEQ.fetch_add(1, Ordering::Relaxed).wrapping_mul(0x9e37_79b9_7f4a_7c15);
  mix = (mix ^ (mix >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
  format!("{}-{:016x}", std::process::id(), mix ^ (mix >> 31))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn core_invariants() -> Result<(), Box<dyn std::error::Error>> {
    for (input, expected) in [
      (&b""[..], 0),
      (b" \t\r\n", 0),
      (b"async", 1),
      (b"abcdef", 2),
      ("🦀🚀".as_bytes(), 2),
      (&[0x80, 0xBF], 0),
    ] {
      assert_eq!(estimate_tokens(input), expected);
    }
    assert_eq!(norm_win(r"\\?\c:\Users\Repo\"), norm_win("C:/Users/Repo"));
    assert_eq!(norm_win(r"\\?\c:\"), norm_win(r"C:\"));

    let temp_dir = std::env::temp_dir().join(format!("kv-{}", new_session_id()));
    let sub = temp_dir.join("secret_parent/my repo#1_with_very_long_leaf_name_1234567890");
    fs::create_dir_all(&sub)?;
    let resolved_id = WorkspaceId::resolve_dir(&sub)?;
    assert_eq!(resolved_id.leaf.len(), 32);
    assert!(!resolved_id.leaf.contains("secret_parent"));

    let make_ws = |idx: u32| WorkspaceId {
      leaf: format!("w{idx}"),
      hash: format!("{idx:016x}"),
    };
    let stats_dir = temp_dir.join("stats");
    let store = StatsStore::new(stats_dir.clone())?;
    let record_sample = |rec: &TelemetryRecorder, ws: &WorkspaceId, saved: u64| {
      rec.record(ws.clone(), ("get_diagnostics", "tvek", "json"), CounterRow([1, 0, 1, 0, 99, 99, 80, 90, 40, saved]));
    };

    let recorder = TelemetryRecorder::new(Some(store.clone()));
    record_sample(&recorder, &resolved_id, 300);
    record_sample(&recorder, &resolved_id, 500);
    assert_eq!(store.query(None)?.totals.0[0], 1);

    store.reset()?;
    assert_eq!(store.query(None)?.totals.0[0], 0);
    record_sample(&recorder, &resolved_id, 700);
    recorder.shutdown();
    recorder.shutdown();
    assert_eq!(store.query(None)?.totals.0[9], 700);

    let corrupt_shard = stats_dir.join(format!("live-9-{:016x}.json", 9));
    fs::write(&corrupt_shard, b"{")?;
    fs::write(stats_dir.join(format!("live-8-{:016x}.json", 8)), vec![b' '; MAX_STATS_FILE_BYTES + 8])?;
    assert!(store.query(None)?.totals.0[0] == 1 && !corrupt_shard.exists());

    for entry in fs::read_dir(&stats_dir)? {
      let content = fs::read_to_string(entry?.path())?;
      assert!(!content.contains("secret_parent"));
    }

    for idx in 0..260_u32 {
      record_sample(&TelemetryRecorder::new(Some(store.clone())), &make_ws(idx), 9);
    }
    assert_eq!(store.query(None)?.workspaces.len(), MAX_HISTORY_WORKSPACES);
    store.reset()?;

    let live_recorders: Vec<_> = (0..131_u32)
      .map(|idx| {
        let rec = TelemetryRecorder::new(Some(store.clone()));
        record_sample(&rec, &resolved_id, u64::from(idx));
        rec
      })
      .collect();
    let newest_sid = lock_guard(&live_recorders[130].flush_gate).session_id.clone();
    assert!(store.dir.join(format!("live-{newest_sid}.json")).is_file());
    assert_eq!(store.query(None)?.totals.0[0], 131);

    let real_target = temp_dir.join("real_target/existing_sub");
    fs::create_dir_all(&real_target)?;
    let sym_anc = temp_dir.join("sym_anc");
    #[cfg(windows)]
    let linked = std::process::Command::new("cmd")
      .args(["/C", "mklink", "/J"])
      .arg(&sym_anc)
      .arg(temp_dir.join("real_target"))
      .output()
      .is_ok_and(|out| out.status.success());
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(temp_dir.join("real_target"), &sym_anc).is_ok();
    if linked {
      assert!(StatsStore::new(sym_anc.join("stats")).is_err());
      let resolved_sub = StatsStore::new(sym_anc.join("existing_sub/stats"))?;
      assert_eq!(resolved_sub.dir, strip_windows_verbatim_prefix(&fs::canonicalize(&real_target)?).join("stats"));
    }

    let within_caps = fs::read_dir(&stats_dir)?.count() <= MAX_SHARD_FILES + 2
      && StatsStore::new("CON".into()).is_err()
      && StatsStore::new(temp_dir.join(".ssh/stats")).is_err();
    drop(live_recorders);
    let _ = fs::remove_dir_all(&temp_dir);
    assert!(within_caps);
    Ok(())
  }

  #[test]
  fn disabled_and_unwritable_store_backoff_and_bounded_drain() -> Result<(), Box<dyn std::error::Error>> {
    let make_ws = |idx: u32| WorkspaceId {
      leaf: format!("w{idx}"),
      hash: format!("{idx:016x}"),
    };
    let disabled = TelemetryRecorder::new(None);
    let ((), trace) = with_call_trace(make_ws(0), || ());
    disabled.record(make_ws(0), ("get_diagnostics", "tvek", "json"), CounterRow([1; 10]));
    disabled.record_mcp(&trace, false, Duration::from_micros(5), None, &JsonValue::Null, &JsonValue::Null);
    assert_eq!(lock_guard(&disabled.state).pending.capacity(), 0);
    assert!(lock_guard(&disabled.flush_gate).workspaces.is_empty());

    let temp_dir = std::env::temp_dir().join(format!("kv-backoff-{}", new_session_id()));
    let base = temp_dir.join("base");
    fs::create_dir_all(&base)?;
    let broken_store = StatsStore::new(base.join("sub/stats"))?;
    fs::write(base.join("sub"), b"blocks_mkdir")?;
    let broken_rec = TelemetryRecorder::new(Some(broken_store.clone()));
    for idx in 0..600_u32 {
      broken_rec.record(make_ws(idx % 300), ("get_diagnostics", "tvek", "json"), CounterRow([1, 0, 1, 0, 10, 10, 10, 10, 5, 5]));
    }
    assert!(lock_guard(&broken_rec.state).pending.len() < 256);
    assert!(lock_guard(&broken_rec.state).last_flush_attempt.is_some());
    assert!(!lock_guard(&broken_rec.flush_gate).has_live_shard);
    assert_eq!(lock_guard(&broken_rec.flush_gate).workspaces.len(), MAX_HISTORY_WORKSPACES);

    fs::remove_file(base.join("sub"))?;
    broken_rec.shutdown();
    let recovered = broken_store.query(None)?;
    let _ = fs::remove_dir_all(&temp_dir);
    assert_eq!(recovered.workspaces.len(), MAX_HISTORY_WORKSPACES);
    Ok(())
  }

  #[test]
  fn telemetry_closed_sets_cover_all_tools_and_routable_languages() {
    for tool in crate::toolchain::ToolId::ALL {
      assert!(LSPS.contains(&tool.bin_name()), "LSPS missing {}", tool.bin_name());
    }
    let mut langs = std::collections::BTreeSet::new();
    for sample in [
      "a.json", "a.jsonc", "a.xml", "a.py", "a.rs", "a.go",
      "a.ts", "a.tsx", "a.js", "a.jsx", "a.css", "a.toml", "a.svelte", "a.astro",
    ] {
      if let Some((spec, _)) = crate::routing::route_path(Path::new(sample)) {
        langs.insert(spec.lang);
        assert!(LANGS.contains(&spec.lang), "LANGS missing {}", spec.lang);
      }
    }
    assert_eq!(langs.len(), crate::routing::ROUTABLE_LANG_COUNT);
    for tool in &TOOLS[..TOOLS.len() - 1] {
      assert_eq!(pick_closed(tool, &TOOLS[..TOOLS.len() - 1]), Some(*tool));
    }
  }

  #[test]
  fn record_mcp_buckets_find_symbol_not_invalid_call() -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = std::env::temp_dir().join(format!("kv-fsym-tel-{}", new_session_id()));
    let store = StatsStore::new(temp_dir.join("stats"))?;
    let rec = TelemetryRecorder::new(Some(store.clone()));
    let ws = WorkspaceId { leaf: "w7".into(), hash: format!("{:016x}", 7_u32) };
    let ((), trace) = with_call_trace(ws, || trace_route("rust-analyzer", "rust", false));
    let req = JsonValue::Object(vec![("params".into(), JsonValue::Object(vec![("name".into(), "find_symbol".into())]))]);
    let reply = JsonValue::Object(vec![("ok".into(), true.into())]);
    rec.record_mcp(&trace, false, Duration::from_millis(2), None, &req, &reply);
    rec.shutdown();
    let report = store.query(None)?;
    let _ = fs::remove_dir_all(&temp_dir);
    assert_eq!(report.by_mcp_tool.get("find_symbol").map(|r| r.0[0]), Some(1));
    assert!(!report.by_mcp_tool.contains_key("invalid_call"));
    Ok(())
  }

  #[test]
  fn stats_store_rejects_unc_and_double_slash_paths() {
    for bad in [
      r"\\192.0.2.9\share\stats",
      r"//192.0.2.9/share/stats",
      r"/\192.0.2.9\share\stats",
      r"\/192.0.2.9\share\stats",
      r"\\?\UNC\192.0.2.9\share\stats",
    ] {
      assert!(StatsStore::new(PathBuf::from(bad)).is_err(), "must reject {bad}");
    }
  }

  #[cfg(unix)]
  #[test]
  fn unix_group_writable_stats_dir_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let temp_dir = std::env::temp_dir().join(format!("kv-perms-{}", new_session_id()));
    let stats_dir = temp_dir.join("stats");
    fs::create_dir_all(&stats_dir)?;
    let store = StatsStore::new(stats_dir.clone())?;
    fs::set_permissions(&stats_dir, fs::Permissions::from_mode(0o775))?;
    assert!(store.check_dirs(false).is_err());
    assert!(store.check_dirs(true).is_err());
    fs::set_permissions(&stats_dir, fs::Permissions::from_mode(0o700))?;
    assert!(store.check_dirs(false)?);
    let _ = fs::remove_dir_all(&temp_dir);
    Ok(())
  }
}
