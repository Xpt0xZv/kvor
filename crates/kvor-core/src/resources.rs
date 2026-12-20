//! Pure-`std` host CPU/memory, cgroup v1/v2, WSL2, and `9p`/`drvfs` mount detection.

#[cfg(target_os = "linux")]
use std::fs::File;
#[cfg(target_os = "linux")]
use std::io::Read;
use std::num::NonZeroUsize;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

pub const MIN_POOL_PROCS: usize = 1;
pub const MAX_POOL_PROCS: usize = 32;
pub const DEFAULT_NON_LINUX_POOL_PROCS: usize = 4;
pub const DEFAULT_FALLBACK_WEIGHT_RSS_BYTES: u64 = 256 * 1024 * 1024;
const GIB: u64 = 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;
const CGROUP_V1_SENTINEL_MIN: u64 = 1_u64 << 60;
const MAX_CGROUP_BYTES: u64 = 64;
const MAX_PROC_CGROUP_BYTES: u64 = 4 * 1024;
const MAX_CGROUP_DEPTH: usize = 64;
const MAX_MEMINFO_BYTES: u64 = 8 * 1024;
const MAX_PROC_PID_STATUS_BYTES: u64 = 4 * 1024;
const MAX_MOUNTINFO_BYTES: u64 = 256 * 1024;
const MAX_PROC_VERSION_BYTES: u64 = 512;

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct HostResources {
  pub logical_cores: usize,
  pub total_mem_bytes: Option<u64>,
  pub avail_mem_bytes: Option<u64>,
  pub cgroup_limit_bytes: Option<u64>,
  pub cgroup_usage_bytes: Option<u64>,
}

impl HostResources {
  #[must_use]
  pub fn effective_mem_bytes(&self) -> Option<u64> {
    match (self.total_mem_bytes, self.cgroup_limit_bytes) {
      (Some(t), Some(c)) => Some(t.min(c)),
      (Some(t), None) => Some(t),
      (None, Some(c)) => Some(c),
      (None, None) => None,
    }
  }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EvictionRegime {
  SlotPressure,
  MemoryPressure { current_bytes: u64, budget_bytes: u64 },
}

#[must_use]
pub fn logical_cores() -> usize {
  std::thread::available_parallelism().map_or(4, NonZeroUsize::get)
}

#[must_use]
pub fn compute_default_max_lsp_procs(cores: usize, eff_mem_bytes: Option<u64>) -> usize {
  let Some(m) = eff_mem_bytes else {
    // Without cgroup/meminfo visibility (Windows/macOS default), preserve legacy 4-slot cap.
    return DEFAULT_NON_LINUX_POOL_PROCS;
  };
  let base = (cores / 2).clamp(4, 12);
  let mem_capped = if m <= 2 * GIB {
    base.min(2)
  } else if m <= 4 * GIB {
    base.min(4)
  } else if m <= 8 * GIB {
    base.min(6)
  } else if m <= 16 * GIB {
    base.min(8)
  } else {
    base
  };
  mem_capped.clamp(MIN_POOL_PROCS, MAX_POOL_PROCS)
}

#[must_use]
pub fn default_max_lsp_procs() -> usize {
  let res = read_host_resources();
  compute_default_max_lsp_procs(res.logical_cores, res.effective_mem_bytes())
}

/// Parses the unified cgroup v2 directory path from `/proc/self/cgroup`, confined under `/sys/fs/cgroup`.
#[must_use]
pub fn parse_cgroup_v2_dir(raw: &str) -> Option<PathBuf> {
  if raw.as_bytes().contains(&0) {
    return None;
  }
  let mut matched: Option<&str> = None;
  for line in raw.lines() {
    if let Some(rest) = line.strip_prefix("0::") {
      if matched.is_some() {
        return None;
      }
      matched = Some(rest.trim_end_matches('\r'));
    }
  }
  let rel = matched?;
  let after_root = rel.strip_prefix('/')?;
  let root = Path::new("/sys/fs/cgroup");
  let mut out = root.to_path_buf();
  if !after_root.is_empty() {
    let mut depth = 0usize;
    for seg in after_root.split('/') {
      if seg.is_empty() {
        continue;
      }
      if seg == "."
        || seg == ".."
        || seg.contains('\\')
        || seg.chars().any(char::is_control)
      {
        return None;
      }
      depth += 1;
      if depth > MAX_CGROUP_DEPTH {
        return None;
      }
      out.push(seg);
    }
  }
  out.starts_with(root).then_some(out)
}

#[must_use]
pub fn parse_cgroup_v2_max(raw: &str) -> Option<u64> {
  if raw.as_bytes().contains(&0) {
    return None;
  }
  let trimmed = raw.trim();
  if trimmed.is_empty() || trimmed == "max" {
    return None;
  }
  trimmed.parse::<u64>().ok()
}

#[must_use]
pub fn parse_cgroup_v1_limit(raw: &str, host_total: Option<u64>) -> Option<u64> {
  if raw.as_bytes().contains(&0) {
    return None;
  }
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return None;
  }
  let val = trimmed.parse::<u64>().ok()?;
  if val >= CGROUP_V1_SENTINEL_MIN || host_total.is_some_and(|t| val > t) {
    return None;
  }
  Some(val)
}

#[must_use]
pub fn parse_meminfo(raw: &str) -> (Option<u64>, Option<u64>) {
  if raw.as_bytes().contains(&0) {
    return (None, None);
  }
  let (mut total, mut avail) = (None, None);
  for line in raw.lines() {
    let Some((key, rest)) = line.split_once(':') else { continue };
    let val_kb = rest
      .split_whitespace()
      .next()
      .and_then(|tok| tok.parse::<u64>().ok())
      .and_then(|kb| kb.checked_mul(1024));
    match key.trim() {
      "MemTotal" => total = val_kb,
      "MemAvailable" => avail = val_kb,
      _ => {}
    }
  }
  (total, avail)
}

#[must_use]
pub fn parse_proc_status_vmrss_bytes(raw: &str) -> Option<u64> {
  if raw.as_bytes().contains(&0) {
    return None;
  }
  for line in raw.lines() {
    let Some(rest) = line.strip_prefix("VmRSS:") else { continue };
    return rest
      .split_whitespace()
      .next()
      .and_then(|tok| tok.parse::<u64>().ok())
      .and_then(|kb| kb.checked_mul(1024));
  }
  None
}

#[must_use]
pub fn parse_proc_version_is_wsl(raw: &str) -> bool {
  contains_ascii_ignore_case(raw.as_bytes(), b"microsoft")
    || contains_ascii_ignore_case(raw.as_bytes(), b"wsl")
}

fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
  if needle.is_empty() {
    return true;
  }
  haystack.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

#[must_use]
pub fn parse_mountinfo_is_drvfs(raw: &str, path: &Path) -> bool {
  if raw.as_bytes().contains(&0) {
    return false;
  }
  let mut best: Option<(usize, usize, bool)> = None;
  for line in raw.lines() {
    let Some((left, right)) = line.split_once(" - ") else { continue };
    let Some(raw_mount) = left.split(' ').nth(4) else { continue };
    let Some(fstype) = right.split(' ').next() else { continue };
    let mount_str = unescape_mount_field(raw_mount);
    let mount_path = Path::new(&mount_str);
    if !path.starts_with(mount_path) {
      continue;
    }
    let comp_count = mount_path.components().count();
    let byte_len = mount_str.len();
    let is_drvfs = fstype.eq_ignore_ascii_case("9p") || fstype.eq_ignore_ascii_case("drvfs");
    let replace = match best {
      None => true,
      Some((best_comps, best_len, _)) => (comp_count, byte_len) >= (best_comps, best_len),
    };
    if replace {
      best = Some((comp_count, byte_len, is_drvfs));
    }
  }
  best.is_some_and(|(_, _, is_drvfs)| is_drvfs)
}

fn unescape_mount_field(raw: &str) -> String {
  let bytes = raw.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0usize;
  while i < bytes.len() {
    if bytes[i] == b'\\'
      && i + 3 < bytes.len()
      && matches!(bytes[i + 1], b'0'..=b'3')
      && matches!(bytes[i + 2], b'0'..=b'7')
      && matches!(bytes[i + 3], b'0'..=b'7')
    {
      let decoded = ((bytes[i + 1] - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0');
      out.push(decoded);
      i += 4;
    } else {
      out.push(bytes[i]);
      i += 1;
    }
  }
  String::from_utf8_lossy(&out).into_owned()
}

#[must_use]
pub fn filter_wsl_path_dirs(dirs: Vec<PathBuf>, wsl: bool, allow_windows_path: bool) -> Vec<PathBuf> {
  if !wsl || allow_windows_path {
    return dirs;
  }
  dirs.into_iter().filter(|d| !is_wsl_windows_mnt_dir(d)).collect()
}

fn is_wsl_windows_mnt_dir(path: &Path) -> bool {
  let mut comps = path.components();
  matches!(comps.next(), Some(Component::RootDir))
    && matches!(comps.next(), Some(Component::Normal(mnt)) if mnt == "mnt")
    && matches!(
      comps.next(),
      Some(Component::Normal(drive))
        if drive.to_str().is_some_and(|s| s.len() == 1 && s.as_bytes()[0].is_ascii_alphabetic())
    )
}

#[must_use]
pub fn detect_memory_pressure(
  res: &HostResources,
  pooled_rss_bytes: u64,
  explicit_budget_bytes: Option<u64>,
) -> Option<(u64, u64)> {
  if let Some(budget) = explicit_budget_bytes.filter(|&b| b > 0) {
    return (pooled_rss_bytes > budget).then_some((pooled_rss_bytes, budget));
  }
  if pooled_rss_bytes == 0 {
    return None;
  }
  let low_avail = matches!(
    (res.total_mem_bytes, res.avail_mem_bytes),
    (Some(total), Some(avail)) if avail < (total / 5).min(512 * MIB)
  );
  let high_cgroup = matches!(
    (res.cgroup_limit_bytes, res.cgroup_usage_bytes),
    (Some(limit), Some(usage)) if limit > 0 && u128::from(usage).saturating_mul(100) / u128::from(limit) >= 80
  );
  let half_mem = res.effective_mem_bytes().filter(|&total| total > 0 && pooled_rss_bytes > total / 2);
  if low_avail || high_cgroup || half_mem.is_some() {
    let budget = half_mem.map_or(pooled_rss_bytes, |total| (total / 2).min(pooled_rss_bytes)).max(1);
    return Some((pooled_rss_bytes, budget));
  }
  None
}

#[must_use]
pub fn is_wsl() -> bool {
  static IS_WSL: OnceLock<bool> = OnceLock::new();
  *IS_WSL.get_or_init(probe_wsl_proc_version)
}

#[cfg(target_os = "linux")]
fn read_bounded_text(path: &Path, max_bytes: u64) -> Option<String> {
  let mut f = File::open(path).ok()?;
  let mut buf = Vec::new();
  f.by_ref().take(max_bytes.saturating_add(1)).read_to_end(&mut buf).ok()?;
  if buf.len() as u64 > max_bytes {
    buf.truncate(usize::try_from(max_bytes).unwrap_or(0));
  }
  Some(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(target_os = "linux")]
fn probe_wsl_proc_version() -> bool {
  read_bounded_text(Path::new("/proc/version"), MAX_PROC_VERSION_BYTES)
    .is_some_and(|raw| parse_proc_version_is_wsl(&raw))
}

#[cfg(not(target_os = "linux"))]
fn probe_wsl_proc_version() -> bool {
  let _ = (MAX_PROC_VERSION_BYTES, MAX_MOUNTINFO_BYTES, MAX_PROC_PID_STATUS_BYTES, MAX_MEMINFO_BYTES, MAX_CGROUP_BYTES, MAX_PROC_CGROUP_BYTES);
  false
}

#[must_use]
pub fn is_drvfs_path(path: &Path) -> bool {
  #[cfg(target_os = "linux")]
  {
    read_bounded_text(Path::new("/proc/self/mountinfo"), MAX_MOUNTINFO_BYTES)
      .is_some_and(|raw| parse_mountinfo_is_drvfs(&raw, path))
  }
  #[cfg(not(target_os = "linux"))]
  {
    let _ = path;
    false
  }
}

#[must_use]
pub fn read_proc_pid_vmrss_bytes(pid: u32) -> Option<u64> {
  #[cfg(target_os = "linux")]
  {
    let path = PathBuf::from(format!("/proc/{pid}/status"));
    let raw = read_bounded_text(&path, MAX_PROC_PID_STATUS_BYTES)?;
    parse_proc_status_vmrss_bytes(&raw)
  }
  #[cfg(not(target_os = "linux"))]
  {
    let _ = pid;
    None
  }
}

#[must_use]
pub fn read_host_resources() -> HostResources {
  let cores = logical_cores();
  #[cfg(target_os = "linux")]
  {
    let (total_mem_bytes, avail_mem_bytes) = read_bounded_text(Path::new("/proc/meminfo"), MAX_MEMINFO_BYTES)
      .map_or((None, None), |raw| parse_meminfo(&raw));
    let mut cgroup_limit_bytes = None;
    let mut cgroup_usage_bytes = None;
    let cgroup_root = Path::new("/sys/fs/cgroup");
    let v2_nested = read_bounded_text(Path::new("/proc/self/cgroup"), MAX_PROC_CGROUP_BYTES)
      .and_then(|raw| parse_cgroup_v2_dir(&raw));
    let v2_entry = v2_nested
      .as_deref()
      .filter(|dir| *dir != cgroup_root)
      .and_then(|dir| read_bounded_text(&dir.join("memory.max"), MAX_CGROUP_BYTES).map(|raw| (dir, raw)))
      .or_else(|| {
        read_bounded_text(&cgroup_root.join("memory.max"), MAX_CGROUP_BYTES)
          .map(|raw| (cgroup_root, raw))
      });
    if let Some((cg_dir, v2_max)) = v2_entry {
      cgroup_limit_bytes = parse_cgroup_v2_max(&v2_max);
      if cgroup_limit_bytes.is_some() {
        cgroup_usage_bytes = read_bounded_text(&cg_dir.join("memory.current"), MAX_CGROUP_BYTES)
          .and_then(|s| s.trim().parse::<u64>().ok());
      }
    } else if let Some(v1_lim) = read_bounded_text(Path::new("/sys/fs/cgroup/memory/memory.limit_in_bytes"), MAX_CGROUP_BYTES) {
      cgroup_limit_bytes = parse_cgroup_v1_limit(&v1_lim, total_mem_bytes);
      if cgroup_limit_bytes.is_some() {
        cgroup_usage_bytes = read_bounded_text(Path::new("/sys/fs/cgroup/memory/memory.usage_in_bytes"), MAX_CGROUP_BYTES)
          .and_then(|s| s.trim().parse::<u64>().ok());
      }
    }
    HostResources {
      logical_cores: cores,
      total_mem_bytes,
      avail_mem_bytes,
      cgroup_limit_bytes,
      cgroup_usage_bytes,
    }
  }
  #[cfg(not(target_os = "linux"))]
  {
    HostResources { logical_cores: cores, ..HostResources::default() }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn cgroup_and_meminfo_parsers_handle_valid_and_adversarial_inputs() {
    assert_eq!(parse_cgroup_v2_max("max\n"), None);
    assert_eq!(parse_cgroup_v2_max("  2147483648 \n"), Some(2_147_483_648));
    assert_eq!(parse_cgroup_v2_max("-1"), None);
    assert_eq!(parse_cgroup_v2_max("999999999999999999999999999"), None);
    assert_eq!(parse_cgroup_v2_max("1024\0"), None);
    assert_eq!(parse_cgroup_v2_max(""), None);

    // Huge cgroup v1 sentinel (PAGE_COUNTER_MAX) -> None
    assert_eq!(parse_cgroup_v1_limit("9223372036854771712\n", Some(16 * GIB)), None);
    assert_eq!(parse_cgroup_v1_limit("1152921504606846976\n", None), None); // 1 << 60
    assert_eq!(parse_cgroup_v1_limit(&format!("{}\n", 32 * GIB), Some(16 * GIB)), None);
    assert_eq!(parse_cgroup_v1_limit(&format!("{}\n", 4 * GIB), Some(16 * GIB)), Some(4 * GIB));
    assert_eq!(parse_cgroup_v1_limit("not-a-number", None), None);

    let meminfo = "MemTotal:       16384000 kB\nMemFree:         1000000 kB\nMemAvailable:    8192000 kB\n";
    assert_eq!(parse_meminfo(meminfo), (Some(16_384_000 * 1024), Some(8_192_000 * 1024)));
    assert_eq!(parse_meminfo("MemTotal: 18446744073709551615 kB\n"), (None, None));
    assert_eq!(parse_meminfo("MemTotal: 100 kB\0"), (None, None));

    let status = "Name:\trust-analyzer\nState:\tS (sleeping)\nVmPeak:\t  500000 kB\nVmRSS:\t  262144 kB\nThreads:\t8\n";
    assert_eq!(parse_proc_status_vmrss_bytes(status), Some(262_144 * 1024));
    assert_eq!(parse_proc_status_vmrss_bytes("VmRSS: 18446744073709551615 kB\n"), None);
    assert_eq!(parse_proc_status_vmrss_bytes("Name: foo\n"), None);
    assert_eq!(parse_proc_status_vmrss_bytes("VmRSS: 100 kB\0"), None);
  }

  #[test]
  fn default_pool_sizing_clamps_by_cores_and_memory() {
    assert_eq!(compute_default_max_lsp_procs(2, None), 4);
    assert_eq!(compute_default_max_lsp_procs(8, None), 4);
    assert_eq!(compute_default_max_lsp_procs(16, None), 4);
    assert_eq!(compute_default_max_lsp_procs(32, None), 4);
    assert_eq!(compute_default_max_lsp_procs(4, Some(64 * GIB)), 4);
    assert_eq!(compute_default_max_lsp_procs(16, Some(64 * GIB)), 8);
    assert_eq!(compute_default_max_lsp_procs(32, Some(2 * GIB)), 2);
    assert_eq!(compute_default_max_lsp_procs(32, Some(4 * GIB)), 4);
    assert_eq!(compute_default_max_lsp_procs(32, Some(8 * GIB)), 6);
    assert_eq!(compute_default_max_lsp_procs(32, Some(16 * GIB)), 8);
    assert_eq!(compute_default_max_lsp_procs(32, Some(64 * GIB)), 12);
  }

  #[test]
  fn mountinfo_wsl_version_and_path_filtering() {
    let mountinfo = "\
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sdb rw\n\
35 22 0:29 / /mnt/c rw,noatime - 9p drvfs rw,aname=drvfs;path=C:\\;uid=1000\n\
36 35 8:2 / /mnt/c/ext4 rw,relatime - ext4 /dev/sdc rw\n\
37 22 0:30 / /mnt/my\\040drive rw,noatime - drvfs D:\\ rw\n";
    assert!(!parse_mountinfo_is_drvfs(mountinfo, Path::new("/home/user/repo")));
    assert!(parse_mountinfo_is_drvfs(mountinfo, Path::new("/mnt/c/Users/dev/proj")));
    assert!(!parse_mountinfo_is_drvfs(mountinfo, Path::new("/mnt/c_other/proj")));
    assert!(!parse_mountinfo_is_drvfs(mountinfo, Path::new("/mnt/c/ext4/repo")));
    assert!(parse_mountinfo_is_drvfs(mountinfo, Path::new("/mnt/my drive/proj")));
    assert!(!parse_mountinfo_is_drvfs("malformed line\0", Path::new("/mnt/c")));

    assert!(parse_proc_version_is_wsl("Linux version 5.15.153.1-microsoft-standard-WSL2"));
    assert!(parse_proc_version_is_wsl("Linux version 6.1.0-WSL"));
    assert!(!parse_proc_version_is_wsl("Linux version 6.8.0-45-generic (Ubuntu)"));

    let dirs = vec![
      PathBuf::from("/usr/local/bin"),
      PathBuf::from("/mnt/c/Windows/System32"),
      PathBuf::from("/mnt/D/tools"),
      PathBuf::from("/mnt/c"),
      PathBuf::from("/mnt/data/bin"),
    ];
    let filtered = filter_wsl_path_dirs(dirs.clone(), true, false);
    assert_eq!(filtered, vec![PathBuf::from("/usr/local/bin"), PathBuf::from("/mnt/data/bin")]);
    assert_eq!(filter_wsl_path_dirs(dirs.clone(), false, false), dirs);
    assert_eq!(filter_wsl_path_dirs(dirs.clone(), true, true), dirs);
  }

  #[test]
  fn memory_pressure_triggers_for_explicit_budget_and_linux_thresholds() {
    let healthy = HostResources {
      logical_cores: 8,
      total_mem_bytes: Some(16 * GIB),
      avail_mem_bytes: Some(10 * GIB),
      cgroup_limit_bytes: Some(8 * GIB),
      cgroup_usage_bytes: Some(2 * GIB),
    };
    assert_eq!(detect_memory_pressure(&healthy, 600 * MIB, None), None);
    assert_eq!(detect_memory_pressure(&healthy, 600 * MIB, Some(700 * MIB)), None);
    assert_eq!(detect_memory_pressure(&healthy, 800 * MIB, Some(700 * MIB)), Some((800 * MIB, 700 * MIB)));

    // Low host avail (< min(total/5, 512 MiB))
    let low_avail = HostResources { avail_mem_bytes: Some(256 * MIB), ..healthy };
    assert!(detect_memory_pressure(&low_avail, 400 * MIB, None).is_some());

    // Cgroup >= 80%
    let high_cg = HostResources { cgroup_usage_bytes: Some(6_600 * MIB), ..healthy };
    assert!(detect_memory_pressure(&high_cg, 400 * MIB, None).is_some());

    // Pooled RSS > effective_total / 2 (8 GiB / 2 = 4 GiB)
    assert_eq!(detect_memory_pressure(&healthy, 5 * GIB, None), Some((5 * GIB, 4 * GIB)));
  }

  #[test]
  fn proc_self_cgroup_v2_parser_confines_nested_slices() {
    let expected_slice = PathBuf::from("/sys/fs/cgroup")
      .join("user.slice")
      .join("user-1000.slice")
      .join("session-1.scope");
    assert_eq!(
      parse_cgroup_v2_dir("12:memory:/docker/abc\n0::/user.slice/user-1000.slice/session-1.scope\n"),
      Some(expected_slice)
    );
    assert_eq!(parse_cgroup_v2_dir("0::/\n"), Some(PathBuf::from("/sys/fs/cgroup")));
    let deep = format!("0::/{}", vec!["a"; MAX_CGROUP_DEPTH + 1].join("/"));
    for bad in [
      "",
      "1:name=systemd:/foo\n",
      "0::relative/path\n",
      "0::/user.slice/../../etc\n",
      "0::/user.slice/./sub\n",
      "0::/user.slice\\evil\n",
      "0::/user.slice\0evil\n",
      "0::/a\n0::/b\n",
      deep.as_str(),
    ] {
      assert_eq!(parse_cgroup_v2_dir(bad), None, "must reject {bad:?}");
    }
  }
}
