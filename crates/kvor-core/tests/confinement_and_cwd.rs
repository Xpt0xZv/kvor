#![forbid(unsafe_code)]
use kvor_core::{
  AllowedRoots, KvorError, PathError, ToolId, ValidatedWorkspacePath, file_uri_to_path,
  path::{file_uri_to_path_with_roots, is_secret_or_vcs_path},
  has_reserved_device_name, path_to_file_uri, run_check, toolchain::resolve_tool_in_dirs,
};
use std::{fs, path::{Path, PathBuf}, process::Command, sync::atomic::{AtomicU64, Ordering}, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};

static SEQ: AtomicU64 = AtomicU64::new(1);
struct Tmp(PathBuf);
impl Tmp {
  fn new(t: &str) -> std::io::Result<Self> {
    let p = std::env::temp_dir().join(format!("kv-q-{t}-{}-{}-{}", std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos()), SEQ.fetch_add(1, Ordering::Relaxed)));
    fs::create_dir_all(&p)?; Ok(Self(p))
  }
}
impl Drop for Tmp { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

#[test]
fn confinement_traversal_junctions_secrets_and_binary() -> Result<(), Box<dyn std::error::Error>> {
  let o = Tmp::new("o")?;
  let (ws, out_f) = (o.0.join("ws"), o.0.join("secret_host_probe.json"));
  fs::create_dir_all(ws.join(".git"))?; fs::create_dir_all(ws.join(".docker"))?;
  fs::write(&out_f, "{}\n")?; fs::write(ws.join("ok.json"), "{\"a\":1}\n")?; fs::write(ws.join(".git/config"), "[core]\n")?;
  fs::write(ws.join(".docker/config.json"), "{}\n")?;
  for s in [".env", ".env.production", "private.pem", "id_rsa", "terraform.tfvars.json", "cert.p12", "client_secret_prod.json", ".env.example"] {
    fs::write(ws.join(s), "X=1\n")?;
  }
  let al = AllowedRoots::new([&ws])?;
  for p in [Path::new("../secret_host_probe.json"), out_f.as_path()] {
    let err = ValidatedWorkspacePath::resolve(&al, &ws, p).expect_err("must reject escape");
    assert!(matches!(err, PathError::OutsideWorkspace(_)));
    let msg = err.to_string();
    assert!(!msg.contains("secret_host_probe") && !msg.contains(&o.0.display().to_string()), "leaked host path: {msg}");
  }
  for d in [".git/config", ".docker/config.json", ".env", ".env.production", "private.pem", "id_rsa", "terraform.tfvars.json", "cert.p12", "client_secret_prod.json"] {
    assert!(is_secret_or_vcs_path(Path::new(d)) && matches!(ValidatedWorkspacePath::resolve(&al, &ws, Path::new(d)), Err(PathError::DeniedSecretPath(_))), "missed {d}");
  }
  assert!(ValidatedWorkspacePath::resolve(&al, &ws, Path::new(".env.example")).is_ok());

  let (esc, junc) = (o.0.join("esc_host_dir"), ws.join("junc"));
  fs::create_dir_all(&esc)?; fs::write(esc.join("leak_probe.json"), "{}\n")?;
  #[cfg(windows)] let ok_l = Command::new("cmd").args(["/C", "mklink", "/J"]).arg(&junc).arg(&esc).output().is_ok_and(|r| r.status.success());
  #[cfg(unix)] let ok_l = std::os::unix::fs::symlink(&esc, &junc).is_ok();
  if ok_l {
    let je = ValidatedWorkspacePath::resolve(&al, &ws, &junc.join("leak_probe.json")).expect_err("junction escape");
    let jm = je.to_string();
    assert!(!jm.contains("esc_host_dir") && !jm.contains("leak_probe"), "leaked target: {jm}");
    let ce = run_check(&ws, std::slice::from_ref(&junc)).expect_err("check junction");
    assert!(!ce.to_string().contains("esc_host_dir"));
  }
  let bf = ws.join("binary_zero.json"); fs::write(&bf, b"{\"a\":\"\0\"}\n")?;
  if kvor_core::resolve_tool(ToolId::Tvek).is_some() { assert!(matches!(run_check(&ws, &[bf]), Err(KvorError::BinaryOrInvalidUtf8(_)))); }
  assert!(matches!(file_uri_to_path("file:///C:/a%00.json"), Err(PathError::NullByte)) && path_to_file_uri(&ws.join("ok.json"))?.starts_with("file:///"));
  Ok(())
}

#[test]
fn windows_devices_unc_pre_io_and_cwd_planting() -> Result<(), Box<dyn std::error::Error>> {
  let t = Tmp::new("d")?;
  fs::write(t.0.join("ok.json"), "{}\n")?;
  let al = AllowedRoots::new([&t.0])?;
  let t0 = Instant::now();
  for dev in [
    "CON", "NUL.json", "COM1.json", "LPT1.xml", r"\\.\NUL", "NUL .json", "CON .json", "NUL:stream",
    r"/\.\pipe\evil", r"\\?\pipe\evil", r"\\?\GLOBALROOT\Device", r"\??\pipe\x", r"\??\UNC\198.51.100.7\share",
    "CLOCK$", "ok.json:ads",
  ] {
    assert!(has_reserved_device_name(Path::new(dev)), "missed device {dev}");
    assert!(matches!(ValidatedWorkspacePath::resolve(&al, &t.0, Path::new(dev)), Err(PathError::ReservedDeviceName(_))));
  }
  assert!(matches!(al.validate_workspace_dir(Path::new(r"\??\UNC\198.51.100.7\share")), Err(PathError::ReservedDeviceName(_))));
  assert!(matches!(al.validate_workspace_dir(Path::new(r"\\198.51.100.7\share")), Err(PathError::OutsideAllowedRoots(_))));
  for unc in [r"\\198.51.100.7\share\a.json", "//198.51.100.7/share/a.json"] {
    assert!(matches!(ValidatedWorkspacePath::resolve(&al, &t.0, Path::new(unc)), Err(PathError::OutsideAllowedRoots(_))));
    assert!(matches!(run_check(&t.0, &[PathBuf::from(unc)]), Err(KvorError::Path(PathError::OutsideAllowedRoots(_)))));
  }
  for uri in ["file://198.51.100.7/share/a.json", "file:////198.51.100.7/share/a.json"] {
    assert!(matches!(file_uri_to_path(uri), Err(PathError::InvalidUri(_))));
    assert!(matches!(file_uri_to_path_with_roots(uri, Some(&al)), Err(PathError::InvalidUri(_))));
  }
  assert!(t0.elapsed() < Duration::from_millis(20), "pre-I/O check took {:?}", t0.elapsed());

  if cfg!(windows) {
    for bad_uri in ["file:///c:../x.json", "file:///C:evil.json", "file:///foo.json"] {
      assert!(matches!(file_uri_to_path(bad_uri), Err(PathError::InvalidUri(_))), "accepted {bad_uri}");
    }
  }

  for d in ["tvek.exe", "tvek.cmd", "tvek.bat", "tvek"] { fs::write(t.0.join(d), b"x")?; }
  assert!(resolve_tool_in_dirs(ToolId::Tvek, Some(Path::new(".")), &[PathBuf::new(), PathBuf::from(".")]).is_none());
  Ok(())
}
