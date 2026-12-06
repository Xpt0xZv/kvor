#![forbid(unsafe_code)]
use kvor_core::{ToolId, resolve_tool};
use kvor_json::{JsonValue, parse_json_bytes};
use std::{fs, path::PathBuf, process::Command, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};

struct Tmp(PathBuf);
impl Tmp {
  fn new() -> std::io::Result<Self> {
    let p = std::env::temp_dir().join(format!("kv-e2e-{}-{}", std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos())));
    fs::create_dir_all(&p)?; Ok(Self(p))
  }
}
impl Drop for Tmp { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

#[test]
fn cli_doctor_check_batch_tvek_and_cwd_decoy_e2e() -> Result<(), Box<dyn std::error::Error>> {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let doc = Command::new(bin).args(["doctor", "--json"]).output()?;
  assert_eq!((doc.status.code(), parse_json_bytes(&doc.stdout)?.get("tools").and_then(JsonValue::as_array).map(<[JsonValue]>::len)), (Some(0), Some(4)));
  let root = Tmp::new()?;
  let ws = root.0.join("ws"); fs::create_dir_all(&ws)?;
  fs::write(ws.join("ok.json"), "{\"valid\":[1,2]}\n")?; fs::write(ws.join("bad.json"), "{\"broken\": }\n")?; fs::write(root.0.join("out_secret_host.json"), "{}\n")?;
  let esc = Command::new(bin).current_dir(&ws).args(["check", "../out_secret_host.json", "--json"]).output()?;
  let esc_j = parse_json_bytes(&esc.stdout)?;
  assert_eq!((esc.status.code(), esc_j.get("code").and_then(JsonValue::as_str)), (Some(2), Some("path_error")));
  assert!(!esc_j.get("message").and_then(JsonValue::as_str).unwrap_or("").contains("out_secret_host"));

  if resolve_tool(ToolId::Tvek).is_some() {
    let c0 = Command::new(bin).current_dir(&ws).args(["check", "ok.json", "--json"]).output()?;
    assert_eq!((c0.status.code(), parse_json_bytes(&c0.stdout)?.get("error_count").and_then(JsonValue::as_u64)), (Some(0), Some(0)));
    let c1 = Command::new(bin).current_dir(&ws).args(["check", "bad.json", "--json"]).output()?;
    assert!(c1.status.code() == Some(1) && parse_json_bytes(&c1.stdout)?.get("error_count").and_then(JsonValue::as_u64).unwrap_or(0) >= 1);

    let bws = root.0.join("batch"); fs::create_dir_all(&bws)?;
    for i in 0..24 { fs::write(bws.join(format!("f{i:02}.json")), format!("{{\"idx\":{i}}}\n"))?; }
    fs::write(bws.join("f24.json"), "{\"broken\": }\n")?;
    let t0 = Instant::now();
    let cb = Command::new(bin).current_dir(&bws).args(["check", ".", "--json"]).output()?;
    let elapsed = t0.elapsed();
    let jb = parse_json_bytes(&cb.stdout)?;
    assert_eq!((cb.status.code(), jb.get("checked_files").and_then(JsonValue::as_u64)), (Some(1), Some(25)));
    assert!(jb.get("error_count").and_then(JsonValue::as_u64).unwrap_or(0) >= 1);
    assert!(elapsed < Duration::from_millis(2500), "25-file batch took {elapsed:?}");
  }

  let home = root.0.join("h"); fs::create_dir_all(&home)?;
  fs::write(ws.join("tvek.cmd"), "@exit /b 99\r\n")?; fs::copy(bin, ws.join(if cfg!(windows) { "tvek.exe" } else { "tvek" }))?;
  let p = Command::new(bin).current_dir(&ws).env("PATH", ".").env("USERPROFILE", &home).env("HOME", &home).args(["check", "ok.json", "--json"]).output()?;
  assert_eq!((p.status.code(), parse_json_bytes(&p.stdout)?.get("code").and_then(JsonValue::as_str)), (Some(2), Some("tool_not_installed")));
  Ok(())
}
