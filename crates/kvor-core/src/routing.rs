use crate::path::AllowedRoots;
use crate::toolchain::ToolId;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const ROUTABLE_LANG_COUNT: usize = 14;

const JS_TS_TOOLS: &[ToolId] = &[ToolId::Biome, ToolId::TypeScriptLanguageServer];
const JS_TS_SEMANTIC: &[ToolId] = &[ToolId::TypeScriptLanguageServer, ToolId::Biome];
const JS_TS_FIXER: &[ToolId] = &[ToolId::Biome, ToolId::TypeScriptLanguageServer];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RouteSpec {
  pub tools: &'static [ToolId],
  pub lang: &'static str,
  pub semantic: &'static [ToolId],
  pub fixer: &'static [ToolId],
}

const fn single_route(tools: &'static [ToolId], lang: &'static str) -> RouteSpec {
  RouteSpec { tools, lang, semantic: tools, fixer: tools }
}

#[must_use]
pub fn route_path(path: &Path) -> Option<(RouteSpec, String)> {
  let ext = path.extension()?.to_str()?.to_ascii_lowercase();
  let spec = match ext.as_str() {
    "json" => single_route(&[ToolId::Tvek], "json"),
    "jsonc" => single_route(&[ToolId::Tvek], "jsonc"),
    "xml" | "xsd" | "svg" => single_route(&[ToolId::Svol], "xml"),
    "py" | "pyi" => RouteSpec {
      tools: &[ToolId::Ruff, ToolId::Ty],
      lang: "python",
      semantic: &[ToolId::Ty, ToolId::Ruff],
      fixer: &[ToolId::Ruff, ToolId::Ty],
    },
    "rs" => single_route(&[ToolId::RustAnalyzer], "rust"),
    "go" => single_route(&[ToolId::Gopls], "go"),
    "ts" | "mts" | "cts" => RouteSpec {
      tools: JS_TS_TOOLS,
      lang: "typescript",
      semantic: JS_TS_SEMANTIC,
      fixer: JS_TS_FIXER,
    },
    "tsx" => RouteSpec {
      tools: JS_TS_TOOLS,
      lang: "typescriptreact",
      semantic: JS_TS_SEMANTIC,
      fixer: JS_TS_FIXER,
    },
    "js" | "mjs" | "cjs" => RouteSpec {
      tools: JS_TS_TOOLS,
      lang: "javascript",
      semantic: JS_TS_SEMANTIC,
      fixer: JS_TS_FIXER,
    },
    "jsx" => RouteSpec {
      tools: JS_TS_TOOLS,
      lang: "javascriptreact",
      semantic: JS_TS_SEMANTIC,
      fixer: JS_TS_FIXER,
    },
    "css" => single_route(&[ToolId::Biome], "css"),
    "toml" => single_route(&[ToolId::Taplo], "toml"),
    "svelte" => single_route(&[ToolId::SvelteServer], "svelte"),
    "astro" => single_route(&[ToolId::AstroLs], "astro"),
    _ => return None,
  };
  Some((spec, ext))
}

#[must_use]
pub const fn root_markers(tool: ToolId) -> &'static [&'static str] {
  match tool {
    ToolId::Tvek | ToolId::Svol => &[],
    ToolId::Ruff => &["ruff.toml", ".ruff.toml", "pyproject.toml"],
    ToolId::Ty => &["ty.toml", "pyproject.toml"],
    ToolId::RustAnalyzer => &["Cargo.toml"],
    ToolId::Gopls => &["go.mod", "go.work"],
    ToolId::Biome => &["biome.json", "biome.jsonc", "package.json"],
    ToolId::Taplo => &[".taplo.toml", "taplo.toml"],
    ToolId::TypeScriptLanguageServer => &["tsconfig.json", "jsconfig.json", "package.json"],
    ToolId::SvelteServer => &["svelte.config.js", "svelte.config.ts", "svelte.config.mjs", "tsconfig.json", "package.json"],
    ToolId::AstroLs => &["astro.config.mjs", "astro.config.ts", "astro.config.js", "tsconfig.json", "package.json"],
  }
}

#[must_use]
pub fn resolve_subroot(allowed: &AllowedRoots, workspace_root: &Path, file_canon: &Path, tool: ToolId) -> PathBuf {
  let markers = root_markers(tool);
  let Some(start_dir) = file_canon.parent().filter(|_| !markers.is_empty()) else {
    return workspace_root.to_path_buf();
  };
  for ancestor in start_dir.ancestors() {
    if !ancestor.starts_with(workspace_root) { break; }
    match fs::symlink_metadata(ancestor) {
      Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
      Err(e) if e.kind() == std::io::ErrorKind::NotFound && ancestor != workspace_root => continue,
      _ => break,
    }
    let has_marker = markers.iter().any(|m| fs::symlink_metadata(ancestor.join(m)).is_ok_and(|md| !md.file_type().is_symlink() && md.is_file()));
    if has_marker && let Ok(canon) = allowed.validate_workspace_dir(ancestor) && canon.starts_with(workspace_root) {
      return canon;
    }
    if ancestor == workspace_root { break; }
  }
  workspace_root.to_path_buf()
}

#[must_use]
pub fn resolve_subroot_cached<S: std::hash::BuildHasher>(
  allowed: &AllowedRoots,
  workspace_root: &Path,
  file_canon: &Path,
  tool: ToolId,
  cache: &mut HashMap<(PathBuf, ToolId), PathBuf, S>,
) -> PathBuf {
  if root_markers(tool).is_empty() {
    return workspace_root.to_path_buf();
  }
  let Some(parent) = file_canon.parent() else {
    return workspace_root.to_path_buf();
  };
  let key = (parent.to_path_buf(), tool);
  if let Some(hit) = cache.get(&key) {
    return hit.clone();
  }
  let resolved = resolve_subroot(allowed, workspace_root, file_canon, tool);
  if cache.len() < 16_384 {
    cache.insert(key, resolved.clone());
  }
  resolved
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::time::{SystemTime, UNIX_EPOCH};

  #[test]
  fn extension_table_and_subroot_confinement() -> Result<(), Box<dyn std::error::Error>> {
    let py = route_path(Path::new("pkg/mod.pyi")).ok_or("pyi")?.0;
    assert_eq!((py.tools, py.lang, py.semantic, py.fixer), (&[ToolId::Ruff, ToolId::Ty][..], "python", &[ToolId::Ty, ToolId::Ruff][..], &[ToolId::Ruff, ToolId::Ty][..]));
    for (name, tool, lang) in [
      ("a.json", ToolId::Tvek, "json"), ("a.jsonc", ToolId::Tvek, "jsonc"), ("a.xsd", ToolId::Svol, "xml"),
      ("a.rs", ToolId::RustAnalyzer, "rust"), ("a.go", ToolId::Gopls, "go"),
      ("a.css", ToolId::Biome, "css"), ("Cargo.toml", ToolId::Taplo, "toml"),
      ("App.svelte", ToolId::SvelteServer, "svelte"), ("index.astro", ToolId::AstroLs, "astro"),
    ] {
      let spec = route_path(Path::new(name)).ok_or(name)?.0;
      assert_eq!((spec.tools, spec.lang), (&[tool][..], lang));
    }
    for (name, lang) in [
      ("a.ts", "typescript"), ("a.mts", "typescript"), ("a.cts", "typescript"),
      ("a.tsx", "typescriptreact"), ("A.TSX", "typescriptreact"),
      ("a.js", "javascript"), ("a.mjs", "javascript"), ("a.cjs", "javascript"),
      ("a.jsx", "javascriptreact"),
    ] {
      let spec = route_path(Path::new(name)).ok_or(name)?.0;
      assert_eq!(
        (spec.tools, spec.lang, spec.semantic, spec.fixer),
        (
          &[ToolId::Biome, ToolId::TypeScriptLanguageServer][..],
          lang,
          &[ToolId::TypeScriptLanguageServer, ToolId::Biome][..],
          &[ToolId::Biome, ToolId::TypeScriptLanguageServer][..],
        )
      );
    }
    for deferred in ["a.c", "a.h", "a.cc", "a.cpp", "a.hpp", "a.java"] {
      assert!(route_path(Path::new(deferred)).is_none(), "deferred extension {deferred} must not route");
    }

    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let root = std::env::temp_dir().join(format!("kv-rt-{}-{nonce}", std::process::id()));
    let ws = root.join("ws");
    fs::create_dir_all(ws.join("services/auth/src"))?; fs::create_dir_all(ws.join("services/go_svc/cmd"))?;
    fs::create_dir_all(ws.join("apps/web/src"))?;
    fs::write(root.join("pyproject.toml"), b"[project]\n")?;
    fs::write(ws.join("services/pyproject.toml"), b"[project]\n")?;
    fs::write(ws.join("services/auth/ruff.toml"), b"line-length = 100\n")?;
    fs::write(ws.join("apps/web/biome.json"), b"{}\n")?;
    fs::write(ws.join("apps/web/tsconfig.json"), b"{}\n")?;
    fs::write(ws.join("apps/web/svelte.config.js"), b"export default {};\n")?;
    fs::write(ws.join("apps/web/astro.config.mjs"), b"export default {};\n")?;
    fs::write(ws.join("apps/web/.taplo.toml"), b"[formatting]\n")?;

    let allowed = AllowedRoots::new([&ws])?;
    let ws_canon = allowed.validate_workspace_dir(&ws)?;
    let py_file = ws_canon.join("services/auth/src/new_dir/handler.py");
    assert_eq!(resolve_subroot(&allowed, &ws_canon, &py_file, ToolId::Ruff), ws_canon.join("services/auth"));
    assert_eq!(resolve_subroot(&allowed, &ws_canon, &py_file, ToolId::Ty), ws_canon.join("services"));
    assert_eq!(resolve_subroot(&allowed, &ws_canon, &py_file, ToolId::Tvek), ws_canon);
    let web_file = ws_canon.join("apps/web/src/index.ts");
    for tool in [ToolId::Biome, ToolId::TypeScriptLanguageServer, ToolId::SvelteServer, ToolId::AstroLs, ToolId::Taplo] {
      assert_eq!(resolve_subroot(&allowed, &ws_canon, &web_file, tool), ws_canon.join("apps/web"));
    }

    let outside_cfg = root.join("outside_go.mod");
    fs::write(&outside_cfg, b"module evil\n")?;
    #[cfg(windows)] let _ = std::os::windows::fs::symlink_file(&outside_cfg, ws_canon.join("services/go_svc/go.mod"));
    #[cfg(unix)] let _ = std::os::unix::fs::symlink(&outside_cfg, ws_canon.join("services/go_svc/go.mod"));
    assert_eq!(resolve_subroot(&allowed, &ws_canon, &ws_canon.join("services/go_svc/cmd/main.go"), ToolId::Gopls), ws_canon);
    let _ = fs::remove_dir_all(&root);
    Ok(())
  }
}
