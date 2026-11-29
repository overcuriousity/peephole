//! Concatenates the CSS layers into one embedded stylesheet, stamps the
//! asset URLs with a content hash, and bakes the release version and the
//! source commit in, and lists the signature rules (`rules/*.toml`) and
//! the evidence catalogues (`rules/evidence/*.toml`) the binary embeds.
use std::path::Path;
use std::process::Command;

/// A build step's outcome; the message names the file it failed on.
type Step = Result<(), String>;

fn main() -> Step {
    build_stylesheet()?;
    stamp_assets();
    embed_rules()?;
    embed_evidence()?;
    // The build's name: the commit for rolling builds, the tag for versioned
    // releases (both set by CI), "dev" otherwise.
    println!("cargo:rerun-if-env-changed=PEEPHOLE_VERSION");
    let version = std::env::var("PEEPHOLE_VERSION").unwrap_or_else(|_| "dev".into());
    println!("cargo:rustc-env=PEEPHOLE_VERSION={version}");
    println!("cargo:rustc-env=PEEPHOLE_COMMIT={}", commit());
    Ok(())
}

/// A cargo-set environment variable.
fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|e| format!("{name}: {e}"))
}

/// The commit the binary is built from (12 hex digits): `PEEPHOLE_COMMIT`,
/// else `GITHUB_SHA` (CI), else `git rev-parse HEAD`, else "unknown" (a
/// source tree without git).
fn commit() -> String {
    println!("cargo:rerun-if-env-changed=PEEPHOLE_COMMIT");
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    let git = |args: &[&str]| -> Option<String> {
        let out = Command::new("git").args(args).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let full = std::env::var("PEEPHOLE_COMMIT")
        .ok()
        .or_else(|| std::env::var("GITHUB_SHA").ok())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            // Rebuild when HEAD moves (a commit, a checkout): the reflog grows
            // with every move, the branch ref may be packed. Only existing
            // files: cargo reruns the script every time for a missing one.
            let mut watch = vec![
                "HEAD".to_string(),
                "logs/HEAD".to_string(),
                "packed-refs".to_string(),
            ];
            watch.extend(git(&["symbolic-ref", "-q", "HEAD"]));
            for p in &watch {
                if let Some(path) = git(&["rev-parse", "--git-path", p])
                    && Path::new(&path).exists()
                {
                    println!("cargo:rerun-if-changed={path}");
                }
            }
            git(&["rev-parse", "HEAD"])
        });
    match full {
        Some(s) if s.chars().all(|c| c.is_ascii_hexdigit()) => s.chars().take(12).collect(),
        _ => "unknown".into(),
    }
}

/// `assets/app.css` = `assets/css/*.css` in filename order (numeric prefixes
/// order the cascade: tokens first). Generated and gitignored.
fn build_stylesheet() -> Step {
    println!("cargo:rerun-if-changed=assets/css");
    let dir = Path::new("assets/css");
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map_err(|e| format!("assets/css: {e}"))?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".css"))
        .collect();
    names.sort();
    let mut out = String::new();
    for name in &names {
        let body = std::fs::read_to_string(dir.join(name))
            .map_err(|e| format!("assets/css/{name}: {e}"))?;
        out.push_str(&format!("/* ===== {name} ===== */\n{body}\n"));
    }
    let dest = Path::new("assets/app.css");
    // Only write when changed: cargo watches this file's mtime.
    if std::fs::read_to_string(dest).ok().as_deref() != Some(out.as_str()) {
        std::fs::write(dest, &out).map_err(|e| format!("assets/app.css: {e}"))?;
    }
    Ok(())
}

/// FNV-1a over the files pages reference by URL. Cache-busting query stamp.
fn stamp_assets() {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for name in [
        "assets/app.css",
        "assets/js/app.js",
        "assets/js/charts.js",
        "assets/js/linkgraph.js",
        "assets/js/theme.js",
        "assets/world.svg",
    ] {
        println!("cargo:rerun-if-changed={name}");
        for b in std::fs::read(name).unwrap_or_default() {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    println!("cargo:rustc-env=ASSET_STAMP={h:x}");
}

/// `$OUT_DIR/builtin_rules.rs`: an array expression of `(name, text)` for
/// every `rules/*.toml` (regular, not hidden), in name order, each text by
/// `include_str!` so rustc tracks the file too. `classify::rules::BUILTIN`
/// includes it; unit tests check that the rules parse and validate.
fn embed_rules() -> Step {
    println!("cargo:rerun-if-changed=rules");
    let manifest = env("CARGO_MANIFEST_DIR")?;
    let dir = Path::new(&manifest).join("rules");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .map_err(|e| format!("rules/: {e}"))?
        .filter_map(|e| e.ok())
        .filter(|e| std::fs::metadata(e.path()).is_ok_and(|m| m.is_file()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".toml") && !n.starts_with('.'))
        .collect();
    names.sort();
    if names.is_empty() {
        return Err(format!("no rules in {}", dir.display()));
    }
    let mut out = String::from("&[\n");
    for name in &names {
        let path = dir.join(name);
        out.push_str(&format!(
            "    ({name:?}, include_str!({:?})),\n",
            path.to_str()
                .ok_or_else(|| format!("{}: not UTF-8", path.display()))?
        ));
    }
    out.push_str("]\n");
    let dest = Path::new(&env("OUT_DIR")?).join("builtin_rules.rs");
    std::fs::write(dest, out).map_err(|e| format!("builtin_rules.rs: {e}"))
}

/// The evidence catalogues (`rules/evidence/*.toml`, see
/// `store::evidence`) by name. A file added there is built in without a
/// code change (the AS-type list, when one is bundled).
fn embed_evidence() -> Step {
    let manifest = env("CARGO_MANIFEST_DIR")?;
    let dir = Path::new(&manifest).join("rules").join("evidence");
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .map_err(|e| format!("rules/evidence/: {e}"))?
        .filter_map(|e| e.ok())
        .filter(|e| std::fs::metadata(e.path()).is_ok_and(|m| m.is_file()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".toml") && !n.starts_with('.'))
        .collect();
    names.sort();
    let mut out = String::from("&[\n");
    for name in &names {
        let path = dir.join(name);
        out.push_str(&format!(
            "    ({name:?}, include_str!({:?})),\n",
            path.to_str()
                .ok_or_else(|| format!("{}: not UTF-8", path.display()))?
        ));
    }
    out.push_str("]\n");
    let dest = Path::new(&env("OUT_DIR")?).join("builtin_evidence.rs");
    std::fs::write(dest, out).map_err(|e| format!("builtin_evidence.rs: {e}"))
}
