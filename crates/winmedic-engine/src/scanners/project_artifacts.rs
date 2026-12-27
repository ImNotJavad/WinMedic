use crate::safety::verdict::SafetyVerdict;
use crate::utils::fs_utils::{is_reparse_point, scan_directory_safe};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectArtifactItem {
    pub id: String,
    pub project_name: String,
    pub project_root: String,
    pub artifact_path: String,
    pub kind_id: String,
    pub kind_label: String,
    pub marker_file: String,
    pub size_bytes: u64,
    pub project_age_days: u64,
    pub is_gitignored: bool,
    pub is_active_project: bool,
    pub verdict: SafetyVerdict,
    pub knowledge_id: Option<String>,
}

struct ArtifactSpec {
    kind_id: &'static str,
    kind_label: &'static str,
    folder_name: &'static str,
    /// Optional exact/extension marker files in the project parent dir
    markers: &'static [&'static str],
    requires_gitignore: bool,
    check_python_lockfile: bool,
    always_check_first: bool,
    knowledge_id: &'static str,
}

/// 40+ marker-verified project build artifact catalog (Purge + Ballast standard).
/// Never deletes by folder name alone — ALWAYS verifies a sibling project marker or `.gitignore`.
const ARTIFACT_CATALOG: &[ArtifactSpec] = &[
    // JavaScript / TypeScript / Web frameworks
    ArtifactSpec { kind_id: "node_modules", kind_label: "Node.js Dependencies", folder_name: "node_modules", markers: &["package.json"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_node_modules" },
    ArtifactSpec { kind_id: "nextjs", kind_label: "Next.js Build Cache", folder_name: ".next", markers: &["package.json", "next.config.js", "next.config.mjs", "next.config.ts"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "nuxt", kind_label: "Nuxt Build Output", folder_name: ".nuxt", markers: &["package.json", "nuxt.config.ts", "nuxt.config.js"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "nuxt_output", kind_label: "Nitro/Nuxt .output", folder_name: ".output", markers: &["nuxt.config.ts", "nuxt.config.js", "nitro.config.ts"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "sveltekit", kind_label: "SvelteKit Cache", folder_name: ".svelte-kit", markers: &["svelte.config.js", "package.json"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "astro", kind_label: "Astro Cache", folder_name: ".astro", markers: &["astro.config.mjs", "astro.config.ts", "package.json"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "turbo", kind_label: "Turborepo Cache", folder_name: ".turbo", markers: &["turbo.json", "package.json"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "vite", kind_label: "Vite Cache", folder_name: ".vite", markers: &["vite.config.ts", "vite.config.js", "package.json"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "parcel", kind_label: "Parcel Cache", folder_name: ".parcel-cache", markers: &["package.json"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "angular", kind_label: "Angular Cache", folder_name: ".angular", markers: &["angular.json"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "expo", kind_label: "Expo Cache", folder_name: ".expo", markers: &["app.json", "app.config.js", "package.json"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "nx", kind_label: "Nx Build Cache", folder_name: ".nx", markers: &["nx.json"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "docusaurus", kind_label: "Docusaurus Cache", folder_name: ".docusaurus", markers: &["docusaurus.config.js", "docusaurus.config.ts"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "wrangler", kind_label: "Cloudflare Wrangler State", folder_name: ".wrangler", markers: &["wrangler.toml", "wrangler.jsonc", "wrangler.json"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "vercel_out", kind_label: "Vercel Local Output", folder_name: ".vercel", markers: &["package.json"], requires_gitignore: true, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "storybook", kind_label: "Storybook Static Build", folder_name: "storybook-static", markers: &["package.json"], requires_gitignore: true, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "coverage", kind_label: "Test Coverage Output", folder_name: "coverage", markers: &["package.json", "pyproject.toml", "Cargo.toml"], requires_gitignore: true, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    // .gitignore-verified generic build outputs (NEVER deleted unless proven ignored by .gitignore!)
    ArtifactSpec { kind_id: "dist_ignored", kind_label: "Compiled dist/ (.gitignore)", folder_name: "dist", markers: &["package.json", "pyproject.toml", "tsconfig.json"], requires_gitignore: true, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "out_ignored", kind_label: "Compiled out/ (.gitignore)", folder_name: "out", markers: &["package.json", "next.config.js", "next.config.mjs", "next.config.ts"], requires_gitignore: true, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "build_ignored", kind_label: "Build Output (.gitignore)", folder_name: "build", markers: &["package.json", "build.gradle", "build.gradle.kts", "CMakeLists.txt", "pubspec.yaml", "pyproject.toml"], requires_gitignore: true, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    // Rust & JVM
    ArtifactSpec { kind_id: "rust_target", kind_label: "Rust Cargo target/", folder_name: "target", markers: &["Cargo.toml"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_rust_target" },
    ArtifactSpec { kind_id: "maven_target", kind_label: "Maven target/", folder_name: "target", markers: &["pom.xml"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "sbt_target", kind_label: "Scala sbt target/", folder_name: "target", markers: &["build.sbt"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "gradle_local", kind_label: "Project .gradle Cache", folder_name: ".gradle", markers: &["build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    // .NET / C# / F#
    ArtifactSpec { kind_id: "dotnet_bin", kind_label: ".NET bin/ Output", folder_name: "bin", markers: &["*.csproj", "*.fsproj", "*.vbproj"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "dotnet_obj", kind_label: ".NET obj/ Intermediates", folder_name: "obj", markers: &["*.csproj", "*.fsproj", "*.vbproj"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    // Python (with lockfile verification!)
    ArtifactSpec { kind_id: "py_dot_venv", kind_label: "Python Virtual Env (.venv)", folder_name: ".venv", markers: &["INNER:pyvenv.cfg"], requires_gitignore: false, check_python_lockfile: true, always_check_first: false, knowledge_id: "artifact_python_venv" },
    ArtifactSpec { kind_id: "py_venv", kind_label: "Python Virtual Env (venv)", folder_name: "venv", markers: &["INNER:pyvenv.cfg"], requires_gitignore: false, check_python_lockfile: true, always_check_first: false, knowledge_id: "artifact_python_venv" },
    ArtifactSpec { kind_id: "py_pycache", kind_label: "Python __pycache__", folder_name: "__pycache__", markers: &["*.py"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "py_pytest", kind_label: "pytest Cache", folder_name: ".pytest_cache", markers: &["INNER:CACHEDIR.TAG", "pyproject.toml", "pytest.ini"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "py_mypy", kind_label: "mypy Type Cache", folder_name: ".mypy_cache", markers: &["INNER:CACHEDIR.TAG", "pyproject.toml", "mypy.ini"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "py_ruff", kind_label: "Ruff Linter Cache", folder_name: ".ruff_cache", markers: &["INNER:CACHEDIR.TAG", "pyproject.toml", "ruff.toml"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "py_tox", kind_label: "tox Test Envs", folder_name: ".tox", markers: &["tox.ini", "pyproject.toml"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "py_nox", kind_label: "nox Test Envs", folder_name: ".nox", markers: &["noxfile.py"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    // Mobile, Flutter, Swift, Elixir, Zig, Haskell, Infra, PHP, Game Engines
    ArtifactSpec { kind_id: "dart_tool", kind_label: "Flutter/Dart .dart_tool", folder_name: ".dart_tool", markers: &["pubspec.yaml"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "cocoapods", kind_label: "CocoaPods Pods/", folder_name: "Pods", markers: &["Podfile"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "elixir_build", kind_label: "Elixir _build/", folder_name: "_build", markers: &["mix.exs"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "elixir_deps", kind_label: "Elixir deps/", folder_name: "deps", markers: &["mix.exs"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "zig_cache", kind_label: "Zig .zig-cache", folder_name: ".zig-cache", markers: &["build.zig"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "zig_out", kind_label: "Zig zig-out/", folder_name: "zig-out", markers: &["build.zig"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "terraform", kind_label: "Terraform Providers (.terraform)", folder_name: ".terraform", markers: &["*.tf"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "cmake_debug", kind_label: "CMake Build (cmake-build-debug)", folder_name: "cmake-build-debug", markers: &["CMakeLists.txt"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "cmake_release", kind_label: "CMake Build (cmake-build-release)", folder_name: "cmake-build-release", markers: &["CMakeLists.txt"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "php_vendor", kind_label: "Composer vendor/", folder_name: "vendor", markers: &["composer.json"], requires_gitignore: false, check_python_lockfile: false, always_check_first: true, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "unity_temp", kind_label: "Unity Temp/", folder_name: "Temp", markers: &["ProjectSettings"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
    ArtifactSpec { kind_id: "unreal_intermediate", kind_label: "Unreal Intermediate/", folder_name: "Intermediate", markers: &["*.uproject"], requires_gitignore: false, check_python_lockfile: false, always_check_first: false, knowledge_id: "artifact_build_generic" },
];

fn dir_matches_marker(project_root: &Path, artifact_dir: &Path, marker: &str) -> Option<String> {
    if let Some(inner) = marker.strip_prefix("INNER:") {
        if artifact_dir.join(inner).exists() {
            return Some(inner.to_string());
        }
        return None;
    }
    if let Some(ext) = marker.strip_prefix("*.") {
        if let Ok(rd) = fs::read_dir(project_root) {
            for ent in rd.flatten() {
                if let Some(e) = ent.path().extension() {
                    if e.eq_ignore_ascii_case(ext) {
                        return Some(ent.file_name().to_string_lossy().to_string());
                    }
                }
            }
        }
        return None;
    }
    if project_root.join(marker).exists() {
        Some(marker.to_string())
    } else {
        None
    }
}

/// Checks if `folder_name` is explicitly listed in `.gitignore` in `project_root` or an ancestor `.gitignore`.
pub fn is_folder_gitignored(project_root: &Path, folder_name: &str) -> bool {
    let target = folder_name.trim_matches('/').to_lowercase();
    let mut cur = Some(project_root);
    for _ in 0..4 {
        let Some(dir) = cur else { break };
        let gi = dir.join(".gitignore");
        if let Ok(content) = fs::read_to_string(&gi) {
            for raw_line in content.lines() {
                let line = raw_line.trim();
                if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
                    continue;
                }
                let cleaned = line
                    .trim_start_matches('/')
                    .trim_start_matches("**/")
                    .trim_end_matches('/')
                    .trim_end_matches("/*")
                    .to_lowercase();
                if cleaned == target {
                    return true;
                }
            }
        }
        if dir.join(".git").exists() {
            break;
        }
        cur = dir.parent();
    }
    false
}

fn has_python_reproducible_manifest(project_root: &Path) -> bool {
    for lock in [
        "uv.lock",
        "poetry.lock",
        "Pipfile.lock",
        "pdm.lock",
        "requirements.txt",
        "requirements-dev.txt",
        "pyproject.toml",
        "environment.yml",
    ] {
        if project_root.join(lock).exists() {
            return true;
        }
    }
    false
}

/// Directories skipped when estimating project source recency (build outputs & VCS blobs).
fn is_ignored_staleness_dir(name_low: &str, artifact_folder_low: &str) -> bool {
    name_low == artifact_folder_low
        || matches!(
            name_low,
            ".git"
                | "node_modules"
                | "target"
                | ".next"
                | ".nuxt"
                | ".output"
                | "dist"
                | "build"
                | "out"
                | ".venv"
                | "venv"
                | "vendor"
                | ".gradle"
                | "bin"
                | "obj"
                | "__pycache__"
                | ".cache"
                | "pods"
                | ".terraform"
                | ".dart_tool"
                | "coverage"
                | ".turbo"
                | ".vite"
                | ".svelte-kit"
                | ".astro"
                | ".angular"
                | ".nx"
                | "intermediate"
        )
}

/// Computes newest source/config/git activity time inside `project_root` recursively
/// (bounded to depth 4 and 400 entries, skipping heavy artifact folders) so NTFS projects
/// with recent edits inside `src/`/`app/`/`lib/`/`packages/` or recent Git commits are NEVER
/// misclassified as stale!
fn newest_project_activity_time(project_root: &Path, artifact_folder_name: &str) -> Option<SystemTime> {
    let artifact_low = artifact_folder_name.to_lowercase();
    let mut newest: Option<SystemTime> = project_root.metadata().ok().and_then(|m| m.modified().ok());
    let mut bump = |t: SystemTime| {
        if newest.map(|cur| t > cur).unwrap_or(true) {
            newest = Some(t);
        }
    };

    // Fast O(1) Git activity probes (captures commits, checkouts, pulls, staging)
    let dot_git = project_root.join(".git");
    if dot_git.is_dir() {
        for rel in ["HEAD", "index", "FETCH_HEAD", "COMMIT_EDITMSG", r"logs\HEAD"] {
            if let Ok(m) = dot_git.join(rel).metadata().and_then(|md| md.modified()) {
                bump(m);
            }
        }
    }

    // Bounded recursive walk across source folders (src, app, lib, packages, etc.)
    let mut it = WalkDir::new(project_root)
        .max_depth(4)
        .follow_links(false)
        .into_iter();
    let mut visited = 0usize;
    while let Some(ent_res) = it.next() {
        let Ok(ent) = ent_res else {
            continue;
        };
        if ent.depth() == 0 {
            continue;
        }
        let p = ent.path();
        if ent.file_type().is_dir() {
            let name_low = ent.file_name().to_string_lossy().to_lowercase();
            if is_reparse_point(p) || is_ignored_staleness_dir(&name_low, &artifact_low) {
                it.skip_current_dir();
                continue;
            }
        }
        if let Some(m) = ent.metadata().ok().and_then(|md| md.modified().ok()) {
            bump(m);
        }
        visited += 1;
        if visited >= 400 {
            break;
        }
    }

    newest
}

/// Computes project staleness in days based on newest recursive source/config/git activity
/// in `project_root` (excluding build artifact folders).
fn project_staleness_days(project_root: &Path, artifact_folder_name: &str) -> u64 {
    newest_project_activity_time(project_root, artifact_folder_name)
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .map(|d| d.as_secs() / 86400)
        .unwrap_or(0)
}

/// Removes duplicate and nested child roots (e.g. keeps `C:\Code` and drops `C:\Code\SubProject`)
/// so overlapping `extra_roots` never scan or double-count the same artifact twice.
fn deduplicate_nested_roots(roots: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut pairs: Vec<(String, PathBuf)> = roots
        .into_iter()
        .map(|r| {
            let norm = crate::utils::fs_utils::strip_extended_path_prefix(&r)
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_lowercase();
            (norm, r)
        })
        .filter(|(n, _)| !n.is_empty())
        .collect();
    pairs.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));

    let mut kept_norms: Vec<String> = Vec::new();
    let mut kept_paths: Vec<PathBuf> = Vec::new();
    for (norm, orig) in pairs {
        let covered = kept_norms
            .iter()
            .any(|anc| norm == *anc || norm.starts_with(&format!("{anc}\\")));
        if !covered {
            kept_norms.push(norm);
            kept_paths.push(orig);
        }
    }
    kept_paths
}

pub fn discover_default_project_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let Ok(home) = std::env::var("USERPROFILE") else {
        return roots;
    };
    let hp = PathBuf::from(home);
    for rel in [
        r"Desktop\Code",
        r"Desktop\Projects",
        r"source\repos",
        "Projects",
        "projects",
        "Code",
        "code",
        "dev",
        "workspace",
        r"Documents\Projects",
        r"Documents\GitHub",
    ] {
        let p = hp.join(rel);
        if p.exists() && p.is_dir() && !is_reparse_point(&p) {
            roots.push(p);
        }
    }
    roots
}

pub fn scan_project_artifacts(extra_roots: &[PathBuf]) -> (Vec<ProjectArtifactItem>, Vec<String>) {
    let mut roots = discover_default_project_roots();
    for r in extra_roots {
        if r.exists() && r.is_dir() && !is_reparse_point(r) {
            roots.push(r.clone());
        }
    }
    let roots = deduplicate_nested_roots(roots);

    let root_strings: Vec<String> = roots
        .iter()
        .map(|r| r.to_string_lossy().to_string())
        .collect();

    let items = scan_project_artifacts_in_roots(&roots, 1024 * 1024);
    (items, root_strings)
}

pub fn scan_project_artifacts_in_roots(
    roots: &[PathBuf],
    min_bytes: u64,
) -> Vec<ProjectArtifactItem> {
    let dedup_roots = deduplicate_nested_roots(roots.to_vec());
    let mut candidates: Vec<(PathBuf, PathBuf, &'static ArtifactSpec, String, bool)> = Vec::new();
    let mut seen_artifacts: HashSet<String> = HashSet::new();

    for root in &dedup_roots {
        if !root.exists() || is_reparse_point(root) {
            continue;
        }
        let mut it = WalkDir::new(root)
            .max_depth(5)
            .follow_links(false)
            .into_iter();
        while let Some(ent_res) = it.next() {
            let Ok(ent) = ent_res else { continue };
            if !ent.file_type().is_dir() || ent.depth() == 0 {
                continue;
            }
            let dir = ent.path();
            if is_reparse_point(dir) {
                it.skip_current_dir();
                continue;
            }
            let name = ent.file_name().to_string_lossy().to_string();
            if name == ".git" {
                it.skip_current_dir();
                continue;
            }
            let Some(parent) = dir.parent() else { continue };

            let mut matched_spec: Option<(&'static ArtifactSpec, String, bool)> = None;
            for spec in ARTIFACT_CATALOG {
                if !name.eq_ignore_ascii_case(spec.folder_name) {
                    continue;
                }
                let marker_hit = spec
                    .markers
                    .iter()
                    .find_map(|m| dir_matches_marker(parent, dir, m));
                let Some(marker_found) = marker_hit else {
                    continue;
                };
                let ignored = is_folder_gitignored(parent, &name);
                if spec.requires_gitignore && !ignored {
                    continue;
                }
                matched_spec = Some((spec, marker_found, ignored));
                break;
            }

            if let Some((spec, marker_found, ignored)) = matched_spec {
                let art_key = crate::utils::fs_utils::strip_extended_path_prefix(dir)
                    .to_string_lossy()
                    .replace('/', "\\")
                    .trim_end_matches('\\')
                    .to_lowercase();
                if seen_artifacts.insert(art_key) {
                    candidates.push((
                        parent.to_path_buf(),
                        dir.to_path_buf(),
                        spec,
                        marker_found,
                        ignored,
                    ));
                }
                // Do not descend into matched build artifacts (e.g. nested node_modules)
                it.skip_current_dir();
            }
        }
    }

    let mut items: Vec<ProjectArtifactItem> = candidates
        .into_par_iter()
        .enumerate()
        .filter_map(|(idx, (proj_root, art_dir, spec, marker, ignored))| {
            let st = scan_directory_safe(&art_dir, None, 1);
            if st.total_bytes < min_bytes {
                return None;
            }
            let age_days = project_staleness_days(&proj_root, spec.folder_name);
            let is_active = age_days < 1;

            let verdict = if spec.check_python_lockfile
                && !has_python_reproducible_manifest(&proj_root)
            {
                SafetyVerdict::CheckFirst {
                    reason_en: "No requirements.txt, pyproject.toml, or lockfile found — verify you can recreate this venv.".to_string(),
                    reason_fa: "فایل lockfile یا requirements.txt در پروژه یافت نشد — پیش از حذف از امکان بازسازی محیط مطمئن شوید.".to_string(),
                }
            } else if spec.always_check_first {
                SafetyVerdict::CheckFirst {
                    reason_en: "Verify dependencies can be reinstalled before cleaning.".to_string(),
                    reason_fa: "پیش از پاکسازی از امکان نصب مجدد وابستگی‌ها مطمئن شوید.".to_string(),
                }
            } else if is_active {
                SafetyVerdict::CheckFirst {
                    reason_en: "Active project modified within the last 24 hours — cleaning triggers a rebuild.".to_string(),
                    reason_fa: "پروژه فعال (ویرایش‌شده در ۲۴ ساعت اخیر) — پاکسازی نیاز به بیلد مجدد ایجاد می‌کند.".to_string(),
                }
            } else {
                SafetyVerdict::Safe
            };

            let project_name = proj_root
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| proj_root.to_string_lossy().to_string());

            Some(ProjectArtifactItem {
                id: format!("art_{}_{idx}", spec.kind_id),
                project_name,
                project_root: proj_root.to_string_lossy().to_string(),
                artifact_path: art_dir.to_string_lossy().to_string(),
                kind_id: spec.kind_id.to_string(),
                kind_label: spec.kind_label.to_string(),
                marker_file: marker,
                size_bytes: st.total_bytes,
                project_age_days: age_days,
                is_gitignored: ignored,
                is_active_project: is_active,
                verdict,
                knowledge_id: Some(spec.knowledge_id.to_string()),
            })
        })
        .collect();

    items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    struct TestTempDir(PathBuf);
    impl TestTempDir {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_marker_gitignore_and_venv_lockfile_rules() {
        let tmp = TestTempDir::new("winmedic_artifacts");

        // 1. Rust project with Cargo.toml -> target/ matched
        let rust_proj = tmp.0.join("my_rust");
        fs::create_dir_all(rust_proj.join("target")).unwrap();
        fs::write(rust_proj.join("Cargo.toml"), "[package]").unwrap();
        fs::write(rust_proj.join("target\\bin.exe"), vec![1u8; 4096]).unwrap();

        // 2. Folder named `target` WITHOUT Cargo.toml/pom.xml -> MUST NOT match
        let fake_proj = tmp.0.join("photos");
        fs::create_dir_all(fake_proj.join("target")).unwrap();
        fs::write(fake_proj.join("target\\img.jpg"), vec![2u8; 4096]).unwrap();

        // 3. `dist/` WITH `.gitignore` vs WITHOUT `.gitignore`
        let web_ignored = tmp.0.join("web_ok");
        fs::create_dir_all(web_ignored.join("dist")).unwrap();
        fs::write(web_ignored.join("package.json"), "{}").unwrap();
        fs::write(web_ignored.join(".gitignore"), "dist/\n").unwrap();
        fs::write(web_ignored.join("dist\\app.js"), vec![3u8; 4096]).unwrap();

        let web_unignored = tmp.0.join("web_tracked");
        fs::create_dir_all(web_unignored.join("dist")).unwrap();
        fs::write(web_unignored.join("package.json"), "{}").unwrap();
        fs::write(web_unignored.join("dist\\app.js"), vec![4u8; 4096]).unwrap();

        // 4. `.venv` WITHOUT lockfile -> MUST downgrade to CheckFirst
        let py_nolock = tmp.0.join("py_nolock");
        fs::create_dir_all(py_nolock.join(".venv")).unwrap();
        fs::write(py_nolock.join(".venv\\pyvenv.cfg"), "home = C:\\Python").unwrap();
        fs::write(py_nolock.join(".venv\\pkg.pyd"), vec![5u8; 4096]).unwrap();

        let items = scan_project_artifacts_in_roots(std::slice::from_ref(&tmp.0), 100);
        assert!(items.iter().any(|i| i.project_name == "my_rust" && i.kind_id == "rust_target"));
        assert!(!items.iter().any(|i| i.project_name == "photos"));
        assert!(items.iter().any(|i| i.project_name == "web_ok" && i.kind_id == "dist_ignored"));
        assert!(!items.iter().any(|i| i.project_name == "web_tracked"));

        let venv = items
            .iter()
            .find(|i| i.project_name == "py_nolock")
            .expect("py_nolock .venv should be found");
        assert!(matches!(venv.verdict, SafetyVerdict::CheckFirst { .. }));
    }

    #[test]
    fn test_nested_source_edit_updates_activity_and_deduplicates_nested_roots() {
        let tmp = TestTempDir::new("winmedic_art_staleness");
        let proj = tmp.0.join("active_app");
        let nested_src = proj.join(r"src\components");
        fs::create_dir_all(&nested_src).unwrap();
        fs::create_dir_all(proj.join("node_modules")).unwrap();
        fs::write(proj.join("package.json"), "{}").unwrap();
        fs::write(proj.join(r"node_modules\dep.js"), vec![1u8; 4096]).unwrap();

        let before_root_mtime = fs::metadata(&proj).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));

        // Edit a deeply nested file inside src/components/ — on NTFS this does NOT update proj root mtime!
        let nested_file = nested_src.join("App.tsx");
        fs::write(&nested_file, b"export const App = () => null;").unwrap();
        let nested_mtime = fs::metadata(&nested_file).unwrap().modified().unwrap();

        let newest = newest_project_activity_time(&proj, "node_modules").unwrap();
        assert!(
            newest >= nested_mtime && newest > before_root_mtime,
            "newest activity time must detect nested src/ file edits!"
        );
        assert_eq!(project_staleness_days(&proj, "node_modules"), 0);

        // Passing overlapping parent + child roots must NOT produce duplicate artifacts!
        let items = scan_project_artifacts_in_roots(&[tmp.0.clone(), proj.clone()], 100);
        let hits: Vec<_> = items
            .iter()
            .filter(|i| i.project_name == "active_app")
            .collect();
        assert_eq!(hits.len(), 1, "nested roots must be deduplicated");
        assert!(hits[0].is_active_project);
    }
}
