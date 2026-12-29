//! Opportunistic CWD / Git / `$PATH` Shadow Index for 0 ms client-side tab-completion.
//!
//! Server calls [`build_shadow_delta`] on `OSC 7` / `OSC 133;D` and pushes compact deltas
//! on Tier-5; client applies them to [`ShadowIndex`] and resolves `cd`, `ls`, `cat`,
//! `git checkout`/`switch`, and `$PATH` executables in 0 ms locally.

use crate::PtyError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Default maximum `$CWD` entries scanned per delta (whitepaper §4.3).
pub const DEFAULT_MAX_CWD_ENTRIES: usize = 2_000;
/// Cap on `$PATH` executables to keep deltas bounded even on huge developer workstations.
const MAX_PATH_EXECUTABLES: usize = 8_000;
/// Maximum recursion depth when walking `.git/refs/heads/*`.
const MAX_GIT_REF_DEPTH: usize = 8;

/// Single directory entry stored in a [`ShadowDelta`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ShadowEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_exec: bool,
}

/// Compact opportunistic directory, git branch, and `$PATH` snapshot pushed from server to client.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ShadowDelta {
    pub cwd: String,
    pub cwd_entries: Vec<ShadowEntry>,
    pub git_branches: Vec<String>,
    pub path_executables: Vec<String>,
}

/// Result of a 0 ms client-side tab-completion lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionResult {
    /// Replacement for the active token (longest common prefix, or full match with trailing `/` for dirs).
    pub completed_token: String,
    /// Suffix to append immediately after the user's currently typed prefix.
    pub insert_suffix: String,
    /// All matching candidates in sorted order.
    pub candidates: Vec<String>,
    /// `true` iff exactly one candidate matched.
    pub is_unique: bool,
}

/// Build a [`ShadowDelta`] for `cwd` (capped at `max_entries`, max `DEFAULT_MAX_CWD_ENTRIES` recommended),
/// scanning `$CWD`, nearest `.git/refs/heads/*` (plus `packed-refs`), and `$PATH` executables.
pub fn build_shadow_delta(cwd: &Path, max_entries: usize) -> Result<ShadowDelta, PtyError> {
    let path_env = std::env::var("PATH").ok();
    build_shadow_delta_with_path(cwd, path_env.as_deref(), max_entries)
}

/// Deterministic variant of [`build_shadow_delta`] taking an explicit `PATH` string.
pub fn build_shadow_delta_with_path(
    cwd: &Path,
    path_env: Option<&str>,
    max_entries: usize,
) -> Result<ShadowDelta, PtyError> {
    let cap = max_entries.min(DEFAULT_MAX_CWD_ENTRIES);
    let mut cwd_entries = Vec::with_capacity(cap.min(256));

    let read_dir = fs::read_dir(cwd).map_err(PtyError::Io)?;
    for entry_res in read_dir {
        if cwd_entries.len() >= cap {
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        // Follow symlink metadata cleanly for is_dir / is_exec, falling back to symlink metadata.
        let meta = fs::metadata(entry.path()).or_else(|_| entry.metadata());
        let (is_dir, is_exec) = match meta {
            Ok(m) => {
                let d = m.is_dir();
                let x = !d && (m.permissions().mode() & 0o111) != 0;
                (d, x)
            }
            Err(_) => (false, false),
        };
        cwd_entries.push(ShadowEntry {
            name,
            is_dir,
            is_exec,
        });
    }
    cwd_entries.sort();

    let git_branches = scan_git_branches(cwd);
    let path_executables = scan_path_executables(path_env);

    Ok(ShadowDelta {
        cwd: cwd.to_string_lossy().into_owned(),
        cwd_entries,
        git_branches,
        path_executables,
    })
}

/// Client-side shadow index providing **0 ms local tab-completion** with zero network or disk I/O.
#[derive(Debug, Clone, Default)]
pub struct ShadowIndex {
    cwd: String,
    cwd_entries: Vec<ShadowEntry>,
    git_branches: Vec<String>,
    path_executables: Vec<String>,
}

impl ShadowIndex {
    /// Create an empty [`ShadowIndex`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a [`ShadowIndex`] populated from an initial [`ShadowDelta`].
    #[must_use]
    pub fn from_delta(delta: ShadowDelta) -> Self {
        let mut idx = Self::new();
        idx.apply_delta(delta);
        idx
    }

    /// Apply a freshly received [`ShadowDelta`] from the server.
    pub fn apply_delta(&mut self, delta: ShadowDelta) {
        self.cwd = delta.cwd;
        self.cwd_entries = delta.cwd_entries;
        self.git_branches = delta.git_branches;
        if !delta.path_executables.is_empty() {
            self.path_executables = delta.path_executables;
        }
    }

    /// Current cached working directory.
    #[inline]
    #[must_use]
    pub fn cwd(&self) -> &str {
        &self.cwd
    }

    /// Cached `$CWD` entries.
    #[inline]
    #[must_use]
    pub fn cwd_entries(&self) -> &[ShadowEntry] {
        &self.cwd_entries
    }

    /// Cached Git branch names.
    #[inline]
    #[must_use]
    pub fn git_branches(&self) -> &[String] {
        &self.git_branches
    }

    /// Cached `$PATH` executables.
    #[inline]
    #[must_use]
    pub fn path_executables(&self) -> &[String] {
        &self.path_executables
    }

    /// Perform 0 ms local tab-completion on the current shell command `line`.
    ///
    /// Supports:
    /// - Token 0 command completion against `$PATH` executables (and `./` local executables)
    /// - `cd` / `pushd` / `rmdir` -> directory-only `$CWD` completion
    /// - `git checkout` / `switch` / `merge` / `rebase` / `branch` / `diff` / `log` -> Git branches (falling back to `$CWD` entries)
    /// - `ls` / `cat` / general commands -> `$CWD` files & directories (appending `/` for unique directories)
    #[must_use]
    pub fn complete_prefix(&self, line: &str) -> Option<CompletionResult> {
        let trimmed_start = line.trim_start();
        if trimmed_start.is_empty() {
            return None;
        }

        let ends_with_space = line.ends_with(char::is_whitespace);
        let mut tokens: Vec<&str> = trimmed_start.split_whitespace().collect();
        let active_prefix = if ends_with_space {
            ""
        } else {
            tokens.pop().unwrap_or("")
        };

        // Token 0: completing executable command name.
        if tokens.is_empty() {
            if let Some(rel) = active_prefix.strip_prefix("./") {
                return self.complete_cwd(rel, "./", |e| e.is_exec || e.is_dir);
            }
            return complete_strings(&self.path_executables, active_prefix, "", false);
        }

        let cmd = tokens[0];
        let subcmd = tokens.get(1).copied();

        // Directory-only navigation commands.
        if matches!(cmd, "cd" | "pushd" | "rmdir") {
            let (lead, stripped) = split_dot_slash(active_prefix);
            return self.complete_cwd(stripped, lead, |e| e.is_dir);
        }

        // Git branch-aware subcommands.
        if cmd == "git"
            && let Some(sub) = subcmd
            && matches!(
                sub,
                "checkout" | "co" | "switch" | "merge" | "rebase" | "branch" | "diff" | "log"
            )
            && let Some(res) = complete_strings(&self.git_branches, active_prefix, "", false)
        {
            return Some(res);
        }

        // Default (`ls`, `cat`, `vim`, etc., and git fallback): complete against `$CWD` entries.
        let (lead, stripped) = split_dot_slash(active_prefix);
        self.complete_cwd(stripped, lead, |_| true)
    }

    fn complete_cwd<F>(&self, prefix: &str, lead: &str, pred: F) -> Option<CompletionResult>
    where
        F: Fn(&ShadowEntry) -> bool,
    {
        let show_hidden = prefix.starts_with('.');
        let mut matches: Vec<(&ShadowEntry, String)> = Vec::new();

        for entry in &self.cwd_entries {
            if !pred(entry) {
                continue;
            }
            if !show_hidden && entry.name.starts_with('.') {
                continue;
            }
            if entry.name.starts_with(prefix) {
                let mut display = String::with_capacity(lead.len() + entry.name.len() + 1);
                display.push_str(lead);
                display.push_str(&entry.name);
                if entry.is_dir {
                    display.push('/');
                }
                matches.push((entry, display));
            }
        }

        if matches.is_empty() {
            return None;
        }

        let is_unique = matches.len() == 1;
        let full_prefix = format!("{lead}{prefix}");
        let completed_token = if is_unique {
            matches[0].1.clone()
        } else {
            let names: Vec<String> = matches
                .iter()
                .map(|(e, _)| format!("{lead}{}", e.name))
                .collect();
            longest_common_prefix(&names)
        };

        let insert_suffix = completed_token
            .strip_prefix(&full_prefix)
            .unwrap_or("")
            .to_owned();
        let candidates = matches.into_iter().map(|(_, d)| d).collect();

        Some(CompletionResult {
            completed_token,
            insert_suffix,
            candidates,
            is_unique,
        })
    }
}

fn split_dot_slash(prefix: &str) -> (&str, &str) {
    if let Some(rest) = prefix.strip_prefix("./") {
        ("./", rest)
    } else {
        ("", prefix)
    }
}

fn complete_strings(
    items: &[String],
    prefix: &str,
    lead: &str,
    append_slash: bool,
) -> Option<CompletionResult> {
    let mut matches: Vec<String> = items
        .iter()
        .filter(|s| s.starts_with(prefix))
        .map(|s| {
            let mut out = format!("{lead}{s}");
            if append_slash {
                out.push('/');
            }
            out
        })
        .collect();

    if matches.is_empty() {
        return None;
    }
    matches.sort();
    matches.dedup();

    let is_unique = matches.len() == 1;
    let full_prefix = format!("{lead}{prefix}");
    let completed_token = if is_unique {
        matches[0].clone()
    } else {
        longest_common_prefix(&matches)
    };
    let insert_suffix = completed_token
        .strip_prefix(&full_prefix)
        .unwrap_or("")
        .to_owned();

    Some(CompletionResult {
        completed_token,
        insert_suffix,
        candidates: matches,
        is_unique,
    })
}

fn longest_common_prefix(items: &[String]) -> String {
    let Some(first) = items.first() else {
        return String::new();
    };
    let mut prefix_len = first.len();
    for item in &items[1..] {
        let mut common = 0usize;
        for (a, b) in first.chars().zip(item.chars()) {
            if a == b {
                common += a.len_utf8();
            } else {
                break;
            }
        }
        prefix_len = prefix_len.min(common);
    }
    first[..prefix_len].to_owned()
}

/// Locate the nearest `.git` directory starting from `cwd` and walk up ancestors.
fn find_git_dir(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start);
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        if dot_git.is_dir() {
            return Some(dot_git);
        }
        if dot_git.is_file() {
            // Worktree or submodule pointer: `gitdir: <path>`.
            if let Ok(text) = fs::read_to_string(&dot_git)
                && let Some(raw) = text.trim().strip_prefix("gitdir:")
            {
                let p = Path::new(raw.trim());
                return Some(if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    dir.join(p)
                });
            }
        }
        cur = dir.parent();
    }
    None
}

fn scan_git_branches(cwd: &Path) -> Vec<String> {
    let Some(git_dir) = find_git_dir(cwd) else {
        return Vec::new();
    };
    let mut branches = BTreeSet::new();

    let heads_dir = git_dir.join("refs").join("heads");
    if heads_dir.is_dir() {
        walk_git_refs(&heads_dir, "", 0, &mut branches);
    }

    // Also inspect `.git/packed-refs` for packed local branches.
    let packed = git_dir.join("packed-refs");
    if let Ok(contents) = fs::read_to_string(packed) {
        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
                continue;
            }
            if let Some((_, refname)) = line.split_once(' ')
                && let Some(branch) = refname.strip_prefix("refs/heads/")
            {
                branches.insert(branch.to_owned());
            }
        }
    }

    branches.into_iter().collect()
}

fn walk_git_refs(dir: &Path, prefix: &str, depth: usize, out: &mut BTreeSet<String>) {
    if depth >= MAX_GIT_REF_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        let full = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let path = entry.path();
        if path.is_dir() {
            walk_git_refs(&path, &full, depth + 1, out);
        } else {
            out.insert(full);
        }
    }
}

fn scan_path_executables(path_env: Option<&str>) -> Vec<String> {
    let Some(path_str) = path_env else {
        return Vec::new();
    };
    let mut execs = BTreeSet::new();
    for dir in path_str.split(':').filter(|s| !s.is_empty()) {
        if execs.len() >= MAX_PATH_EXECUTABLES {
            break;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry_res in entries {
            if execs.len() >= MAX_PATH_EXECUTABLES {
                break;
            }
            let Ok(entry) = entry_res else {
                continue;
            };
            let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
                continue;
            };
            let Ok(meta) = fs::metadata(entry.path()) else {
                continue;
            };
            if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                execs.insert(name);
            }
        }
    }
    execs.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    fn make_temp_fixture() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "nsh_pty_shadow_test_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("scripts")).unwrap();
        fs::write(root.join("README.md"), b"hello").unwrap();
        fs::write(root.join("Cargo.toml"), b"[package]").unwrap();

        // Fake .git/refs/heads with nested branch names and packed-refs.
        fs::create_dir_all(root.join(".git/refs/heads/feat")).unwrap();
        fs::write(root.join(".git/refs/heads/main"), b"0000\n").unwrap();
        fs::write(root.join(".git/refs/heads/feat/dual-plane"), b"1111\n").unwrap();
        fs::write(
            root.join(".git/packed-refs"),
            b"# pack-refs\nabcdef1234567890 refs/heads/release/v1\n",
        )
        .unwrap();

        // Fake PATH bin dir with an executable.
        let bin = root.join("fake_bin");
        fs::create_dir_all(&bin).unwrap();
        let tool = bin.join("nsh-demo-tool");
        fs::write(&tool, b"#!/bin/sh\n").unwrap();
        let mut perms = fs::metadata(&tool).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&tool, perms).unwrap();

        root
    }

    #[test]
    fn shadow_index_scans_and_completes_in_sub_millisecond() {
        let root = make_temp_fixture();
        let fake_bin = root.join("fake_bin");
        let delta = build_shadow_delta_with_path(
            &root,
            Some(fake_bin.to_str().unwrap()),
            DEFAULT_MAX_CWD_ENTRIES,
        )
        .unwrap();

        assert!(delta.git_branches.contains(&"main".to_owned()));
        assert!(delta.git_branches.contains(&"feat/dual-plane".to_owned()));
        assert!(delta.git_branches.contains(&"release/v1".to_owned()));
        assert!(delta.path_executables.contains(&"nsh-demo-tool".to_owned()));

        let index = ShadowIndex::from_delta(delta);

        let start = Instant::now();
        // `cd sr<Tab>` -> `src/` (only directories!).
        let cd_res = index.complete_prefix("cd sr").unwrap();
        assert_eq!(cd_res.completed_token, "src/");
        assert_eq!(cd_res.insert_suffix, "c/");
        assert!(cd_res.is_unique);

        // `cd R<Tab>` -> None because README.md is a file, not a directory!
        assert!(index.complete_prefix("cd R").is_none());

        // `cat RE<Tab>` -> `README.md`.
        let cat_res = index.complete_prefix("cat RE").unwrap();
        assert_eq!(cat_res.completed_token, "README.md");
        assert_eq!(cat_res.insert_suffix, "ADME.md");
        assert!(cat_res.is_unique);

        // `ls s<Tab>` -> common prefix `s` with both `scripts/` and `src/`.
        let ls_res = index.complete_prefix("ls s").unwrap();
        assert!(!ls_res.is_unique);
        assert_eq!(ls_res.candidates, vec!["scripts/", "src/"]);

        // `git checkout feat/<Tab>` -> `feat/dual-plane`.
        let git_res = index.complete_prefix("git checkout feat/").unwrap();
        assert_eq!(git_res.completed_token, "feat/dual-plane");
        assert_eq!(git_res.insert_suffix, "dual-plane");
        assert!(git_res.is_unique);

        // `$PATH` executable completion.
        let bin_res = index.complete_prefix("nsh-demo").unwrap();
        assert_eq!(bin_res.completed_token, "nsh-demo-tool");
        assert!(bin_res.is_unique);

        // All 6 completions combined must execute well under 5 ms (0 ms local UX).
        assert!(start.elapsed().as_millis() < 5);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn enforces_max_entries_cap() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "nsh_pty_cap_test_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        for i in 0..25 {
            fs::write(dir.join(format!("file_{i:02}.txt")), b"x").unwrap();
        }
        let delta = build_shadow_delta_with_path(&dir, None, 10).unwrap();
        assert_eq!(delta.cwd_entries.len(), 10);
        let _ = fs::remove_dir_all(&dir);
    }
}
