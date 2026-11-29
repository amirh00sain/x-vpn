//! Small on-disk state: Tor data dirs (cached consensus), last working route, bridge list.

use super::bridges::Bridge;
use std::path::{Path, PathBuf};

/// Bridges shipped with the app. Fill `bridges/builtin.txt` (see README).
const BUILTIN: &str = include_str!("../../bridges/builtin.txt");

#[cfg(windows)]
fn base() -> PathBuf {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
}

#[cfg(target_os = "android")]
fn base() -> PathBuf {
    crate::platform::android::files_dir().unwrap_or_else(std::env::temp_dir)
}

#[cfg(all(not(windows), not(target_os = "android")))]
fn base() -> PathBuf {
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(x);
    }
    match std::env::var_os("HOME") {
        Some(h) => PathBuf::from(h).join(if cfg!(target_os = "macos") {
            "Library/Application Support"
        } else {
            ".config"
        }),
        None => std::env::temp_dir(),
    }
}

pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn open() -> Self {
        let root = base().join("opera-vpn");
        let _ = std::fs::create_dir_all(root.join("data"));
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Bridges fetched from the circumvention API (see moat.rs), one per line.
    pub fn moat_cache(&self) -> PathBuf {
        self.root.join("moat_cache.txt")
    }

    pub fn save_moat(&self, lines: &[String]) {
        let _ = std::fs::write(self.moat_cache(), lines.join("\n"));
    }

    /// One Tor DataDirectory per transport, so the consensus stays cached between runs.
    pub fn data_dir(&self, name: &str) -> PathBuf {
        let clean: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        self.root.join("data").join(clean)
    }

    pub fn last_route(&self) -> Option<String> {
        std::fs::read_to_string(self.root.join("last_route.txt"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn save_last_route(&self, line: &str) {
        let _ = std::fs::write(self.root.join("last_route.txt"), line);
    }

    /// Order: your `bridges.txt`, the Moat cache, the Expert Bundle's `pt_config.json`, `bridges/builtin.txt`.
    /// Deduplicated.
    pub fn load_bridges(&self, bundle_dir: Option<&Path>) -> Vec<Bridge> {
        let user = std::fs::read_to_string(self.root.join("bridges.txt")).unwrap_or_default();
        let moat = std::fs::read_to_string(self.moat_cache()).unwrap_or_default();
        let bundled = super::bundle::builtin_bridges(bundle_dir).join("\n");
        let mut out: Vec<Bridge> = Vec::new();
        for line in [user.as_str(), moat.as_str(), bundled.as_str(), BUILTIN].iter().flat_map(|t| t.lines()) {
            if let Some(b) = Bridge::parse(line) {
                if !out.iter().any(|x| x.line == b.line) {
                    out.push(b);
                }
            }
        }
        out
    }

    /// Exists while *we* have changed the system proxy, so we only ever undo our own change.
    pub fn proxy_marker(&self) -> PathBuf {
        self.root.join("proxy-active")
    }
}
