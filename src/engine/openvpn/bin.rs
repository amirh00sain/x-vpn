//! Finding (and, on desktop, unpacking) the `openvpn` binary.
//!
//! Looked for, in this order: the unpacked embedded bundle (build with `--features embed-openvpn`;
//! `sidecar/openvpn-bundle.tar.gz` holds `openvpn[.exe]` with its libraries, plus `tapctl.exe` and `drivers/` on
//! Windows; CI builds it), `$X_VPN_OPENVPN_DIR`, the Android native library dir (`libOpenvpn.so`), the folder of the executable, then `PATH` (so a system install, e.g. Linux's `apt
//! install openvpn`, is found without needing the bundle at all).
//!
//! Same shape as `custom::bin` (which does this for `xray`) — see that file for the reasoning behind each
//! lookup location.

use std::path::{Path, PathBuf};

#[cfg(all(feature = "embed-openvpn", not(target_os = "android")))]
static BUNDLE: &[u8] = include_bytes!("../../../sidecar/openvpn-bundle.tar.gz");

#[cfg(all(feature = "embed-openvpn", not(target_os = "android")))]
async fn unpack(store_root: &Path) -> Option<PathBuf> {
    let dest = store_root.join(format!("openvpn-bundle-{}", BUNDLE.len()));
    if dest.join(".ok").exists() {
        return Some(dest);
    }
    let d = dest.clone();
    let base = store_root.to_path_buf();
    let r = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        if let Ok(rd) = std::fs::read_dir(&base) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().starts_with("openvpn-bundle-") {
                    let _ = std::fs::remove_dir_all(e.path());
                }
            }
        }
        std::fs::create_dir_all(&d)?;
        let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(BUNDLE));
        ar.set_preserve_permissions(true);
        ar.unpack(&d)?;
        std::fs::write(d.join(".ok"), "1")
    })
    .await;
    matches!(r, Ok(Ok(()))).then_some(dest)
}

#[cfg(not(all(feature = "embed-openvpn", not(target_os = "android"))))]
async fn unpack(_store_root: &Path) -> Option<PathBuf> {
    None
}

fn exe(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

fn roots(extra: Option<&Path>) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = Vec::new();
    // the copy built into the app comes first, so it never depends on what is installed on the system
    if let Some(e) = extra {
        v.push(e.to_path_buf());
    }
    if let Ok(d) = std::env::var("X_VPN_OPENVPN_DIR") {
        v.push(PathBuf::from(d));
    }
    #[cfg(target_os = "android")]
    if let Some(d) = crate::platform::android::native_lib_dir() {
        v.push(d);
    }
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
        v.push(dir);
    }
    // Windows: the official OpenVPN installer (it also installs the TUN driver openvpn.exe needs)
    #[cfg(windows)]
    for var in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"] {
        if let Some(pf) = std::env::var_os(var) {
            v.push(PathBuf::from(pf).join("OpenVPN").join("bin"));
        }
    }
    v
}

#[cfg(unix)]
fn make_exec(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755));
}
#[cfg(not(unix))]
fn make_exec(_: &Path) {}

pub async fn find(store_root: &Path) -> Result<PathBuf, String> {
    let bundle = unpack(store_root).await;
    let names = ["openvpn", "libOpenvpn.so"];
    for root in roots(bundle.as_deref()) {
        for sub in ["", "openvpn"] {
            for n in names {
                let p = root.join(sub).join(exe(n));
                if p.is_file() {
                    make_exec(&p);
                    return Ok(p);
                }
            }
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        for d in std::env::split_paths(&path) {
            let p = d.join(exe("openvpn"));
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    Err(if cfg!(feature = "embed-openvpn") {
        "Can't unpack the built-in OpenVPN: check free disk space and that the app's data folder is writable".to_string()
    } else if cfg!(windows) {
        "This build has no built-in OpenVPN (build with --features embed-openvpn), and none is installed on this PC".to_string()
    } else {
        "This build has no built-in OpenVPN (build with --features embed-openvpn), and none is installed on this system"
            .to_string()
    })
}
