//! Finding (and, on desktop, unpacking) the `xray` binary the Custom type runs.
//!
//! Looked for, in this order: `$X_VPN_XRAY_DIR`, the Android native library dir (`libXray.so`), the unpacked
//! embedded bundle (build with `--features embed-xray`; `sidecar/xray-bundle.tar.gz` holds `xray[.exe]`),
//! the folder of the executable, then `PATH`.

use std::path::{Path, PathBuf};

#[cfg(feature = "embed-xray")]
static BUNDLE: &[u8] = include_bytes!("../../../sidecar/xray-bundle.tar.gz");

#[cfg(all(feature = "embed-xray", not(target_os = "android")))]
async fn unpack(store_root: &Path) -> Option<PathBuf> {
    let dest = store_root.join(format!("xray-bundle-{}", BUNDLE.len()));
    if dest.join(".ok").exists() {
        return Some(dest);
    }
    let d = dest.clone();
    let base = store_root.to_path_buf();
    let r = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        if let Ok(rd) = std::fs::read_dir(&base) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().starts_with("xray-bundle-") {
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

#[cfg(not(all(feature = "embed-xray", not(target_os = "android"))))]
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
    if let Ok(d) = std::env::var("X_VPN_XRAY_DIR") {
        v.push(PathBuf::from(d));
    }
    #[cfg(target_os = "android")]
    if let Some(d) = crate::platform::android::native_lib_dir() {
        v.push(d);
    }
    if let Some(e) = extra {
        v.push(e.to_path_buf());
    }
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
        v.push(dir);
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
    let names = ["xray", "libXray.so"];
    for root in roots(bundle.as_deref()) {
        for sub in ["", "xray"] {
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
            let p = d.join(exe("xray"));
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    Err("Can't find the xray binary (build with --features embed-xray, put xray next to the app, or set X_VPN_XRAY_DIR)".to_string())
}
