//! Opening external links (Telegram / GitHub) with the OS default handler.

#[cfg(not(target_os = "android"))]
pub fn open_url(url: &str) {
    let _ = open::that(url);
}

#[cfg(target_os = "android")]
pub fn open_url(url: &str) {
    let _ = android_open(url);
}

#[cfg(target_os = "android")]
fn android_open(url: &str) -> Result<(), String> {
    android::with_env(|env, ctx| open_with(env, ctx, url))
}

#[cfg(target_os = "android")]
fn open_with(env: &mut jni::JNIEnv, activity: &jni::objects::JObject, url: &str) -> jni::errors::Result<()> {
    use jni::objects::JValue;
    let jurl = env.new_string(url)?;
    let uri = env
        .call_static_method(
            "android/net/Uri",
            "parse",
            "(Ljava/lang/String;)Landroid/net/Uri;",
            &[JValue::Object(&jurl)],
        )?
        .l()?;
    let action = env.new_string("android.intent.action.VIEW")?;
    let intent = env.new_object(
        "android/content/Intent",
        "(Ljava/lang/String;Landroid/net/Uri;)V",
        &[JValue::Object(&action), JValue::Object(&uri)],
    )?;
    // FLAG_ACTIVITY_NEW_TASK: safe whether the context is an Activity or the Application.
    env.call_method(
        &intent,
        "addFlags",
        "(I)Landroid/content/Intent;",
        &[JValue::Int(0x1000_0000)],
    )?;
    env.call_method(
        activity,
        "startActivity",
        "(Landroid/content/Intent;)V",
        &[JValue::Object(&intent)],
    )?;
    Ok(())
}

/// Android bridge: app directories and the VpnService (android/XVpn.kt, package dev.dioxus.main).
#[cfg(target_os = "android")]
pub mod android {
    use jni::{
        objects::{JClass, JObject, JString, JValue},
        JNIEnv, JavaVM,
    };
    use std::{path::PathBuf, sync::OnceLock};

    const CLASS: &str = "dev.dioxus.main.XVpn";

    /// The JavaVM and the *Application* context, captured once while the first activity is alive.
    ///
    /// Swiping the app out of Recents destroys the activity, and tao then calls `ndk_context::release_android_context()`
    /// and drops its reference to the activity. Everything that still went through `ndk_context` afterwards (the
    /// bridge-list refresh, the VpnService calls, ...) panicked or used a dead activity reference on an engine
    /// thread, which took the process and the VPN down. The Application context lives as long as the process, so
    /// the engine keeps working with no activity at all.
    struct AppCtx {
        vm: JavaVM,
        app: jni::objects::GlobalRef,
    }

    static APP: OnceLock<AppCtx> = OnceLock::new();

    fn app_ctx() -> Result<&'static AppCtx, String> {
        if let Some(c) = APP.get() {
            return Ok(c);
        }
        let ctx = std::panic::catch_unwind(ndk_context::android_context)
            .map_err(|_| "no Android context (the activity is gone)".to_string())?;
        let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }.map_err(|e| e.to_string())?;
        let app = {
            let mut env = vm.attach_current_thread().map_err(|e| e.to_string())?;
            let activity = unsafe { JObject::from_raw(ctx.context().cast()) };
            let r = env
                .call_method(&activity, "getApplicationContext", "()Landroid/content/Context;", &[])
                .and_then(|v| v.l())
                .and_then(|o| env.new_global_ref(o));
            if r.is_err() {
                let _ = env.exception_clear();
            }
            r.map_err(|e| e.to_string())?
        };
        let _ = APP.set(AppCtx { vm, app });
        APP.get().ok_or_else(|| "Android context unavailable".to_string())
    }

    /// Call once at start-up, while the activity exists (main() does): captures the Application context.
    pub fn init() {
        let _ = app_ctx();
        let _ = dirs();
    }

    /// Runs `f` on a JNI-attached thread with the Application context. A pending Java exception is cleared on error.
    pub(crate) fn with_env<R>(f: impl FnOnce(&mut JNIEnv, &JObject) -> jni::errors::Result<R>) -> Result<R, String> {
        let c = app_ctx()?;
        let mut env = c.vm.attach_current_thread().map_err(|e| e.to_string())?;
        let r = f(&mut env, c.app.as_obj());
        if r.is_err() {
            let _ = env.exception_clear();
        }
        r.map_err(|e| e.to_string())
    }

    /// Called on the UI thread when the event loop is being destroyed (activity swiped out of Recents). While the VPN
    /// is on it never returns, so tao never reaches `process::exit` and nothing of the process is torn down; opening
    /// the app again starts a fresh UI thread that picks the running connection up. With the VPN off it returns and
    /// the process ends as before.
    pub fn park_if_vpn_on() {
        if crate::engine::engine_port().is_some() {
            crate::applog::info("android", "UI closed (swiped from Recents); the VPN keeps running in the background");
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
    }

    /// Android: when the UI is swiped out of Recents, Dioxus ends its event loop and tao calls `std::process::exit`,
    /// which would kill Tor, the tunnel and the VPN. While the VPN is on, this atexit hook never returns, so the
    /// process (and the foreground VpnService) stays; reopening the app starts a fresh UI that picks the running
    /// connection up. With the VPN off the process exits normally.
    ///
    /// Registered at the first successful connect (not at start-up): atexit handlers run last-registered-first, so
    /// this one runs before the handlers libraries registered while loading, and nothing is torn down under the VPN.
    pub fn keep_process_while_vpn_on() {
        extern "C" fn hook() {
            if crate::engine::engine_port().is_some() {
                crate::applog::info("android", "UI closed (swiped from Recents); the VPN keeps running in the background");
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(3600));
                }
            }
        }
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| unsafe {
            libc::atexit(hook);
        });
    }

    /// App classes are not visible to `FindClass` from a native thread; go through the activity's loader.
    fn app_class<'a>(env: &mut JNIEnv<'a>, activity: &JObject) -> jni::errors::Result<JClass<'a>> {
        let loader = env
            .call_method(activity, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
            .l()?;
        let name = env.new_string(CLASS)?;
        let cls = env
            .call_method(
                &loader,
                "loadClass",
                "(Ljava/lang/String;)Ljava/lang/Class;",
                &[JValue::Object(&name)],
            )?
            .l()?;
        Ok(JClass::from(cls))
    }

    static DIRS: OnceLock<Option<(PathBuf, PathBuf)>> = OnceLock::new();

    fn dirs() -> Option<&'static (PathBuf, PathBuf)> {
        DIRS.get_or_init(|| {
            with_env(|env, act| {
                let f = env.call_method(act, "getFilesDir", "()Ljava/io/File;", &[])?.l()?;
                let p = env
                    .call_method(&f, "getAbsolutePath", "()Ljava/lang/String;", &[])?
                    .l()?;
                let files: String = env.get_string(&JString::from(p))?.into();
                let ai = env
                    .call_method(act, "getApplicationInfo", "()Landroid/content/pm/ApplicationInfo;", &[])?
                    .l()?;
                let n = env.get_field(&ai, "nativeLibraryDir", "Ljava/lang/String;")?.l()?;
                let native: String = env.get_string(&JString::from(n))?.into();
                Ok((PathBuf::from(files), PathBuf::from(native)))
            })
            .ok()
        })
        .as_ref()
    }

    /// `Context.getFilesDir()`: where we keep Tor's data.
    pub fn files_dir() -> Option<PathBuf> {
        dirs().map(|d| d.0.clone())
    }

    /// `ApplicationInfo.nativeLibraryDir`: libTor.so, libLyrebird.so, ... live here and can be exec'd.
    pub fn native_lib_dir() -> Option<PathBuf> {
        dirs().map(|d| d.1.clone())
    }

    /// Colours the Android status and navigation bars for the app's theme (dark or light). Called when the theme
    /// changes in the web UI; see `XVpn.setSystemBars` in android/XVpn.kt.
    pub fn set_system_bars(dark: bool) {
        let _ = with_env(|env, act| {
            let cls = app_class(env, act)?;
            env.call_static_method(&cls, "setSystemBars", "(Z)V", &[JValue::Bool(dark as u8)])?
                .v()
        });
    }

    pub fn vpn_needs_permission() -> Result<bool, String> {
        with_env(|env, act| {
            let cls = app_class(env, act)?;
            env.call_static_method(&cls, "needsPermission", "(Landroid/content/Context;)Z", &[JValue::Object(act)])?
                .z()
        })
    }

    pub fn vpn_request_permission() -> Result<(), String> {
        with_env(|env, act| {
            let cls = app_class(env, act)?;
            env.call_static_method(&cls, "requestPermission", "(Landroid/content/Context;)V", &[JValue::Object(act)])?
                .v()
        })
    }

    /// 0 = still waiting for the dialog, 1 = granted, -1 = denied.
    pub fn vpn_permission_state() -> Result<i32, String> {
        with_env(|env, act| {
            let cls = app_class(env, act)?;
            env.call_static_method(&cls, "permissionState", "()I", &[])?.i()
        })
    }

    /// Installed apps that have a launcher icon, as (package, label), sorted by label. Our own app is left out.
    pub fn list_apps() -> Result<Vec<(String, String)>, String> {
        let text = with_env(|env, act| {
            let cls = app_class(env, act)?;
            let obj = env
                .call_static_method(&cls, "listApps", "(Landroid/content/Context;)Ljava/lang/String;", &[JValue::Object(act)])?
                .l()?;
            let js = JString::from(obj);
            let s: String = env.get_string(&js)?.into();
            Ok(s)
        })?;
        Ok(text
            .lines()
            .filter_map(|l| {
                let (pkg, label) = l.split_once('\t')?;
                Some((pkg.to_string(), label.to_string()))
            })
            .collect())
    }

    /// Sends the per-app choice to Android: 0 all apps, 1 only these apps, 2 all apps except these.
    pub fn set_app_filter(mode: i32, pkgs: &[String]) -> Result<(), String> {
        with_env(|env, act| {
            let cls = app_class(env, act)?;
            let string_cls = env.find_class("java/lang/String")?;
            let arr = env.new_object_array(pkgs.len() as i32, string_cls, JObject::null())?;
            for (i, p) in pkgs.iter().enumerate() {
                let js = env.new_string(p)?;
                env.set_object_array_element(&arr, i as i32, &js)?;
            }
            env.call_static_method(
                &cls,
                "setAppFilter",
                "(I[Ljava/lang/String;)V",
                &[JValue::Int(mode), JValue::Object(&arr)],
            )?
            .v()
        })
    }

    pub fn vpn_start() -> Result<(), String> {
        // The saved per-app choice goes to Android before the VPN is established (see appsel.rs).
        let (mode, pkgs) = crate::appsel::load_saved();
        let _ = set_app_filter(mode, &pkgs);
        with_env(|env, act| {
            let cls = app_class(env, act)?;
            env.call_static_method(&cls, "start", "(Landroid/content/Context;)V", &[JValue::Object(act)])?
                .v()
        })
    }

    pub fn vpn_stop() -> Result<(), String> {
        with_env(|env, act| {
            let cls = app_class(env, act)?;
            env.call_static_method(&cls, "stop", "(Landroid/content/Context;)V", &[JValue::Object(act)])?
                .v()
        })
    }

    /// The TUN file descriptor, or -1 while the interface isn't up.
    pub fn vpn_fd() -> Result<i32, String> {
        with_env(|env, act| {
            let cls = app_class(env, act)?;
            env.call_static_method(&cls, "fd", "()I", &[])?.i()
        })
    }

    /// HTTPS GET done by the Kotlin side (`XVpn.httpGet`); `socks_port` routes it through Tor's SOCKS5
    /// listener. Blocking: call it from `spawn_blocking`. Returns the body (an error string if it failed).
    pub fn http_get(url: &str, socks_port: Option<u16>, timeout_ms: i32) -> Result<String, String> {
        with_env(|env, act| {
            let cls = app_class(env, act)?;
            let jurl = env.new_string(url)?;
            let port = socks_port.map(|p| p as i32).unwrap_or(0);
            let s = env
                .call_static_method(
                    &cls,
                    "httpGet",
                    "(Ljava/lang/String;II)Ljava/lang/String;",
                    &[JValue::Object(&jurl), JValue::Int(port), JValue::Int(timeout_ms)],
                )?
                .l()?;
            let out: String = env.get_string(&JString::from(s))?.into();
            Ok(out)
        })
        .and_then(|body| if body.is_empty() { Err("empty answer".to_string()) } else { Ok(body) })
    }

    /// Downloads the update APK with the Kotlin side (`XVpn.downloadApk`); blocking. Returns the file path.
    pub fn download_apk(url: &str, socks_port: Option<u16>) -> Result<String, String> {
        with_env(|env, act| {
            let cls = app_class(env, act)?;
            let jurl = env.new_string(url)?;
            let port = socks_port.map(|p| p as i32).unwrap_or(0);
            let s = env
                .call_static_method(
                    &cls,
                    "downloadApk",
                    "(Landroid/content/Context;Ljava/lang/String;I)Ljava/lang/String;",
                    &[JValue::Object(act), JValue::Object(&jurl), JValue::Int(port)],
                )?
                .l()?;
            let out: String = env.get_string(&JString::from(s))?.into();
            Ok(out)
        })
        .and_then(|r| match r.strip_prefix("ERR:") {
            Some(e) => Err(e.to_string()),
            None => Ok(r),
        })
    }

    /// 0..=100 while `download_apk` runs.
    pub fn download_progress() -> Result<i32, String> {
        with_env(|env, act| {
            let cls = app_class(env, act)?;
            env.call_static_method(&cls, "downloadProgress", "()I", &[])?.i()
        })
    }

    /// Hands the APK to PackageInstaller; the system then shows its own confirmation dialog.
    pub fn install_apk(path: &str) -> Result<(), String> {
        let err = with_env(|env, act| {
            let cls = app_class(env, act)?;
            let jp = env.new_string(path)?;
            let s = env
                .call_static_method(
                    &cls,
                    "installApk",
                    "(Landroid/content/Context;Ljava/lang/String;)Ljava/lang/String;",
                    &[JValue::Object(act), JValue::Object(&jp)],
                )?
                .l()?;
            let out: String = env.get_string(&JString::from(s))?.into();
            Ok(out)
        })?;
        if err.is_empty() { Ok(()) } else { Err(err) }
    }

    pub fn vpn_error() -> Result<String, String> {
        with_env(|env, act| {
            let cls = app_class(env, act)?;
            let s = env.call_static_method(&cls, "error", "()Ljava/lang/String;", &[])?.l()?;
            let out: String = env.get_string(&JString::from(s))?.into();
            Ok(out)
        })
    }

    /// Opens Android's system certificate installer with our MITM CA (DER).
    /// The user confirms in the system dialog; no root and no silent install.
    pub fn ca_install(name: &str, der: &[u8]) -> Result<(), String> {
        with_env(|env, act| {
            let cls = app_class(env, act)?;
            let jname = env.new_string(name)?;
            let arr = env.new_byte_array(der.len() as i32)?;
            let signed: Vec<i8> = der.iter().map(|&b| b as i8).collect();
            env.set_byte_array_region(&arr, 0, &signed)?;
            let jarr = JObject::from(arr);
            env.call_static_method(
                &cls,
                "installCa",
                "(Landroid/content/Context;Ljava/lang/String;[B)V",
                &[JValue::Object(act), JValue::Object(&jname), JValue::Object(&jarr)],
            )?
            .v()
        })
    }

    /// True when the CA is in Android's user trust store (checked, not assumed).
    pub fn ca_installed(der: &[u8]) -> Result<bool, String> {
        with_env(|env, act| {
            let cls = app_class(env, act)?;
            let arr = env.new_byte_array(der.len() as i32)?;
            let signed: Vec<i8> = der.iter().map(|&b| b as i8).collect();
            env.set_byte_array_region(&arr, 0, &signed)?;
            let jarr = JObject::from(arr);
            env.call_static_method(&cls, "isCaInstalled", "([B)Z", &[JValue::Object(&jarr)])?.z()
        })
    }

    /// 0 = never asked, 1 = installer shown, -1 = cancelled.
    #[allow(dead_code)]
    pub fn ca_install_state() -> Result<i32, String> {
        with_env(|env, act| {
            let cls = app_class(env, act)?;
            env.call_static_method(&cls, "caInstallState", "()I", &[])?.i()
        })
    }

    /// Opens the Firefox Account sign-in WebView activity (`XVpn.fxaOpen`).
    pub fn fxa_open() -> Result<(), String> {
        with_env(|env, act| {
            let cls = app_class(env, act)?;
            env.call_static_method(&cls, "fxaOpen", "(Landroid/content/Context;)V", &[JValue::Object(act)])?
                .v()
        })
    }

    /// `{"email":..,"sessionToken":..}` once FxA handed over the session, else "".
    pub fn fxa_result() -> Result<String, String> {
        with_env(|env, act| {
            let cls = app_class(env, act)?;
            let s = env.call_static_method(&cls, "fxaResult", "()Ljava/lang/String;", &[])?.l()?;
            let out: String = env.get_string(&JString::from(s))?.into();
            Ok(out)
        })
    }

    /// True when the sign-in window was closed without a session.
    pub fn fxa_closed() -> Result<bool, String> {
        with_env(|env, act| {
            let cls = app_class(env, act)?;
            env.call_static_method(&cls, "fxaClosed", "()Z", &[])?.z()
        })
    }

    /// Closes the sign-in window (tokens are saved, or the sign-in was cancelled).
    pub fn fxa_close() -> Result<(), String> {
        with_env(|env, act| {
            let cls = app_class(env, act)?;
            env.call_static_method(&cls, "fxaClose", "()V", &[])?.v()
        })
    }
}
