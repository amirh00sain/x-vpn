package dev.dioxus.main

import android.annotation.SuppressLint
import android.app.Activity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.ParcelFileDescriptor
import android.provider.MediaStore
import android.provider.Settings
import android.widget.Toast
import android.webkit.JavascriptInterface
import android.webkit.WebView
import android.webkit.WebViewClient

/**
 * Static entry points the Rust side calls over JNI (src/platform.rs, module `android`).
 *
 * The VpnService only creates the TUN interface and hands its file descriptor to Rust, where tun2proxy
 * forwards it to the SOCKS5 listener that Tor opens on 127.0.0.1. Nothing here sets a system proxy.
 */
object XVpn {
    @Volatile private var permission = 0          // 0 = pending, 1 = granted, -1 = denied
    @Volatile private var pfd: ParcelFileDescriptor? = null
    @Volatile private var lastError = ""
    @Volatile private var caState = 0             // 0 = never asked, 1 = installer shown, -1 = cancelled

    // ---- System bars follow the app theme (the web UI reports light / dark, see THEME_JS in main.rs) ----
    @Volatile private var mainActivity: Activity? = null
    @Volatile private var darkTheme = true

    /** Called by MainActivity.onCreate: remembers the activity and paints the bars with the last known theme. */
    @JvmStatic fun attachMain(a: Activity) {
        mainActivity = a
        applySystemBars(a, darkTheme)
    }

    /** Called by MainActivity.onDestroy. */
    @JvmStatic fun detachMain(a: Activity) {
        if (mainActivity === a) mainActivity = null
    }

    /** Called from Rust (platform::android::set_system_bars) whenever the theme changes. */
    @JvmStatic fun setSystemBars(dark: Boolean) {
        darkTheme = dark
        val a = mainActivity ?: return
        a.runOnUiThread { applySystemBars(a, dark) }
    }

    /** Status and navigation bars take the page background; the icons are dark on a light bar and light on a dark one. */
    @JvmStatic fun applySystemBars(a: Activity, dark: Boolean) {
        try {
            val color = android.graphics.Color.parseColor(if (dark) "#06070a" else "#f3f7ff")
            a.window.statusBarColor = color
            a.window.navigationBarColor = color
            val v = a.window.decorView
            val light = android.view.View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
            v.systemUiVisibility = if (dark) v.systemUiVisibility and light.inv() else v.systemUiVisibility or light
        } catch (_: Exception) {}
    }

    // ---- Per-app VPN choice (Settings -> App). Mode: 0 all apps, 1 only these apps, 2 all apps except these ----
    @Volatile private var appMode = 0
    @Volatile private var appPkgs: Array<String> = arrayOf()

    @JvmStatic fun setAppFilter(mode: Int, pkgs: Array<String>) {
        appMode = mode
        appPkgs = pkgs
    }

    /** Launcher apps as "package<TAB>label" lines, sorted by label. Our own app is left out. */
    @JvmStatic fun listApps(ctx: Context): String {
        val pm = ctx.packageManager
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val seen = HashSet<String>()
        val rows = ArrayList<Pair<String, String>>()
        for (ri in pm.queryIntentActivities(intent, 0)) {
            val pkg = ri.activityInfo.packageName
            if (pkg == ctx.packageName || !seen.add(pkg)) continue
            val label = ri.loadLabel(pm).toString().replace('\t', ' ').replace('\n', ' ')
            rows.add(Pair(pkg, label))
        }
        return rows.sortedBy { it.second.lowercase() }.joinToString("\n") { "${it.first}\t${it.second}" }
    }

    /**
     * Puts the per-app choice on the VPN builder. Our own app is always left out (Tor and its transports are children of
     * this app and must reach the internet directly). "Only these apps" with an empty list falls back to all apps,
     * because an empty allow-list would send nothing through the VPN.
     */
    @JvmStatic fun applyAppRules(b: VpnService.Builder, self: String) {
        val mode = if (appMode != 0 && appPkgs.isEmpty()) 0 else appMode
        when (mode) {
            1 -> for (p in appPkgs) {
                try { b.addAllowedApplication(p) } catch (_: Exception) {}
            }
            2 -> {
                b.addDisallowedApplication(self)
                for (p in appPkgs) {
                    if (p == self) continue
                    try { b.addDisallowedApplication(p) } catch (_: Exception) {}
                }
            }
            else -> b.addDisallowedApplication(self)
        }
    }

    @JvmStatic fun needsPermission(ctx: Context): Boolean = VpnService.prepare(ctx) != null

    @JvmStatic fun requestPermission(ctx: Context) {
        permission = 0
        val i = Intent(ctx, VpnPermissionActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        ctx.startActivity(i)
    }

    @JvmStatic fun permissionState(): Int = permission

    /**
     * Installs the MITM CA into the *user* trust store (no root; the user always confirms in system UI).
     *  - Android 10 and older: KeyChain's install screen takes the certificate straight from the intent
     *    (the extra is "CERT"; the old literal "x509" was ignored, so the screen asked for a name and then
     *    reported "certificate not installed").
     *  - Android 11+: the system refuses CA installs from an intent. So the .crt is saved to Downloads and
     *    the Security settings open; the user picks Install a certificate > CA certificate > the file.
     */
    @JvmStatic fun installCa(ctx: Context, name: String, der: ByteArray) {
        caState = 0
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                val where = saveCaToDownloads(ctx, der)
                openCaSettings(ctx, where)
                caState = 1
            } else {
                val i = Intent(ctx, CaInstallActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                i.putExtra("name", name)
                i.putExtra("der", der)
                ctx.startActivity(i)
            }
        } catch (e: Exception) {
            lastError = e.message ?: e.toString()
            caState = -1
        }
    }

    /** Writes the CA to Downloads/X-VPN-MITM-CA.crt (MediaStore, no storage permission) and returns a label. */
    private fun saveCaToDownloads(ctx: Context, der: ByteArray): String {
        val file = "X-VPN-MITM-CA.crt"
        val res = ctx.contentResolver
        val dl = MediaStore.Downloads.EXTERNAL_CONTENT_URI
        // drop an older copy so the picker shows exactly one file
        try {
            res.delete(dl, "${MediaStore.MediaColumns.DISPLAY_NAME}=? AND ${MediaStore.MediaColumns.OWNER_PACKAGE_NAME}=?",
                arrayOf(file, ctx.packageName))
        } catch (_: Exception) {}
        val v = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, file)
            put(MediaStore.MediaColumns.MIME_TYPE, "application/x-x509-ca-cert")
            put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
        }
        val uri = res.insert(dl, v) ?: throw IllegalStateException("Could not save the certificate to Downloads")
        res.openOutputStream(uri)?.use { it.write(der) } ?: throw IllegalStateException("Could not write the certificate")
        return "Downloads/$file"
    }

    private fun openCaSettings(ctx: Context, where: String) {
        android.os.Handler(android.os.Looper.getMainLooper()).post {
            Toast.makeText(ctx,
                "Saved to $where. Settings > Install a certificate > CA certificate > pick it (name: X-VPN MITM CA).",
                Toast.LENGTH_LONG).show()
        }
        val tries = listOf(
            Intent("com.android.settings.TRUSTED_CREDENTIALS_USER"),
            Intent(Settings.ACTION_SECURITY_SETTINGS),
            Intent(Settings.ACTION_SETTINGS),
        )
        for (i in tries) {
            try { ctx.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); return } catch (_: Exception) {}
        }
        throw IllegalStateException("Could not open Android settings")
    }

    /** True when a certificate equal to `der` sits in the user trust store. */
    @JvmStatic fun isCaInstalled(der: ByteArray): Boolean {
        return try {
            val ks = java.security.KeyStore.getInstance("AndroidCAStore")
            ks.load(null, null)
            val en = ks.aliases()
            while (en.hasMoreElements()) {
                val a = en.nextElement()
                if (!a.startsWith("user:")) continue
                val c = ks.getCertificate(a) ?: continue
                if (c.encoded.contentEquals(der)) return true
            }
            false
        } catch (_: Exception) { false }
    }

    @JvmStatic fun caInstallState(): Int = caState

    @JvmStatic fun start(ctx: Context) {
        lastError = ""
        close()
        val i = Intent(ctx, XVpnService::class.java)
        // The service promotes itself to a foreground service (persistent notification), so Android keeps the
        // process, and with it Tor / the tunnel, alive when the app is closed or in the background.
        if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i) else ctx.startService(i)
        askBatteryExemption(ctx)
    }

    /**
     * Battery optimisation (Doze, and the stricter app killers on Android Go / Xiaomi / Samsung) can stop the VPN
     * in the background even with the foreground notification. Ask once to be left out of it; the user can say no.
     */
    @SuppressLint("BatteryLife")
    private fun askBatteryExemption(ctx: Context) {
        if (Build.VERSION.SDK_INT < 23) return
        try {
            val prefs = ctx.getSharedPreferences("xvpn", Context.MODE_PRIVATE)
            if (prefs.getBoolean("battery_asked", false)) return
            val pm = ctx.getSystemService(Context.POWER_SERVICE) as android.os.PowerManager
            if (pm.isIgnoringBatteryOptimizations(ctx.packageName)) return
            prefs.edit().putBoolean("battery_asked", true).apply()
            val req = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)
                .setData(android.net.Uri.parse("package:" + ctx.packageName))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            ctx.startActivity(req)
        } catch (_: Exception) {}
    }

    @JvmStatic fun stop(ctx: Context) {
        close()
        ctx.stopService(Intent(ctx, XVpnService::class.java))
    }

    /** The TUN fd, or -1. It stays owned by this process-side ParcelFileDescriptor; Rust must not close it. */
    @JvmStatic fun fd(): Int = pfd?.fd ?: -1

    @JvmStatic fun error(): String = lastError

    /**
     * HTTPS GET for the bridge lists (no HTTP stack in the Rust build). socksPort > 0 sends it through Tor's
     * SOCKS5 listener. Returns "" on any failure. Must not run on the main thread (Rust calls it from a worker).
     */
    @JvmStatic fun httpGet(url: String, socksPort: Int, timeoutMs: Int): String {
        return try {
            val u = java.net.URL(url)
            val conn = if (socksPort > 0) {
                u.openConnection(java.net.Proxy(java.net.Proxy.Type.SOCKS, java.net.InetSocketAddress("127.0.0.1", socksPort)))
            } else {
                u.openConnection(java.net.Proxy.NO_PROXY)
            }
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.getInputStream().bufferedReader().use { it.readText() }
        } catch (e: Exception) {
            ""
        }
    }

    @Volatile private var dlPercent = 0

    @JvmStatic fun downloadProgress(): Int = dlPercent

    /**
     * Downloads the update APK into the app's cache dir (optionally through Tor's SOCKS5 listener).
     * Returns the file path, or "ERR:<reason>". Blocking: Rust calls it from a worker thread.
     */
    @JvmStatic fun downloadApk(ctx: Context, url: String, socksPort: Int): String {
        return try {
            dlPercent = 0
            val u = java.net.URL(url)
            val proxy = if (socksPort > 0) {
                java.net.Proxy(java.net.Proxy.Type.SOCKS, java.net.InetSocketAddress("127.0.0.1", socksPort))
            } else {
                java.net.Proxy.NO_PROXY
            }
            val conn = u.openConnection(proxy) as java.net.HttpURLConnection
            conn.connectTimeout = 20000
            conn.readTimeout = 30000
            conn.instanceFollowRedirects = true
            conn.setRequestProperty("User-Agent", "x-vpn")
            if (conn.responseCode !in 200..299) return "ERR:HTTP ${conn.responseCode}"
            val total = conn.contentLengthLong
            val out = java.io.File(ctx.cacheDir, "x-vpn-update.apk")
            var got = 0L
            conn.inputStream.use { input ->
                out.outputStream().use { o ->
                    val buf = ByteArray(65536)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        o.write(buf, 0, n)
                        got += n
                        if (total > 0) dlPercent = (got * 100 / total).toInt()
                    }
                }
            }
            if ((total > 0 && got != total) || got < 1_000_000) return "ERR:download incomplete"
            dlPercent = 100
            out.absolutePath
        } catch (e: Exception) {
            "ERR:" + (e.message ?: e.toString())
        }
    }

    /**
     * Streams the APK into a PackageInstaller session and commits it; InstallReceiver then opens the system
     * confirmation dialog. Returns "" on success, else the error text.
     */
    @JvmStatic fun installApk(ctx: Context, path: String): String {
        return try {
            val installer = ctx.packageManager.packageInstaller
            val id = installer.createSession(PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL))
            val session = installer.openSession(id)
            val f = java.io.File(path)
            f.inputStream().use { input ->
                session.openWrite("x-vpn.apk", 0, f.length()).use { o ->
                    input.copyTo(o)
                    session.fsync(o)
                }
            }
            val i = Intent(ctx, InstallReceiver::class.java).setPackage(ctx.packageName)
            // The system fills in the result extras, so the PendingIntent must be mutable (Android 12+).
            val flags = PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
            val pending = PendingIntent.getBroadcast(ctx, id, i, flags)
            session.commit(pending.intentSender)
            session.close()
            ""
        } catch (e: Exception) {
            e.message ?: e.toString()
        }
    }


    // ---- Firefox Account "Sign in with browser": a WebView replaces the desktop WebKitGTK/python helper ----
    @Volatile private var fxaResult = ""      // {"email":..,"sessionToken":..} once FxA hands over the session
    @Volatile private var fxaClosed = false   // the window was closed without a session
    @Volatile internal var fxaActivity: Activity? = null

    @JvmStatic fun fxaOpen(ctx: Context) {
        fxaResult = ""
        fxaClosed = false
        val i = Intent(ctx, FxaSignInActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        ctx.startActivity(i)
    }

    @JvmStatic fun fxaResult(): String = fxaResult

    @JvmStatic fun fxaClosed(): Boolean = fxaClosed

    @JvmStatic fun fxaClose() {
        val a = fxaActivity
        if (a != null) a.runOnUiThread { try { a.finish() } catch (_: Exception) {} }
    }

    internal fun setFxaResult(r: String) { fxaResult = r }
    internal fun setFxaClosed() { if (fxaResult.isEmpty()) fxaClosed = true }

    internal fun setCaState(v: Int) { caState = v }
    internal fun setPermission(ok: Boolean) { permission = if (ok) 1 else -1 }
    internal fun setFd(p: ParcelFileDescriptor?) { pfd = p }
    internal fun setError(e: String) { lastError = e }
    internal fun close() {
        try { pfd?.close() } catch (_: Exception) {}
        pfd = null
    }
}

class XVpnService : VpnService() {
    private val channelId = "xvpn_status"

    /** Small icon for the status notification: the app icon, or a system one when the manifest has none (icon 0 throws). */
    private fun smallIcon(): Int = applicationInfo.icon.takeIf { it != 0 } ?: android.R.drawable.ic_lock_lock

    private fun notificationBuilder(): Notification.Builder =
        if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, channelId) else @Suppress("DEPRECATION") Notification.Builder(this)

    private fun statusNotification(): Notification {
        val launch = packageManager.getLaunchIntentForPackage(packageName)
        val open = launch?.let {
            PendingIntent.getActivity(this, 0, it,
                PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0))
        }
        return notificationBuilder().setContentTitle("X VPN")
            .setContentText("VPN is on. Tap to open.")
            .setSmallIcon(smallIcon())
            .setOngoing(true)
            .setContentIntent(open)
            .build()
    }

    /**
     * Android stops a service that was started with startForegroundService() unless it calls startForeground()
     * within 5 seconds, and then crashes the app. So this always runs: if the notification can't be built, a plain
     * one is used instead.
     */
    private fun goForeground() {
        if (Build.VERSION.SDK_INT >= 26) {
            try {
                val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                nm.createNotificationChannel(NotificationChannel(channelId, "VPN status", NotificationManager.IMPORTANCE_LOW))
            } catch (e: Exception) {
                XVpn.setError("channel: " + (e.message ?: e.toString()))
            }
        }
        val note = try {
            statusNotification()
        } catch (e: Exception) {
            XVpn.setError("notification: " + (e.message ?: e.toString()))
            notificationBuilder().setContentTitle("X VPN").setSmallIcon(android.R.drawable.ic_lock_lock).build()
        }
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                // FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED (VPN apps), same type as in the manifest
                startForeground(1, note, 1024)
            } else {
                startForeground(1, note)
            }
        } catch (e: Exception) {
            XVpn.setError("foreground: " + (e.message ?: e.toString()))
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        goForeground()
        try {
            val b = Builder()
                .setSession("X VPN")
                .setMtu(1500)
                .addAddress("10.111.222.1", 24)
                .addRoute("0.0.0.0", 0)
                // IPv6 goes into the tunnel too and is refused there, instead of leaking around it.
                .addAddress("fd6e:7a11:1::1", 64)
                .addRoute("::", 0)
                // Any private address: tun2proxy's virtual DNS answers every UDP/53 packet it sees.
                .addDnsServer("10.111.222.2")
            // Tor and its pluggable transports are children of this app: leave the whole app out of the
            // VPN so their own connections to bridges/relays don't loop back into the tunnel.
            XVpn.applyAppRules(b, packageName)
            val p = b.establish()
            if (p == null) XVpn.setError("VPN permission was revoked") else XVpn.setFd(p)
        } catch (e: Exception) {
            XVpn.setError(e.toString())
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        XVpn.close()
        stopForeground(true)
        stopSelf()
    }

    override fun onDestroy() {
        XVpn.close()
        try { stopForeground(true) } catch (_: Exception) {}
        super.onDestroy()
    }
}

/** Transparent activity that shows Android's "Connection request" dialog and reports the answer. */
class VpnPermissionActivity : Activity() {
    /** Android 13+: the persistent "VPN is on" notification needs POST_NOTIFICATIONS. True = a dialog is shown. */
    private fun askNotifications(): Boolean {
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission("android.permission.POST_NOTIFICATIONS") != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf("android.permission.POST_NOTIFICATIONS"), 3)
            return true
        }
        return false
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val intent = VpnService.prepare(this)
        if (intent == null) {
            XVpn.setPermission(true)
            if (!askNotifications()) finish()
        } else {
            startActivityForResult(intent, 1)
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        XVpn.setPermission(resultCode == RESULT_OK)
        if (resultCode == RESULT_OK && askNotifications()) return
        finish()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        finish()
    }
}

/**
 * Hands the CA to KeyChain's install intent. This is the documented, no-root way
 * to install a user CA: Android shows the "Install certificate" screen and the
 * user confirms. On Android 7+ apps must still opt into user CAs in their own
 * network security config — X VPN falls back to a plain tunnel for the rest.
 */
class CaInstallActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val name = intent.getStringExtra("name") ?: "X-VPN MITM CA"
        val der = intent.getByteArrayExtra("der")
        try {
            val i = android.security.KeyChain.createInstallIntent()
            i.putExtra(android.security.KeyChain.EXTRA_NAME, name)
            // The system installer reads the certificate from "CERT" (KeyChain.EXTRA_CERTIFICATE).
            if (der != null) i.putExtra(android.security.KeyChain.EXTRA_CERTIFICATE, der)
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            startActivityForResult(i, 2)
        } catch (e: Exception) {
            XVpn.setCaState(-1)
            finish()
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        XVpn.setCaState(if (resultCode == RESULT_OK) 1 else -1)
        finish()
    }
}

/** Receives PackageInstaller's result: opens the system "Update this app?" dialog, reports failures. */
class InstallReceiver : BroadcastReceiver() {
    @Suppress("DEPRECATION")
    override fun onReceive(ctx: Context, intent: Intent) {
        when (intent.getIntExtra(PackageInstaller.EXTRA_STATUS, -1)) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                val confirm = intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                if (confirm != null) {
                    confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    ctx.startActivity(confirm)
                }
            }
            PackageInstaller.STATUS_SUCCESS -> {}
            else -> XVpn.setError(intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: "install failed")
        }
    }
}


/**
 * Hosts accounts.firefox.com as Firefox desktop's sync sign-in (same WebChannel protocol as the Linux
 * WebKitGTK helper). The page handles codes and CAPTCHAs; only the `fxaccounts:login` session token is
 * captured and handed to Rust through XVpn.fxaResult().
 */
class FxaSignInActivity : Activity() {
    private var web: WebView? = null

    private val hook = """(function(){
  if(window.__xvpnFxAHooked || location.hostname !== 'accounts.firefox.com') return;
  window.__xvpnFxAHooked = true;
  var last='', lastAt=0;
  function send(e){try{
    var d=e.detail; if(typeof d==='string') d=JSON.parse(d);
    if(!d||!d.message) return;
    var p=JSON.stringify(d), n=Date.now();
    if(p===last && n-lastAt<80) return;
    last=p; lastAt=n;
    window.xvpnfxa.postMessage(p);
  }catch(_){}}
  window.addEventListener('WebChannelMessageToChrome', send);
  document.addEventListener('WebChannelMessageToChrome', send);
  window.__xvpnFxAReply=function(id,messageId,command,data){
    var d={id:id,message:{messageId:messageId,command:command,data:data}};
    var ev;
    try{ev=new CustomEvent('WebChannelMessageToContent',{detail:d});}catch(_){ev=document.createEvent('CustomEvent');ev.initCustomEvent('WebChannelMessageToContent',true,true,d);}
    window.dispatchEvent(ev);
    document.dispatchEvent(ev);
  };
})();"""

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        XVpn.fxaActivity = this
        val w = WebView(this)
        web = w
        w.settings.javaScriptEnabled = true
        w.settings.domStorageEnabled = true
        w.settings.userAgentString = "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"
        w.addJavascriptInterface(Bridge(), "xvpnfxa")
        w.webViewClient = object : WebViewClient() {
            override fun onPageStarted(view: WebView, url: String?, favicon: android.graphics.Bitmap?) {
                view.evaluateJavascript(hook, null)
            }
            override fun onPageFinished(view: WebView, url: String?) {
                view.evaluateJavascript(hook, null)
            }
        }
        setContentView(w)
        w.loadUrl("https://accounts.firefox.com/?context=fx_desktop_v3&service=sync&action=email")
    }

    private fun jsLiteral(v: Any?): String = when (v) {
        null, org.json.JSONObject.NULL -> "null"
        is String -> org.json.JSONObject.quote(v)
        else -> v.toString()
    }

    private fun reply(ident: String, mid: Any?, command: String, data: org.json.JSONObject) {
        val js = "window.__xvpnFxAReply(" + jsLiteral(ident) + "," + jsLiteral(mid) + "," +
            jsLiteral(command) + "," + data.toString() + ");"
        runOnUiThread { web?.evaluateJavascript(js, null) }
    }

    private inner class Bridge {
        @JavascriptInterface
        fun postMessage(payload: String) {
            try {
                val event = org.json.JSONObject(payload)
                val ident = event.optString("id", "")
                if (ident.isEmpty()) return
                val msg = event.optJSONObject("message") ?: return
                val command = msg.optString("command", "")
                val mid = msg.opt("messageId")
                val data = msg.optJSONObject("data") ?: org.json.JSONObject()
                when (command) {
                    "fxaccounts:fxa_status" -> reply(ident, mid, command,
                        org.json.JSONObject().put("capabilities", org.json.JSONObject()).put("signedInUser", org.json.JSONObject.NULL))
                    "fxaccounts:can_link_account" -> reply(ident, mid, command, org.json.JSONObject().put("ok", true))
                    "fxaccounts:login", "fxaccounts:oauth_login" -> {
                        val token = data.optString("sessionToken", data.optString("token", ""))
                        val email = data.optString("email", "")
                        if (Regex("^[0-9a-f]{64}$").matches(token)) {
                            // Keep the window open: Rust waits until FxA confirms the session (code / link on the page).
                            if (XVpn.fxaResult().isEmpty()) {
                                XVpn.setFxaResult(org.json.JSONObject().put("email", email).put("sessionToken", token).toString())
                            }
                        }
                    }
                }
            } catch (_: Exception) {}
        }
    }

    override fun onDestroy() {
        XVpn.setFxaClosed()
        XVpn.fxaActivity = null
        web?.let { it.removeJavascriptInterface("xvpnfxa"); it.destroy() }
        web = null
        super.onDestroy()
    }
}
