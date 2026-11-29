package dev.dioxus.main

import android.app.Activity
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.ParcelFileDescriptor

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

    @JvmStatic fun needsPermission(ctx: Context): Boolean = VpnService.prepare(ctx) != null

    @JvmStatic fun requestPermission(ctx: Context) {
        permission = 0
        val i = Intent(ctx, VpnPermissionActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        ctx.startActivity(i)
    }

    @JvmStatic fun permissionState(): Int = permission

    @JvmStatic fun start(ctx: Context) {
        lastError = ""
        close()
        ctx.startService(Intent(ctx, XVpnService::class.java))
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

    internal fun setPermission(ok: Boolean) { permission = if (ok) 1 else -1 }
    internal fun setFd(p: ParcelFileDescriptor?) { pfd = p }
    internal fun setError(e: String) { lastError = e }
    internal fun close() {
        try { pfd?.close() } catch (_: Exception) {}
        pfd = null
    }
}

class XVpnService : VpnService() {
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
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
            b.addDisallowedApplication(packageName)
            val p = b.establish()
            if (p == null) XVpn.setError("VPN permission was revoked") else XVpn.setFd(p)
        } catch (e: Exception) {
            XVpn.setError(e.toString())
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        XVpn.close()
        stopSelf()
    }

    override fun onDestroy() {
        XVpn.close()
        super.onDestroy()
    }
}

/** Transparent activity that shows Android's "Connection request" dialog and reports the answer. */
class VpnPermissionActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val intent = VpnService.prepare(this)
        if (intent == null) {
            XVpn.setPermission(true)
            finish()
        } else {
            startActivityForResult(intent, 1)
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        XVpn.setPermission(resultCode == RESULT_OK)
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
