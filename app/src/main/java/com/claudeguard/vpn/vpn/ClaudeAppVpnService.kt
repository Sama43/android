package com.claudeguard.vpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.claudeguard.vpn.ClaudeAppGuardApp
import com.claudeguard.vpn.MainActivity
import com.claudeguard.vpn.model.VpnGuardStatus
import hev.htproxy.TProxyService
import java.io.File

/**
 * Per-App Fail-Closed VPN Isolator for the Official Claude Android App (com.anthropic.claude).
 *
 * Isolation & Zero-Direct-Leak Design:
 * 1. Uses VpnService.Builder.addAllowedApplication(...) so ONLY target apps (default: com.anthropic.claude)
 *    are captured into tun0. All other Chinese apps AND this app's own sing-box core bypass the VPN automatically!
 * 2. Captures 100% of IPv4 (0.0.0.0/0), IPv6 (::/0), and DNS (198.18.0.2 -> hev-socks5-tunnel mapdns FakeIP).
 * 3. Fail-Closed Blackhole Kill-Switch: when verifying, disconnected, or kill-switch tripped, tun0 stays UP
 *    with TProxyService stopped — 100% of Claude App packets are dropped into a sealed blackhole (zero direct leak!).
 * 4. Atomic TUN replacement: establishes the new tun0 BEFORE closing the old one, eliminating any ms-level leak gap.
 */
class ClaudeAppVpnService : VpnService() {

    private val lock = Any()

    @Volatile
    private var tunPfd: ParcelFileDescriptor? = null

    @Volatile
    private var capturedApps: List<String> = emptyList()

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startAsForeground()

        when (intent?.action) {
            ACTION_KILL_SWITCH -> {
                ClaudeAppGuardApp.engine.tripBlackholeKillSwitch("已从通知栏手动触发黑洞熔断（官方 Claude 已彻底断网）")
                return START_STICKY
            }
            ACTION_STOP_COMPLETELY -> {
                ClaudeAppGuardApp.engine.stopVpnCompletely()
                return START_NOT_STICKY
            }
            ACTION_ACTIVATE_BLACKHOLE -> {
                val cfg = ClaudeAppGuardApp.engine.settings.value
                enterBlackholeMode(cfg.effectivePackages(), cfg.targetPackages, cfg.globalMode)
                return START_STICKY
            }
            else -> {
                // System Always-On VPN boot / restart: immediately seal into Blackhole FIRST, then auto-connect!
                val cfg = ClaudeAppGuardApp.engine.settings.value
                val ok = enterBlackholeMode(cfg.effectivePackages(), cfg.targetPackages, cfg.globalMode)
                if (ok) {
                    ClaudeAppGuardApp.engine.onServiceReadyFromSystemAlwaysOn()
                }
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        ClaudeAppGuardApp.engine.onVpnPermissionRevoked()
        tearDownInternal()
        super.onRevoke()
    }

    override fun onDestroy() {
        tearDownInternal()
        if (activeInstance === this) {
            activeInstance = null
        }
        super.onDestroy()
    }

    /**
     * Atomically seals target apps (or whole device when globalMode=true) into a Blackhole TUN interface.
     * In Per-App mode, strictly requires at least one package in requiredTargets (e.g. com.anthropic.claude)
     * to be captured so we NEVER silently run with only Google Play helpers while Claude leaks direct!
     */
    fun enterBlackholeMode(
        targetPackages: Set<String>,
        requiredTargets: Set<String> = targetPackages,
        globalMode: Boolean = false
    ): Boolean = synchronized(lock) {
        val (newPfd, installed) = establishTun(targetPackages, requiredTargets, globalMode)
        if (newPfd == null) {
            return@synchronized false
        }

        // Stop TProxy BEFORE closing old PFD; newPfd is ALREADY active in kernel -> 0ms leak gap!
        runCatching {
            if (TProxyService.TProxyIsRunning()) {
                TProxyService.TProxyStopService()
            }
        }
        val oldPfd = tunPfd
        tunPfd = newPfd
        capturedApps = installed
        runCatching { oldPfd?.close() }

        updateNotification()
        true
    }

    /**
     * Atomically activates hev-socks5-tunnel forwarding tun0 -> 127.0.0.1:<corePort>
     * with MapDNS FakeIP (198.18.0.2 -> 100.64.0.0/10) for 0 local DNS leaks.
     */
    fun enterProtectedTunnelMode(
        targetPackages: Set<String>,
        corePort: Int,
        requiredTargets: Set<String> = targetPackages,
        globalMode: Boolean = false
    ): Result<List<String>> = synchronized(lock) {
        val (newPfd, installed) = establishTun(targetPackages, requiredTargets, globalMode)
        if (newPfd == null) {
            return@synchronized Result.failure(
                IllegalStateException(
                    if (globalMode) "无法建立整机全局隔离 TUN，请检查系统 VPN 权限"
                    else "未捕获到目标 Claude 应用 (${requiredTargets.joinToString(",")})！小米/澎湃OS请先授予「读取应用列表」权限，或开启「整机全局隔离模式」"
                )
            )
        }

        // Stop previous TProxy if running and swap atomically
        runCatching {
            if (TProxyService.TProxyIsRunning()) {
                TProxyService.TProxyStopService()
            }
        }
        val oldPfd = tunPfd
        tunPfd = newPfd
        capturedApps = installed
        runCatching { oldPfd?.close() }

        val yamlFile = File(noBackupFilesDir, "hev_tproxy.yml")
        yamlFile.writeText(buildTProxyYaml(corePort), Charsets.UTF_8)

        val started = runCatching {
            TProxyService.TProxyStartService(yamlFile.absolutePath, newPfd.fd)
        }.getOrElse { err ->
            return@synchronized Result.failure(IllegalStateException("hev-socks5-tunnel 启动异常: ${err.message}", err))
        }

        if (!started) {
            return@synchronized Result.failure(IllegalStateException("hev-socks5-tunnel JNI 启动返回失败"))
        }

        updateNotification()
        Result.success(installed)
    }

    fun tearDownAndStop() {
        tearDownInternal()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    fun isTunActive(): Boolean = tunPfd != null

    fun isTProxyRunning(): Boolean = runCatching { TProxyService.TProxyIsRunning() }.getOrDefault(false)

    fun currentCapturedApps(): List<String> = capturedApps

    fun readTrafficBytes(): Pair<Long, Long> {
        return runCatching {
            if (!TProxyService.TProxyIsRunning()) return 0L to 0L
            val stats = TProxyService.TProxyGetStats()
            if (stats != null && stats.size >= 4) {
                stats[1] to stats[3] // txBytes, rxBytes
            } else {
                0L to 0L
            }
        }.getOrDefault(0L to 0L)
    }

    fun updateNotification() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIFICATION_ID, buildNotification())
    }

    private fun tearDownInternal() = synchronized(lock) {
        runCatching {
            if (TProxyService.TProxyIsRunning()) {
                TProxyService.TProxyStopService()
            }
        }
        runCatching { tunPfd?.close() }
        tunPfd = null
        capturedApps = emptyList()
    }

    private fun establishTun(
        targetPackages: Set<String>,
        requiredTargets: Set<String>,
        globalMode: Boolean
    ): Pair<ParcelFileDescriptor?, List<String>> {
        val builder = Builder()
            .setSession("ClaudeAppGuard")
            .setMtu(8500)
            .addAddress("198.18.0.1", 32)
            .addRoute("0.0.0.0", 0)
            .addAddress("fc00::1", 128)
            .addRoute("::", 0)
            .addDnsServer("198.18.0.2")

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        if (globalMode) {
            // Capture 100% of device apps EXCEPT ClaudeAppGuard itself (so sing-box never loops).
            // Immune to Xiaomi/HyperOS GET_INSTALLED_APPS hiding com.anthropic.claude or GBox/clone containers!
            val disallowedOk = runCatching {
                builder.addDisallowedApplication(packageName)
                true
            }.getOrDefault(false)
            if (!disallowedOk) return null to emptyList()
            val pfd = runCatching { builder.establish() }.getOrNull()
            return pfd to listOf("*GLOBAL_ALL_APPS*")
        }

        // Per-App Allowlist mode: try addAllowedApplication directly (don't skip solely on getPackageInfo)
        val added = mutableListOf<String>()
        for (pkg in targetPackages.sorted()) {
            if (pkg == packageName) continue
            val ok = runCatching {
                builder.addAllowedApplication(pkg)
                true
            }.getOrDefault(false)
            if (ok) added.add(pkg)
        }

        // CRITICAL FAIL-CLOSED INVARIANT:
        // NEVER start a "protected" Per-App VPN if NONE of the required target apps (e.g. com.anthropic.claude)
        // were actually captured! Otherwise Claude would leak 100% direct while showing green shield!
        val capturedAnyRequired = requiredTargets.any { it in added }
        if (added.isEmpty() || !capturedAnyRequired) {
            return null to emptyList()
        }

        val pfd = runCatching { builder.establish() }.getOrNull()
        return pfd to added
    }

    private fun buildTProxyYaml(corePort: Int): String = """
        tunnel:
          mtu: 8500
          ipv4: 198.18.0.1
          ipv6: 'fc00::1'

        socks5:
          port: $corePort
          address: 127.0.0.1
          udp: 'udp'

        mapdns:
          address: 198.18.0.2
          port: 53
          network: 100.64.0.0
          netmask: 255.192.0.0
          cache-size: 10000

        misc:
          task-stack-size: 86016
          connect-timeout: 10000
          tcp-read-write-timeout: 300000
          udp-read-write-timeout: 60000
          log-level: warn
    """.trimIndent()

    private fun startAsForeground() {
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(): Notification {
        val state = ClaudeAppGuardApp.engine.state.value
        val (title, text) = when (state.status) {
            VpnGuardStatus.PROTECTED -> {
                val loc = listOfNotNull(state.exitCountry, state.exitIp).joinToString(" · ")
                "ClaudeAppGuard 已隔离官方 Claude" to "出口: $loc · ${state.latencyMs ?: "-"}ms | 其他国产App直连不受影响"
            }
            VpnGuardStatus.BLACKHOLE_KILL_SWITCH -> {
                "黑洞熔断已生效 · 零直连泄露" to (state.killSwitchReason ?: "官方 Claude 网络已被黑洞封锁，绝不直连")
            }
            VpnGuardStatus.STARTING_CORE, VpnGuardStatus.VERIFYING_EXIT -> {
                "黑洞保护中 · 正在校验出口..." to "校验通过前官方 Claude 流量全被黑洞拦截"
            }
            VpnGuardStatus.STOPPED -> {
                "ClaudeAppGuard 已暂停" to "应用隔离通道已关闭"
            }
        }

        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val killIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, ClaudeAppVpnService::class.java).apply { action = ACTION_KILL_SWITCH },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val stopIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, ClaudeAppVpnService::class.java).apply { action = ACTION_STOP_COMPLETELY },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openIntent)
            .addAction(android.R.drawable.ic_secure, "黑洞熔断", killIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "关闭VPN", stopIntent)
            .build()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                val ch = NotificationChannel(
                    CHANNEL_ID,
                    "ClaudeAppGuard 官方客户端隔离隧道",
                    NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description = "仅接管官方 Claude 客户端流量，断网自动切入黑洞模式防止直连泄露"
                }
                nm.createNotificationChannel(ch)
            }
        }
    }

    companion object {
        private const val CHANNEL_ID = "claude_app_guard_vpn"
        private const val NOTIFICATION_ID = 2048

        const val ACTION_ACTIVATE_BLACKHOLE = "com.claudeguard.vpn.ACTION_BLACKHOLE"
        const val ACTION_KILL_SWITCH = "com.claudeguard.vpn.ACTION_KILL_SWITCH"
        const val ACTION_STOP_COMPLETELY = "com.claudeguard.vpn.ACTION_STOP_COMPLETELY"

        @Volatile
        var activeInstance: ClaudeAppVpnService? = null
            private set

        fun startServiceForBlackhole(context: Context) {
            val intent = Intent(context, ClaudeAppVpnService::class.java).apply {
                action = ACTION_ACTIVATE_BLACKHOLE
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }
    }
}
