package com.claudeguard.vpn.model

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.util.UUID

@Serializable
enum class ProxyProtocol(val label: String) {
    VLESS("VLESS"),
    VMESS("VMess"),
    TROJAN("Trojan"),
    SHADOWSOCKS("SS"),
    HYSTERIA2("Hysteria2"),
    TUIC("TUIC"),
    SOCKS5("SOCKS5"),
    HTTP("HTTP"),
    RAW_SINGBOX("sing-box JSON")
}

@Serializable
data class ProxyNode(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val protocol: ProxyProtocol,
    val server: String,
    val port: Int,
    val rawUri: String = "",
    val singBoxOutboundJson: String,
    val subscriptionId: String? = null,
    val lastLatencyMs: Long? = null,
    val lastExitIp: String? = null,
    val lastExitCountry: String? = null,
    val lastExitOrg: String? = null,
    val createdAtMs: Long = System.currentTimeMillis()
) {
    fun skipsTlsVerification(): Boolean = runCatching {
        val obj = Json.parseToJsonElement(singBoxOutboundJson).jsonObject
        val tls = obj["tls"]?.jsonObject ?: return false
        tls["insecure"]?.jsonPrimitive?.booleanOrNull == true
    }.getOrDefault(false)
}

@Serializable
data class SubscriptionProfile(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val url: String,
    val allowDirectBootstrap: Boolean = true,
    val lastUpdatedMs: Long = 0L,
    val nodeCount: Int = 0,
    val uploadBytes: Long? = null,
    val downloadBytes: Long? = null,
    val totalBytes: Long? = null,
    val expireTimestampSec: Long? = null
)

@Serializable
data class AppIdentitySession(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val accountHint: String = "",
    /** Strictly bound 1:1 proxy node ID */
    val boundNodeId: String,
    /** Bound target Android app package (default: official Claude com.anthropic.claude) */
    val targetPackage: String = VpnGuardSettings.OFFICIAL_CLAUDE_PACKAGE,
    /** Per-session Exit IP lock */
    val lockExitIp: Boolean = false,
    val pinnedExitIp: String? = null,
    val createdAtMs: Long = System.currentTimeMillis(),
    val lastUsedMs: Long = 0L
)

@Serializable
data class VpnGuardSettings(
    /** false = Per-App Allowlist (only Claude + helpers); true = Global VPN capturing ALL apps except ClaudeAppGuard itself */
    val globalMode: Boolean = false,
    /** Target packages captured into the isolated VPN allowlist. Default: ONLY official Claude Android app! */
    val targetPackages: Set<String> = setOf(OFFICIAL_CLAUDE_PACKAGE),
    /** Include Google Play Store (Play Integrity), GMS, GSF, and Chrome so official Claude login passes Play verification */
    val includeGoogleLoginHelpers: Boolean = true,
    /** Keep the VPN TUN interface sealed in Blackhole mode even when paused/disconnected/kill-switch tripped */
    val keepBlackholeOnDisconnect: Boolean = true,
    /** ISO-2 country codes that ALWAYS trip the Blackhole Kill-Switch */
    val blockedCountries: Set<String> = DEFAULT_BLOCKED_COUNTRIES,
    /** If non-empty, ONLY these ISO-2 country codes are permitted */
    val allowedCountries: Set<String> = emptySet(),
    /** Pin exit IP: immediately engage Blackhole Kill-Switch if exit IP changes */
    val lockExitIp: Boolean = false,
    val pinnedExitIp: String? = null,
    /** Periodic watchdog interval in seconds */
    val watchdogIntervalSec: Int = 5,
    /** Immediately seal into Blackhole TUN and re-verify exit IP when Wi-Fi <-> Cellular switches */
    val killOnNetworkChange: Boolean = true
) {
    fun effectivePackages(): Set<String> {
        val base = targetPackages.toMutableSet()
        if (includeGoogleLoginHelpers) {
            base.add("com.android.vending")
            base.add("com.google.android.gms")
            base.add("com.google.android.gsf")
            base.add("com.android.chrome")
        }
        return base
    }

    companion object {
        const val OFFICIAL_CLAUDE_PACKAGE = "com.anthropic.claude"
        val DEFAULT_BLOCKED_COUNTRIES = setOf(
            "CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU"
        )
    }
}

enum class VpnGuardStatus {
    /** VPN is completely stopped (Claude App is NOT isolated right now) */
    STOPPED,
    /** VPN TUN is UP in Blackhole mode while sing-box core starts */
    STARTING_CORE,
    /** VPN TUN is UP in Blackhole mode while exit IP & country are verified */
    VERIFYING_EXIT,
    /** VPN TUN is actively forwarding ONLY target apps through verified sing-box proxy */
    PROTECTED,
    /** Kill-Switch ENGAGED: VPN TUN stays UP in Blackhole mode, dropping 100% of Claude App packets (zero direct leak!) */
    BLACKHOLE_KILL_SWITCH
}

enum class EventLevel {
    INFO, SUCCESS, WARN, CRITICAL
}

data class SecurityEvent(
    val timestampMs: Long = System.currentTimeMillis(),
    val level: EventLevel,
    val tag: String,
    val message: String
)

data class ExitCheckResult(
    val success: Boolean,
    val exitIp: String? = null,
    val countryCode: String? = null,
    val org: String? = null,
    val city: String? = null,
    val latencyMs: Long? = null,
    val error: String? = null
)

data class InstalledAppInfo(
    val packageName: String,
    val label: String,
    val isOfficialClaude: Boolean = false
)

data class VpnGuardState(
    val status: VpnGuardStatus = VpnGuardStatus.STOPPED,
    val vpnInterfaceActive: Boolean = false,
    val tproxyRunning: Boolean = false,
    val coreRunning: Boolean = false,
    val corePort: Int = -1,
    val activeSessionId: String? = null,
    val activeSessionName: String? = null,
    val activeSessionAccountHint: String? = null,
    val activeSessionPackage: String? = null,
    val activeNodeId: String? = null,
    val activeNodeName: String? = null,
    val globalModeActive: Boolean = false,
    val capturedPackages: List<String> = emptyList(),
    val officialClaudeInstalled: Boolean = false,
    val officialClaudeVersion: String? = null,
    val exitIp: String? = null,
    val exitCountry: String? = null,
    val exitCity: String? = null,
    val exitOrg: String? = null,
    val latencyMs: Long? = null,
    val txBytes: Long = 0L,
    val rxBytes: Long = 0L,
    val killSwitchReason: String? = null,
    val lastVerifiedMs: Long = 0L,
    val recentEvents: List<SecurityEvent> = emptyList(),
    val coreLogs: List<String> = emptyList()
)
