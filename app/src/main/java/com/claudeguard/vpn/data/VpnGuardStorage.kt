package com.claudeguard.vpn.data

import android.content.Context
import android.content.SharedPreferences
import com.claudeguard.vpn.model.AppIdentitySession
import com.claudeguard.vpn.model.ProxyNode
import com.claudeguard.vpn.model.SubscriptionProfile
import com.claudeguard.vpn.model.VpnGuardSettings
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

class VpnGuardStorage(context: Context) {

    private val prefs: SharedPreferences =
        context.getSharedPreferences("claude_app_guard_prefs", Context.MODE_PRIVATE)

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    fun loadNodes(): List<ProxyNode> {
        val raw = prefs.getString(KEY_NODES, null) ?: return emptyList()
        return runCatching { json.decodeFromString<List<ProxyNode>>(raw) }.getOrDefault(emptyList())
    }

    fun saveNodes(nodes: List<ProxyNode>) {
        prefs.edit().putString(KEY_NODES, json.encodeToString(nodes)).apply()
    }

    fun loadSubscriptions(): List<SubscriptionProfile> {
        val raw = prefs.getString(KEY_SUBSCRIPTIONS, null) ?: return emptyList()
        return runCatching { json.decodeFromString<List<SubscriptionProfile>>(raw) }.getOrDefault(emptyList())
    }

    fun saveSubscriptions(subs: List<SubscriptionProfile>) {
        prefs.edit().putString(KEY_SUBSCRIPTIONS, json.encodeToString(subs)).apply()
    }

    fun loadActiveNodeId(): String? = prefs.getString(KEY_ACTIVE_NODE_ID, null)

    fun saveActiveNodeId(nodeId: String?) {
        prefs.edit().putString(KEY_ACTIVE_NODE_ID, nodeId).apply()
    }

    fun loadSettings(): VpnGuardSettings {
        val raw = prefs.getString(KEY_SETTINGS, null) ?: return VpnGuardSettings()
        val loaded = runCatching { json.decodeFromString<VpnGuardSettings>(raw) }.getOrDefault(VpnGuardSettings())
        if (!prefs.getBoolean(KEY_MIGRATED_5S, false)) {
            val migrated = loaded.copy(
                watchdogIntervalSec = 5,
                includeGoogleLoginHelpers = true
            )
            saveSettings(migrated)
            prefs.edit().putBoolean(KEY_MIGRATED_5S, true).apply()
            return migrated
        }
        return loaded
    }

    fun saveSettings(settings: VpnGuardSettings) {
        prefs.edit().putString(KEY_SETTINGS, json.encodeToString(settings)).apply()
    }

    fun loadSessions(): List<AppIdentitySession> {
        val raw = prefs.getString(KEY_SESSIONS, null) ?: return emptyList()
        return runCatching { json.decodeFromString<List<AppIdentitySession>>(raw) }.getOrDefault(emptyList())
    }

    fun saveSessions(sessions: List<AppIdentitySession>) {
        prefs.edit().putString(KEY_SESSIONS, json.encodeToString(sessions)).apply()
    }

    fun loadActiveSessionId(): String? = prefs.getString(KEY_ACTIVE_SESSION_ID, null)

    fun saveActiveSessionId(sessionId: String?) {
        prefs.edit().putString(KEY_ACTIVE_SESSION_ID, sessionId).apply()
    }

    companion object {
        private const val KEY_NODES = "vpn_proxy_nodes_v1"
        private const val KEY_SUBSCRIPTIONS = "vpn_subscriptions_v1"
        private const val KEY_ACTIVE_NODE_ID = "vpn_active_node_id_v1"
        private const val KEY_SETTINGS = "vpn_guard_settings_v1"
        private const val KEY_SESSIONS = "vpn_identity_sessions_v1"
        private const val KEY_ACTIVE_SESSION_ID = "vpn_active_session_id_v1"
        private const val KEY_MIGRATED_5S = "vpn_migrated_5s_play_v1"
    }
}
