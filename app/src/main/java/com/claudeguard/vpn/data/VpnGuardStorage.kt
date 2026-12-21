package com.claudeguard.vpn.data

import android.content.Context
import android.content.SharedPreferences
import com.claudeguard.vpn.model.ProxyNode
import com.claudeguard.vpn.model.SubscriptionProfile
import com.claudeguard.vpn.model.VpnGuardSettings
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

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
        var loaded = runCatching { json.decodeFromString<VpnGuardSettings>(raw) }.getOrDefault(VpnGuardSettings())
        var changed = false
        if (!prefs.getBoolean(KEY_MIGRATED_5S, false)) {
            loaded = loaded.copy(
                watchdogIntervalSec = 5,
                includeGoogleLoginHelpers = true
            )
            prefs.edit().putBoolean(KEY_MIGRATED_5S, true).apply()
            changed = true
        }
        if (!prefs.getBoolean(KEY_MIGRATED_DUET, false)) {
            loaded = loaded.copy(
                targetPackages = loaded.targetPackages + VpnGuardSettings.CLAUDE_DUET_PACKAGE
            )
            prefs.edit().putBoolean(KEY_MIGRATED_DUET, true).apply()
            changed = true
        }
        if (changed) {
            saveSettings(loaded)
        }
        return loaded
    }

    fun saveSettings(settings: VpnGuardSettings) {
        prefs.edit().putString(KEY_SETTINGS, json.encodeToString(settings)).apply()
    }

    fun migrateLegacyActiveNodeId(): String? {
        val legacySessionId = prefs.getString(KEY_LEGACY_ACTIVE_SESSION_ID, null)
        val rawSessions = prefs.getString(KEY_LEGACY_SESSIONS, null)
        var migratedNodeId: String? = null
        if (!legacySessionId.isNullOrBlank() && !rawSessions.isNullOrBlank()) {
            migratedNodeId = runCatching {
                val arr = json.parseToJsonElement(rawSessions).jsonArray
                arr.map { it.jsonObject }
                    .firstOrNull { it["id"]?.jsonPrimitive?.contentOrNull == legacySessionId }
                    ?.get("boundNodeId")?.jsonPrimitive?.contentOrNull
            }.getOrNull()
        }
        if (legacySessionId != null || rawSessions != null) {
            prefs.edit()
                .remove(KEY_LEGACY_SESSIONS)
                .remove(KEY_LEGACY_ACTIVE_SESSION_ID)
                .apply()
        }
        if (!migratedNodeId.isNullOrBlank()) {
            saveActiveNodeId(migratedNodeId)
        }
        return migratedNodeId
    }

    companion object {
        private const val KEY_NODES = "vpn_proxy_nodes_v1"
        private const val KEY_SUBSCRIPTIONS = "vpn_subscriptions_v1"
        private const val KEY_ACTIVE_NODE_ID = "vpn_active_node_id_v1"
        private const val KEY_SETTINGS = "vpn_guard_settings_v1"
        private const val KEY_LEGACY_SESSIONS = "vpn_identity_sessions_v1"
        private const val KEY_LEGACY_ACTIVE_SESSION_ID = "vpn_active_session_id_v1"
        private const val KEY_MIGRATED_5S = "vpn_migrated_5s_play_v1"
        private const val KEY_MIGRATED_DUET = "vpn_migrated_duet_v1"
    }
}
