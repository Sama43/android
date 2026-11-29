package com.claudeguard.vpn

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Badge
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.claudeguard.vpn.model.VpnGuardSettings
import com.claudeguard.vpn.ui.screens.NodesScreen
import com.claudeguard.vpn.ui.screens.SecurityScreen
import com.claudeguard.vpn.ui.screens.SessionsScreen
import com.claudeguard.vpn.ui.screens.ShieldDashboardScreen
import com.claudeguard.vpn.ui.theme.ClaudeAppGuardTheme
import com.claudeguard.vpn.ui.theme.VpnColors

class MainActivity : ComponentActivity() {

    private var pendingActionAfterVpnConsent: (() -> Unit)? = null

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            pendingActionAfterVpnConsent?.invoke()
        } else {
            Toast.makeText(this, "需要授予 VPN 权限才能隔离官方 Claude 客户端", Toast.LENGTH_LONG).show()
        }
        pendingActionAfterVpnConsent = null
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
        // Request Xiaomi MIUI / HyperOS GET_INSTALLED_APPS permission when present on ROM so com.anthropic.claude is visible
        runCatching {
            val perm = "com.android.permission.GET_INSTALLED_APPS"
            packageManager.getPermissionInfo(perm, 0)
            if (ContextCompat.checkSelfPermission(this, perm) != PackageManager.PERMISSION_GRANTED) {
                notifPermissionLauncher.launch(perm)
            }
        }

        setContent {
            ClaudeAppGuardTheme {
                ClaudeAppGuardMainUi(
                    onRequestStartNode = { nodeId -> runWithVpnConsent { ClaudeAppGuardApp.engine.connectAndProtect(nodeId) } },
                    onRequestActivateSession = { sessId -> runWithVpnConsent { ClaudeAppGuardApp.engine.activateSession(sessId) } },
                    onLaunchOfficialClaude = { launchOfficialClaudeApp() },
                    onOpenClaudeAppSettings = { openAppInfoPage(ClaudeAppGuardApp.engine.state.value.activeSessionPackage ?: VpnGuardSettings.OFFICIAL_CLAUDE_PACKAGE) },
                    onOpenSelfAppSettings = { openAppInfoPage(packageName) }
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        ClaudeAppGuardApp.engine.refreshOfficialClaudeInfo()
    }

    private fun runWithVpnConsent(action: () -> Unit) {
        val consentIntent = ClaudeAppGuardApp.engine.createVpnPermissionIntent()
        if (consentIntent != null) {
            pendingActionAfterVpnConsent = action
            vpnConsentLauncher.launch(consentIntent)
        } else {
            action()
        }
    }

    private fun launchOfficialClaudeApp() {
        val pkg = ClaudeAppGuardApp.engine.state.value.activeSessionPackage
            ?: VpnGuardSettings.OFFICIAL_CLAUDE_PACKAGE
        val intent = packageManager.getLaunchIntentForPackage(pkg)
        if (intent != null) {
            startActivity(intent)
        } else {
            Toast.makeText(this, "未检测到已安装的应用 ($pkg)", Toast.LENGTH_SHORT).show()
        }
    }

    private fun openAppInfoPage(pkg: String) {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.parse("package:$pkg")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        runCatching { startActivity(intent) }.onFailure {
            Toast.makeText(this, "无法打开应用详情页 ($pkg)", Toast.LENGTH_SHORT).show()
        }
    }
}

@Composable
private fun ClaudeAppGuardMainUi(
    onRequestStartNode: (String) -> Unit,
    onRequestActivateSession: (String) -> Unit,
    onLaunchOfficialClaude: () -> Unit,
    onOpenClaudeAppSettings: () -> Unit,
    onOpenSelfAppSettings: () -> Unit
) {
    val engine = ClaudeAppGuardApp.engine
    val state by engine.state.collectAsStateWithLifecycle()
    val nodes by engine.nodes.collectAsStateWithLifecycle()
    val subscriptions by engine.subscriptions.collectAsStateWithLifecycle()
    val sessions by engine.sessions.collectAsStateWithLifecycle()
    val settings by engine.settings.collectAsStateWithLifecycle()

    var currentTab by remember { mutableIntStateOf(0) }

    Scaffold(
        containerColor = VpnColors.BgDark,
        bottomBar = {
            NavigationBar(containerColor = VpnColors.SurfaceDark) {
                NavigationBarItem(
                    selected = currentTab == 0,
                    onClick = { currentTab = 0 },
                    icon = { Icon(Icons.Default.Shield, contentDescription = "隔离守护") },
                    label = { Text("守护", fontSize = 11.sp) },
                    colors = NavigationBarItemDefaults.colors(
                        selectedIconColor = VpnColors.AccentTeal,
                        selectedTextColor = VpnColors.AccentTeal,
                        unselectedIconColor = VpnColors.TextSecondary,
                        unselectedTextColor = VpnColors.TextSecondary,
                        indicatorColor = VpnColors.AccentTealBg
                    )
                )
                NavigationBarItem(
                    selected = currentTab == 1,
                    onClick = { currentTab = 1 },
                    icon = { Icon(Icons.Default.Badge, contentDescription = "身份会话") },
                    label = { Text("身份 (${sessions.size})", fontSize = 11.sp) },
                    colors = NavigationBarItemDefaults.colors(
                        selectedIconColor = VpnColors.AccentTeal,
                        selectedTextColor = VpnColors.AccentTeal,
                        unselectedIconColor = VpnColors.TextSecondary,
                        unselectedTextColor = VpnColors.TextSecondary,
                        indicatorColor = VpnColors.AccentTealBg
                    )
                )
                NavigationBarItem(
                    selected = currentTab == 2,
                    onClick = { currentTab = 2 },
                    icon = { Icon(Icons.Default.Dns, contentDescription = "节点") },
                    label = { Text("节点 (${nodes.size})", fontSize = 11.sp) },
                    colors = NavigationBarItemDefaults.colors(
                        selectedIconColor = VpnColors.AccentTeal,
                        selectedTextColor = VpnColors.AccentTeal,
                        unselectedIconColor = VpnColors.TextSecondary,
                        unselectedTextColor = VpnColors.TextSecondary,
                        indicatorColor = VpnColors.AccentTealBg
                    )
                )
                NavigationBarItem(
                    selected = currentTab == 3,
                    onClick = { currentTab = 3 },
                    icon = { Icon(Icons.Default.Security, contentDescription = "安全审计") },
                    label = { Text("审计", fontSize = 11.sp) },
                    colors = NavigationBarItemDefaults.colors(
                        selectedIconColor = VpnColors.AccentTeal,
                        selectedTextColor = VpnColors.AccentTeal,
                        unselectedIconColor = VpnColors.TextSecondary,
                        unselectedTextColor = VpnColors.TextSecondary,
                        indicatorColor = VpnColors.AccentTealBg
                    )
                )
            }
        }
    ) { innerPadding ->
        Box(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
            when (currentTab) {
                0 -> ShieldDashboardScreen(
                    state = state,
                    settings = settings,
                    nodes = nodes,
                    onStartProtection = onRequestStartNode,
                    onReverify = { engine.reverifyAndRecover() },
                    onTripBlackhole = { engine.tripBlackholeKillSwitch("已手动切入黑洞熔断，官方 Claude 已彻底断网") },
                    onClearClaudeBackground = { engine.clearClaudeBackground() },
                    onOpenClaudeAppSettings = onOpenClaudeAppSettings,
                    onOpenSelfAppSettings = onOpenSelfAppSettings,
                    onStopVpnCompletely = { engine.stopVpnCompletely() },
                    onNavigateToNodes = { currentTab = if (nodes.isEmpty()) 2 else 1 },
                    onNavigateToSecurity = { currentTab = 3 },
                    onToggleGlobalMode = { v -> engine.updateSettings { it.copy(globalMode = v) } },
                    onToggleGoogleHelpers = { v -> engine.updateSettings { it.copy(includeGoogleLoginHelpers = v) } },
                    onLaunchOfficialClaude = onLaunchOfficialClaude
                )
                1 -> SessionsScreen(
                    state = state,
                    sessions = sessions,
                    nodes = nodes,
                    onCreateSession = { name, hint, nodeId, pkg -> engine.createSession(name, hint, nodeId, pkg) },
                    onActivateSession = onRequestActivateSession,
                    onTripBlackholeBeforeSwitch = { engine.tripBlackholeKillSwitch(it) },
                    onRebindNode = { sid, nid -> engine.rebindSessionNode(sid, nid) },
                    onPinSessionIp = { sid, ip -> engine.pinSessionExitIp(sid, ip) },
                    onClearSessionIp = { engine.clearSessionExitIp(it) },
                    onDeleteSession = { engine.deleteSession(it) },
                    onOpenDashboard = { currentTab = 0 },
                    onOpenNodesTab = { currentTab = 2 }
                )
                2 -> NodesScreen(
                    state = state,
                    nodes = nodes,
                    subscriptions = subscriptions,
                    onImportText = { engine.importNodesFromText(it) },
                    onAddSubscription = { name, url, allowDirect -> engine.addAndSyncSubscription(name, url, allowDirect) },
                    onRefreshSubscription = { engine.refreshSubscription(it) },
                    onDeleteSubscription = { engine.deleteSubscription(it) },
                    onConnectNode = onRequestStartNode,
                    onStopVpn = { engine.stopVpnCompletely() },
                    onDeleteNode = { engine.deleteNode(it) },
                    onTestNode = { engine.testNodeIsolated(it) },
                    onSetSkipTlsVerify = { nodeId, skip -> engine.setNodeSkipTlsVerification(nodeId, skip) },
                    onOpenDashboard = { currentTab = 0 }
                )
                else -> SecurityScreen(
                    state = state,
                    settings = settings,
                    onLoadInstalledApps = { engine.loadInstalledLauncherApps() },
                    onUpdateSettings = { engine.updateSettings(it) },
                    onPinExitIp = { engine.pinCurrentExitIp() },
                    onClearPinnedIp = { engine.clearPinnedExitIp() },
                    onReverify = { engine.reverifyAndRecover() },
                    onClearLogs = { engine.clearLogs() }
                )
            }
        }
    }
}
