package com.claudeguard.vpn.ui.screens

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Launch
import androidx.compose.material.icons.automirrored.filled.OpenInNew
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.CleaningServices
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.GppBad
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.claudeguard.vpn.model.ProxyNode
import com.claudeguard.vpn.model.VpnGuardSettings
import com.claudeguard.vpn.model.VpnGuardState
import com.claudeguard.vpn.model.VpnGuardStatus
import com.claudeguard.vpn.ui.theme.VpnColors
import java.util.Locale

@Composable
fun ShieldDashboardScreen(
    state: VpnGuardState,
    settings: VpnGuardSettings,
    nodes: List<ProxyNode>,
    onStartProtection: (nodeId: String) -> Unit,
    onReverify: () -> Unit,
    onTripBlackhole: () -> Unit,
    onClearClaudeBackground: () -> String,
    onOpenClaudeAppSettings: () -> Unit,
    onOpenSelfAppSettings: () -> Unit,
    onStopVpnCompletely: () -> Unit,
    onNavigateToNodes: () -> Unit,
    onNavigateToSecurity: () -> Unit,
    onToggleGlobalMode: (Boolean) -> Unit,
    onToggleGoogleHelpers: (Boolean) -> Unit,
    onLaunchOfficialClaude: () -> Unit,
    onLaunchClaudeDuet: () -> Unit
) {
    val context = LocalContext.current
    val scroll = rememberScrollState()
    val selectedNode = nodes.firstOrNull { it.id == state.activeNodeId }
        ?: nodes.firstOrNull { n ->
            val low = n.name.lowercase()
            listOf("剩余流量", "套餐到期", "过期", "官网", "直连", "香港", "hk", "澳门", "大陆").none { low.contains(it) }
        }
        ?: nodes.firstOrNull()
    var clearBgBanner by remember { mutableStateOf<String?>(null) }

    val statusColor = when (state.status) {
        VpnGuardStatus.PROTECTED -> VpnColors.ShieldGreen
        VpnGuardStatus.BLACKHOLE_KILL_SWITCH -> VpnColors.KillRed
        VpnGuardStatus.STARTING_CORE, VpnGuardStatus.VERIFYING_EXIT -> VpnColors.WarnAmber
        VpnGuardStatus.STOPPED -> VpnColors.TextSecondary
    }
    val statusBg = when (state.status) {
        VpnGuardStatus.PROTECTED -> VpnColors.ShieldGreenBg
        VpnGuardStatus.BLACKHOLE_KILL_SWITCH -> VpnColors.KillRedBg
        VpnGuardStatus.STARTING_CORE, VpnGuardStatus.VERIFYING_EXIT -> VpnColors.WarnAmberBg
        VpnGuardStatus.STOPPED -> VpnColors.CardDark
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(VpnColors.BgDark)
            .verticalScroll(scroll)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column {
                Text(
                    "ClaudeAppGuard",
                    color = VpnColors.TextPrimary,
                    fontSize = 22.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    "官方 Claude / Duet 专属应用级黑洞隔离器",
                    color = VpnColors.TextSecondary,
                    fontSize = 12.sp
                )
            }
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(8.dp))
                    .background(VpnColors.AccentTealBg)
                    .padding(horizontal = 8.dp, vertical = 4.dp)
            ) {
                Text(
                    if (settings.globalMode) "整机全局隔离" else "仅代理官方App",
                    color = VpnColors.AccentTeal,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }

        // 1. Main Shield Status Hero Card
        Surface(
            color = VpnColors.SurfaceDark,
            shape = RoundedCornerShape(20.dp),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.5.dp, statusColor.copy(alpha = 0.55f), RoundedCornerShape(20.dp))
        ) {
            Column(
                modifier = Modifier.padding(20.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Box(
                    modifier = Modifier
                        .size(66.dp)
                        .clip(CircleShape)
                        .background(statusBg),
                    contentAlignment = Alignment.Center
                ) {
                    when (state.status) {
                        VpnGuardStatus.STARTING_CORE, VpnGuardStatus.VERIFYING_EXIT -> {
                            CircularProgressIndicator(
                                color = VpnColors.WarnAmber,
                                strokeWidth = 3.dp,
                                modifier = Modifier.size(34.dp)
                            )
                        }
                        VpnGuardStatus.BLACKHOLE_KILL_SWITCH -> {
                            Icon(Icons.Default.GppBad, contentDescription = null, tint = VpnColors.KillRed, modifier = Modifier.size(36.dp))
                        }
                        VpnGuardStatus.PROTECTED -> {
                            Icon(Icons.Default.Shield, contentDescription = null, tint = VpnColors.ShieldGreen, modifier = Modifier.size(36.dp))
                        }
                        VpnGuardStatus.STOPPED -> {
                            Icon(Icons.Default.Lock, contentDescription = null, tint = VpnColors.TextSecondary, modifier = Modifier.size(32.dp))
                        }
                    }
                }

                Spacer(Modifier.height(12.dp))

                Text(
                    text = when (state.status) {
                        VpnGuardStatus.PROTECTED -> "官方 Claude 已隔离保护"
                        VpnGuardStatus.BLACKHOLE_KILL_SWITCH -> "黑洞熔断已生效（零直连泄露）"
                        VpnGuardStatus.STARTING_CORE -> "黑洞锁定中 · 启动内核..."
                        VpnGuardStatus.VERIFYING_EXIT -> "黑洞锁定中 · 校验出口 IP..."
                        VpnGuardStatus.STOPPED -> "应用隔离未开启"
                    },
                    color = statusColor,
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold
                )

                Spacer(Modifier.height(6.dp))

                Text(
                    text = when (state.status) {
                        VpnGuardStatus.PROTECTED -> {
                            val nodePrefix = state.activeNodeName?.let { "节点: $it\n" } ?: ""
                            val loc = listOfNotNull(state.exitCountry, state.exitIp, state.exitCity).joinToString(" · ")
                            "${nodePrefix}出口 $loc (${state.latencyMs ?: "-"}ms)\n其他未勾选国产 App 完全直连不受影响"
                        }
                        VpnGuardStatus.BLACKHOLE_KILL_SWITCH -> {
                            state.killSwitchReason ?: "VPN TUN 保持黑洞封锁状态，官方 Claude 的全部流量已被丢弃，绝不回落直连。"
                        }
                        VpnGuardStatus.STARTING_CORE, VpnGuardStatus.VERIFYING_EXIT -> {
                            "官方 Claude 已被黑洞 TUN 封锁，校验通过海外合规出口后才会自动放行。"
                        }
                        VpnGuardStatus.STOPPED -> {
                            state.killSwitchReason ?: "开启后将通过系统级 Per-App VPN 仅接管官方 Claude 客户端流量，断网自动切入黑洞模式防止直连。"
                        }
                    },
                    color = VpnColors.TextSecondary,
                    fontSize = 12.sp,
                    textAlign = TextAlign.Center,
                    lineHeight = 18.sp
                )

                if (state.status == VpnGuardStatus.PROTECTED) {
                    Spacer(Modifier.height(12.dp))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(VpnColors.CardDark)
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        horizontalArrangement = Arrangement.SpaceAround
                    ) {
                        MetricItem("隔离范围", if (state.globalModeActive) "整机全局" else "${state.capturedPackages.size} 个应用")
                        MetricItem("上传流量", formatBytes(state.txBytes))
                        MetricItem("下载流量", formatBytes(state.rxBytes))
                    }
                }

                Spacer(Modifier.height(16.dp))

                clearBgBanner?.let { msg ->
                    Surface(
                        color = VpnColors.WarnAmberBg,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = msg,
                            color = VpnColors.WarnAmber,
                            fontSize = 11.sp,
                            lineHeight = 16.sp,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                }

                // Primary Action Buttons
                when (state.status) {
                    VpnGuardStatus.STOPPED -> {
                        if (selectedNode != null) {
                            Button(
                                onClick = { onStartProtection(selectedNode.id) },
                                modifier = Modifier.fillMaxWidth(),
                                colors = ButtonDefaults.buttonColors(containerColor = VpnColors.AccentTeal)
                            ) {
                                Icon(Icons.Default.PlayArrow, contentDescription = null, modifier = Modifier.size(19.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("开启隔离保护 (${selectedNode.name})", fontWeight = FontWeight.Bold, maxLines = 1)
                            }
                        } else {
                            Button(
                                onClick = onNavigateToNodes,
                                modifier = Modifier.fillMaxWidth(),
                                colors = ButtonDefaults.buttonColors(containerColor = VpnColors.AccentTerracotta)
                            ) {
                                Icon(Icons.Default.Dns, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("先去导入机场订阅 / 代理节点", fontWeight = FontWeight.Bold)
                            }
                        }
                        if (state.anyAnthropicAppInstalled) {
                            Spacer(Modifier.height(8.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                OutlinedButton(
                                    onClick = { clearBgBanner = onClearClaudeBackground() },
                                    modifier = Modifier.weight(1.3f)
                                ) {
                                    Icon(Icons.Default.CleaningServices, contentDescription = null, tint = VpnColors.WarnAmber, modifier = Modifier.size(15.dp))
                                    Spacer(Modifier.width(5.dp))
                                    Text("清除 Claude 后台", color = VpnColors.WarnAmber, fontSize = 12.sp)
                                }
                                OutlinedButton(
                                    onClick = onOpenClaudeAppSettings,
                                    modifier = Modifier.weight(0.9f)
                                ) {
                                    Text("强行停止页", color = VpnColors.TextPrimary, fontSize = 11.sp)
                                }
                            }
                        }
                    }

                    VpnGuardStatus.PROTECTED -> {
                        // Launch Official Claude / Claude Duet safely!
                        if (state.officialClaudeInstalled && state.claudeDuetInstalled) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Button(
                                    onClick = onLaunchOfficialClaude,
                                    modifier = Modifier.weight(1f),
                                    colors = ButtonDefaults.buttonColors(containerColor = VpnColors.ShieldGreen)
                                ) {
                                    Icon(Icons.AutoMirrored.Filled.Launch, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(5.dp))
                                    Text("启动 Claude", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                                }
                                Button(
                                    onClick = onLaunchClaudeDuet,
                                    modifier = Modifier.weight(1f),
                                    colors = ButtonDefaults.buttonColors(containerColor = VpnColors.ShieldGreen)
                                ) {
                                    Icon(Icons.AutoMirrored.Filled.Launch, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(5.dp))
                                    Text("启动 Duet", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                                }
                            }
                        } else if (state.claudeDuetInstalled && !state.officialClaudeInstalled) {
                            Button(
                                onClick = onLaunchClaudeDuet,
                                modifier = Modifier.fillMaxWidth(),
                                colors = ButtonDefaults.buttonColors(containerColor = VpnColors.ShieldGreen)
                            ) {
                                Icon(Icons.AutoMirrored.Filled.Launch, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text("安全启动 Claude Duet 客户端", fontWeight = FontWeight.Bold)
                            }
                        } else {
                            Button(
                                onClick = onLaunchOfficialClaude,
                                enabled = state.officialClaudeInstalled || state.globalModeActive,
                                modifier = Modifier.fillMaxWidth(),
                                colors = ButtonDefaults.buttonColors(containerColor = VpnColors.ShieldGreen)
                            ) {
                                Icon(Icons.AutoMirrored.Filled.Launch, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    if (state.officialClaudeInstalled) "安全启动官方 Claude 客户端"
                                    else if (state.globalModeActive) "整机已全局隔离 · 去打开 Claude / Duet"
                                    else "请先安装官方 Claude 或 Claude Duet",
                                    fontWeight = FontWeight.Bold
                                )
                            }
                        }
                        Spacer(Modifier.height(8.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Button(
                                onClick = { clearBgBanner = onClearClaudeBackground() },
                                modifier = Modifier.weight(1.3f),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = VpnColors.WarnAmberBg,
                                    contentColor = VpnColors.WarnAmber
                                )
                            ) {
                                Icon(Icons.Default.CleaningServices, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(5.dp))
                                Text("一键清除 Claude 后台", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            }
                            OutlinedButton(
                                onClick = onOpenClaudeAppSettings,
                                modifier = Modifier.weight(0.9f)
                            ) {
                                Icon(Icons.AutoMirrored.Filled.OpenInNew, contentDescription = null, tint = VpnColors.TextPrimary, modifier = Modifier.size(14.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("强行停止页", color = VpnColors.TextPrimary, fontSize = 11.sp)
                            }
                        }
                        Spacer(Modifier.height(8.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = onTripBlackhole,
                                modifier = Modifier.weight(1f)
                            ) {
                                Icon(Icons.Default.PowerSettingsNew, contentDescription = null, tint = VpnColors.KillRed, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("黑洞熔断", color = VpnColors.KillRed, fontSize = 12.sp)
                            }
                            OutlinedButton(
                                onClick = onStopVpnCompletely,
                                modifier = Modifier.weight(1f)
                            ) {
                                Icon(Icons.Default.Stop, contentDescription = null, tint = VpnColors.TextSecondary, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("完全关闭VPN", color = VpnColors.TextSecondary, fontSize = 12.sp)
                            }
                        }
                    }

                    VpnGuardStatus.BLACKHOLE_KILL_SWITCH -> {
                        Button(
                            onClick = onReverify,
                            modifier = Modifier.fillMaxWidth(),
                            colors = ButtonDefaults.buttonColors(containerColor = VpnColors.AccentTeal)
                        ) {
                            Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("重新校验出口并恢复官方 Claude 网络", fontWeight = FontWeight.Bold)
                        }
                        Spacer(Modifier.height(10.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(onClick = onNavigateToNodes, modifier = Modifier.weight(1f)) {
                                Text("切换节点", color = VpnColors.TextPrimary, fontSize = 12.sp)
                            }
                            OutlinedButton(onClick = onStopVpnCompletely, modifier = Modifier.weight(1f)) {
                                Text("彻底关闭VPN", color = VpnColors.TextSecondary, fontSize = 12.sp)
                            }
                        }
                    }

                    VpnGuardStatus.STARTING_CORE, VpnGuardStatus.VERIFYING_EXIT -> {
                        OutlinedButton(onClick = onStopVpnCompletely, modifier = Modifier.fillMaxWidth()) {
                            Text("取消并关闭", color = VpnColors.TextSecondary)
                        }
                    }
                }
            }
        }

        // 2. Official Claude App Detection & Isolation Scope Card
        Surface(
            color = VpnColors.SurfaceDark,
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, VpnColors.BorderDark, RoundedCornerShape(16.dp))
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        if (state.anyAnthropicAppInstalled) Icons.Default.CheckCircle else Icons.Default.Warning,
                        contentDescription = null,
                        tint = if (state.anyAnthropicAppInstalled) VpnColors.ShieldGreen else VpnColors.WarnAmber,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        val detectedParts = buildList {
                            if (state.officialClaudeInstalled) add("Claude (v${state.officialClaudeVersion ?: "?"})")
                            if (state.claudeDuetInstalled) add("Duet (v${state.claudeDuetVersion ?: "?"})")
                        }
                        Text(
                            text = if (detectedParts.isNotEmpty())
                                "已检测到: ${detectedParts.joinToString(" + ")}"
                            else
                                "未检测到官方 Claude 或 Claude Duet",
                            color = VpnColors.TextPrimary,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "默认隔离: com.anthropic.claude + com.anthropic.aibo · 其他未勾选应用 100% 直连",
                            color = VpnColors.TextSecondary,
                            fontSize = 11.sp
                        )
                    }
                }

                if (!state.anyAnthropicAppInstalled && !settings.globalMode) {
                    Surface(
                        color = VpnColors.KillRedBg,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                "小米/澎湃OS 权限提示：当前系统隐藏了第三方应用列表，导致分应用模式无法捕获 com.anthropic.claude（否则 Claude 会走国内直连！）。请二选一：",
                                color = VpnColors.KillRed,
                                fontSize = 11.sp,
                                lineHeight = 15.sp
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                                Button(
                                    onClick = { onToggleGlobalMode(true) },
                                    modifier = Modifier.weight(1f),
                                    colors = ButtonDefaults.buttonColors(containerColor = VpnColors.AccentTeal)
                                ) {
                                    Text("一键开全局隔离", fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                }
                                OutlinedButton(
                                    onClick = onOpenSelfAppSettings,
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text("去开读取应用列表", color = VpnColors.TextPrimary, fontSize = 11.sp)
                                }
                            }
                        }
                    }
                }

                // Global Mode switch (100% immune to HyperOS GET_INSTALLED_APPS / GBox / clones)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                        Text("整机全局黑洞隔离模式（小米/澎湃OS 推荐）", color = VpnColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                        Text("开启后接管整机全部应用（100% 包含 Claude/浏览器/Google 登录，不受系统隐藏应用列表影响）；关闭则仅隔离已勾选应用。", color = VpnColors.TextSecondary, fontSize = 11.sp, lineHeight = 15.sp)
                    }
                    Switch(
                        checked = settings.globalMode,
                        onCheckedChange = onToggleGlobalMode,
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = VpnColors.BgDark,
                            checkedTrackColor = VpnColors.AccentTeal
                        )
                    )
                }

                // Helper switch for Google OAuth login inside official Claude app
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                        Text("包含 Google Play 验证与登录通道 (推荐开启)", color = VpnColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                        Text("将 Play 商店 / GMS / GSF / Chrome 纳入隔离隧道，解决「未通过 Play 验证」与 Google 登录报错", color = VpnColors.TextSecondary, fontSize = 11.sp, lineHeight = 15.sp)
                    }
                    Switch(
                        checked = settings.includeGoogleLoginHelpers,
                        onCheckedChange = onToggleGoogleHelpers,
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = VpnColors.BgDark,
                            checkedTrackColor = VpnColors.AccentTeal
                        )
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = onNavigateToSecurity,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("管理隔离应用/规则", color = VpnColors.TextPrimary, fontSize = 12.sp)
                    }
                    OutlinedButton(
                        onClick = {
                            runCatching {
                                context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Default.Settings, contentDescription = null, tint = VpnColors.AccentTeal, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("系统始终开启VPN", color = VpnColors.AccentTeal, fontSize = 12.sp)
                    }
                }
            }
        }

        // 3. Anti-Ban Reminder Card
        Surface(
            color = VpnColors.CardDark,
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("防封原理说明（与普通代理软件的区别）", color = VpnColors.AccentTeal, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Text(
                    "1. 采用系统 Per-App Allowlist 白名单隔离，仅捕获官方 Claude 的 IPv4 + IPv6 + DNS（FakeIP 远端解析，零国内 DNS 泄露）。\n" +
                        "2. 代理断线、切网或检测到香港/大陆出口时，不关闭 VPN，而是自动保持「黑洞 TUN」吞掉官方 Claude 全部数据包，做到物理级断网不直连。\n" +
                        "3. 建议在系统 VPN 设置中为本应用开启「始终开启的 VPN」，重启后也能自动进入黑洞防护。",
                    color = VpnColors.TextSecondary,
                    fontSize = 11.sp,
                    lineHeight = 16.sp
                )
            }
        }
    }
}

@Composable
private fun MetricItem(label: String, value: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(value, color = VpnColors.TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.Bold)
        Text(label, color = VpnColors.TextSecondary, fontSize = 11.sp)
    }
}

private fun formatBytes(bytes: Long): String {
    return when {
        bytes < 1024 -> "${bytes}B"
        bytes < 1024 * 1024 -> String.format(Locale.US, "%.1fKB", bytes / 1024.0)
        bytes < 1024 * 1024 * 1024 -> String.format(Locale.US, "%.2fMB", bytes / (1024.0 * 1024.0))
        else -> String.format(Locale.US, "%.2fGB", bytes / (1024.0 * 1024.0 * 1024.0))
    }
}
