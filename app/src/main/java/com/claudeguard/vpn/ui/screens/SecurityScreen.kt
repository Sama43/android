package com.claudeguard.vpn.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.claudeguard.vpn.model.EventLevel
import com.claudeguard.vpn.model.InstalledAppInfo
import com.claudeguard.vpn.model.VpnGuardSettings
import com.claudeguard.vpn.model.VpnGuardState
import com.claudeguard.vpn.model.VpnGuardStatus
import com.claudeguard.vpn.ui.theme.VpnColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun SecurityScreen(
    state: VpnGuardState,
    settings: VpnGuardSettings,
    onLoadInstalledApps: () -> List<InstalledAppInfo>,
    onUpdateSettings: ((VpnGuardSettings) -> VpnGuardSettings) -> Unit,
    onPinExitIp: () -> Unit,
    onClearPinnedIp: () -> Unit,
    onReverify: () -> Unit,
    onClearLogs: () -> Unit
) {
    val clipboard = LocalClipboardManager.current
    val scroll = rememberScrollState()
    var showCountriesDialog by remember { mutableStateOf(false) }
    var showAppsPicker by remember { mutableStateOf(false) }
    var installedApps by remember { mutableStateOf<List<InstalledAppInfo>>(emptyList()) }
    var logTab by remember { mutableIntStateOf(0) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(VpnColors.BgDark)
            .verticalScroll(scroll)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("应用隔离规则与安全审计", color = VpnColors.TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold)

        // 1. Live VPN Isolation Status Card
        Surface(
            color = VpnColors.SurfaceDark,
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
                .fillMaxWidth()
                .border(
                    1.dp,
                    if (state.status == VpnGuardStatus.PROTECTED) VpnColors.ShieldGreen.copy(alpha = 0.5f) else VpnColors.BorderDark,
                    RoundedCornerShape(16.dp)
                )
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Shield, contentDescription = null, tint = VpnColors.AccentTeal, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Per-App 黑洞 VPN 状态", color = VpnColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                    }
                    IconButton(onClick = onReverify, modifier = Modifier.size(30.dp)) {
                        Icon(Icons.Default.Refresh, contentDescription = "重新校验", tint = VpnColors.AccentTeal, modifier = Modifier.size(18.dp))
                    }
                }

                ProofRow("系统 VPN TUN", if (state.vpnInterfaceActive) (if (state.globalModeActive) "已接管（整机全局隔离）" else "已接管 (${state.capturedPackages.size} 个应用)") else "未开启", state.vpnInterfaceActive)
                ProofRow("hev-socks5-tunnel", if (state.tproxyRunning) "转发中 (MapDNS FakeIP 防 DNS 泄露)" else if (state.vpnInterfaceActive) "已停止（黑洞封锁态）" else "未启动", state.tproxyRunning)
                ProofRow("sing-box 1.14.4", if (state.coreRunning) "运行中 (127.0.0.1:${state.corePort})" else "已停止", state.coreRunning)
                ProofRow("当前出口", listOfNotNull(state.exitCountry, state.exitIp, state.exitCity, state.exitOrg).joinToString(" · ").ifBlank { "未校验" }, state.exitIp != null)

                Spacer(Modifier.height(4.dp))
                if (settings.lockExitIp && settings.pinnedExitIp != null) {
                    OutlinedButton(onClick = onClearPinnedIp, modifier = Modifier.fillMaxWidth()) {
                        Icon(Icons.Default.LockOpen, contentDescription = null, tint = VpnColors.WarnAmber, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("解除锁 IP (${settings.pinnedExitIp})", color = VpnColors.WarnAmber, fontSize = 12.sp)
                    }
                } else {
                    Button(
                        onClick = onPinExitIp,
                        enabled = state.exitIp != null,
                        modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColors(containerColor = VpnColors.AccentTeal)
                    ) {
                        Icon(Icons.Default.Lock, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("锁定当前出口 IP（漂移瞬间黑洞熔断）", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }

        // 2. Target Apps & Policy Card
        Surface(
            color = VpnColors.SurfaceDark,
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth().border(1.dp, VpnColors.BorderDark, RoundedCornerShape(16.dp))
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("隔离范围与防封策略", color = VpnColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)

                // Target Apps Selector
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("已隔离目标应用 (${settings.effectivePackages().size} 个)", color = VpnColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                        Text(
                            settings.effectivePackages().sorted().joinToString("\n"),
                            color = VpnColors.AccentTeal,
                            fontSize = 11.sp,
                            lineHeight = 15.sp
                        )
                    }
                    OutlinedButton(onClick = {
                        installedApps = onLoadInstalledApps()
                        showAppsPicker = true
                    }) {
                        Icon(Icons.Default.Apps, contentDescription = null, tint = VpnColors.TextPrimary, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("选择应用", color = VpnColors.TextPrimary, fontSize = 12.sp)
                    }
                }

                HorizontalDivider(color = VpnColors.BorderDark)

                // Region rules
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("出口地区熔断规则", color = VpnColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                        Text("禁止地区: ${settings.blockedCountries.sorted().joinToString(",")}", color = VpnColors.KillRed, fontSize = 11.sp)
                        if (settings.allowedCountries.isNotEmpty()) {
                            Text("仅允许白名单: ${settings.allowedCountries.sorted().joinToString(",")}", color = VpnColors.ShieldGreen, fontSize = 11.sp)
                        }
                    }
                    OutlinedButton(onClick = { showCountriesDialog = true }) {
                        Text("编辑地区", color = VpnColors.TextPrimary, fontSize = 12.sp)
                    }
                }

                HorizontalDivider(color = VpnColors.BorderDark)

                Column {
                    Text("后台出口巡检频率", color = VpnColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                    Spacer(Modifier.height(6.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(3, 5, 10, 20).forEach { sec ->
                            FilterChip(
                                selected = settings.watchdogIntervalSec == sec,
                                onClick = { onUpdateSettings { it.copy(watchdogIntervalSec = sec) } },
                                label = { Text("${sec}秒", fontSize = 12.sp) }
                            )
                        }
                    }
                }

                HorizontalDivider(color = VpnColors.BorderDark)

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                        Text("切网瞬时黑洞熔断重检", color = VpnColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                        Text("Wi-Fi 与 4G/5G 切换时立刻将官方 Claude 封入黑洞，出口校验通过后再恢复", color = VpnColors.TextSecondary, fontSize = 11.sp, lineHeight = 15.sp)
                    }
                    Switch(
                        checked = settings.killOnNetworkChange,
                        onCheckedChange = { v -> onUpdateSettings { it.copy(killOnNetworkChange = v) } },
                        colors = SwitchDefaults.colors(checkedThumbColor = VpnColors.BgDark, checkedTrackColor = VpnColors.AccentTeal)
                    )
                }
            }
        }

        // 3. Live Audit Logs
        Surface(
            color = VpnColors.SurfaceDark,
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth().border(1.dp, VpnColors.BorderDark, RoundedCornerShape(16.dp))
        ) {
            Column(modifier = Modifier.padding(14.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text("实时安全审计日志", color = VpnColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Row {
                        IconButton(
                            onClick = {
                                val text = if (logTab == 0) {
                                    state.recentEvents.joinToString("\n") { "[${formatTime(it.timestampMs)}][${it.tag}] ${it.message}" }
                                } else {
                                    state.coreLogs.joinToString("\n")
                                }
                                clipboard.setText(AnnotatedString(text))
                            },
                            modifier = Modifier.size(30.dp)
                        ) {
                            Icon(Icons.Default.ContentCopy, contentDescription = "复制日志", tint = VpnColors.TextSecondary, modifier = Modifier.size(16.dp))
                        }
                        IconButton(onClick = onClearLogs, modifier = Modifier.size(30.dp)) {
                            Icon(Icons.Default.DeleteSweep, contentDescription = "清空日志", tint = VpnColors.TextSecondary, modifier = Modifier.size(16.dp))
                        }
                    }
                }
                Spacer(Modifier.height(6.dp))
                TabRow(selectedTabIndex = logTab, containerColor = VpnColors.CardDark, contentColor = VpnColors.AccentTeal) {
                    Tab(selected = logTab == 0, onClick = { logTab = 0 }, text = { Text("安全事件 (${state.recentEvents.size})", fontSize = 12.sp) })
                    Tab(selected = logTab == 1, onClick = { logTab = 1 }, text = { Text("sing-box 内核 (${state.coreLogs.size})", fontSize = 12.sp) })
                }
                Spacer(Modifier.height(8.dp))
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(VpnColors.BgDark)
                        .padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    if (logTab == 0) {
                        if (state.recentEvents.isEmpty()) Text("暂无日志", color = VpnColors.TextSecondary, fontSize = 11.sp)
                        state.recentEvents.take(40).forEach { ev ->
                            val c = when (ev.level) {
                                EventLevel.SUCCESS -> VpnColors.ShieldGreen
                                EventLevel.WARN -> VpnColors.WarnAmber
                                EventLevel.CRITICAL -> VpnColors.KillRed
                                EventLevel.INFO -> VpnColors.TextSecondary
                            }
                            Text("${formatTime(ev.timestampMs)} [${ev.tag}] ${ev.message}", color = c, fontSize = 11.sp, fontFamily = FontFamily.Monospace, lineHeight = 15.sp)
                        }
                    } else {
                        if (state.coreLogs.isEmpty()) Text("内核尚未输出日志", color = VpnColors.TextSecondary, fontSize = 11.sp)
                        state.coreLogs.takeLast(40).reversed().forEach { line ->
                            Text(line, color = VpnColors.TextSecondary, fontSize = 10.sp, fontFamily = FontFamily.Monospace, lineHeight = 14.sp)
                        }
                    }
                }
            }
        }
    }

    if (showAppsPicker) {
        var appSearch by remember { mutableStateOf("") }
        var picked by remember { mutableStateOf(settings.targetPackages) }
        val filteredApps = remember(installedApps, appSearch) {
            if (appSearch.isBlank()) installedApps
            else installedApps.filter {
                it.label.contains(appSearch, ignoreCase = true) || it.packageName.contains(appSearch, ignoreCase = true)
            }
        }
        AlertDialog(
            onDismissRequest = { showAppsPicker = false },
            containerColor = VpnColors.SurfaceDark,
            title = { Text("选择要隔离的应用", color = VpnColors.TextPrimary, fontWeight = FontWeight.Bold) },
            text = {
                Column(modifier = Modifier.fillMaxWidth()) {
                    OutlinedTextField(
                        value = appSearch,
                        onValueChange = { appSearch = it },
                        placeholder = { Text("搜索应用名或包名 (如 claude)", fontSize = 12.sp) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(8.dp))
                    LazyColumn(modifier = Modifier.fillMaxWidth().heightIn(max = 320.dp)) {
                        items(filteredApps, key = { it.packageName }) { app ->
                            val checked = app.packageName in picked
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        picked = if (checked) picked - app.packageName else picked + app.packageName
                                    }
                                    .padding(vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Checkbox(
                                    checked = checked,
                                    onCheckedChange = { c ->
                                        picked = if (c) picked + app.packageName else picked - app.packageName
                                    }
                                )
                                Column {
                                    val isAnthropic = app.isOfficialClaude || app.isClaudeDuet
                                    val badge = when {
                                        app.isOfficialClaude -> " (官方 Claude)"
                                        app.isClaudeDuet -> " (Claude Duet)"
                                        else -> ""
                                    }
                                    Text(
                                        app.label + badge,
                                        color = if (isAnthropic) VpnColors.AccentTeal else VpnColors.TextPrimary,
                                        fontSize = 13.sp,
                                        fontWeight = if (isAnthropic) FontWeight.Bold else FontWeight.Normal
                                    )
                                    Text(app.packageName, color = VpnColors.TextSecondary, fontSize = 10.sp)
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        val finalSet = picked.ifEmpty { VpnGuardSettings.DEFAULT_TARGET_PACKAGES }
                        onUpdateSettings { it.copy(targetPackages = finalSet) }
                        showAppsPicker = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = VpnColors.AccentTeal)
                ) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = { showAppsPicker = false }) { Text("取消", color = VpnColors.TextSecondary) }
            }
        )
    }

    if (showCountriesDialog) {
        var blockedText by remember { mutableStateOf(settings.blockedCountries.sorted().joinToString(",")) }
        var allowedText by remember { mutableStateOf(settings.allowedCountries.sorted().joinToString(",")) }
        AlertDialog(
            onDismissRequest = { showCountriesDialog = false },
            containerColor = VpnColors.SurfaceDark,
            title = { Text("编辑出口地区熔断规则", color = VpnColors.TextPrimary, fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = blockedText,
                        onValueChange = { blockedText = it },
                        label = { Text("禁止地区代码 (逗号分隔)") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = allowedText,
                        onValueChange = { allowedText = it },
                        label = { Text("仅允许白名单地区 (留空不限制)") },
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        val blocked = blockedText.split(',', ' ', '，').map { it.trim().uppercase() }.filter { it.length == 2 }.toSet()
                        val allowed = allowedText.split(',', ' ', '，').map { it.trim().uppercase() }.filter { it.length == 2 }.toSet()
                        onUpdateSettings { it.copy(blockedCountries = blocked, allowedCountries = allowed) }
                        showCountriesDialog = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = VpnColors.AccentTeal)
                ) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = { showCountriesDialog = false }) { Text("取消", color = VpnColors.TextSecondary) }
            }
        )
    }
}

@Composable
private fun ProofRow(label: String, value: String, ok: Boolean) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, color = VpnColors.TextSecondary, fontSize = 12.sp)
        Spacer(Modifier.width(8.dp))
        Text(value, color = if (ok) VpnColors.ShieldGreen else VpnColors.WarnAmber, fontSize = 11.sp, fontWeight = FontWeight.Medium)
    }
}

private fun formatTime(ts: Long): String = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(ts))
