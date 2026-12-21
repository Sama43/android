package com.claudeguard.vpn.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.CloudSync
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.Warning
import androidx.compose.foundation.verticalScroll
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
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
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.claudeguard.vpn.core.NodeUriParser
import com.claudeguard.vpn.core.VpnGuardEngine
import com.claudeguard.vpn.model.ExitCheckResult
import com.claudeguard.vpn.model.ProxyNode
import com.claudeguard.vpn.model.SubscriptionProfile
import com.claudeguard.vpn.model.VpnGuardState
import com.claudeguard.vpn.model.VpnGuardStatus
import com.claudeguard.vpn.ui.theme.VpnColors
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val RISKY_OR_INFO_KEYWORDS = listOf(
    "香港", "hong kong", "hongkong", "🇭🇰", " hk", "hk ", "hk-", "-hk", "hk_", "_hk", "hk0", "hk1", "hk2",
    "澳门", "macau", "macao", "🇲🇴", "中国", "回国", "大陆", "俄罗斯", "russia", "🇷🇺",
    "剩余流量", "套餐到期", "过期时间", "官网", "失联", "重置", "续费", "公告", "群组", "traffic", "expire"
)

private fun isLikelyRiskyOrInfoNode(name: String): Boolean {
    val lower = name.lowercase()
    return RISKY_OR_INFO_KEYWORDS.any { lower.contains(it) } ||
        Regex("(^|[\\s\\-_\\[\\(])(hk|cn|mo|ru)([\\s\\-_\\]\\)0-9]|$)", RegexOption.IGNORE_CASE).containsMatchIn(name)
}

@Composable
fun NodesScreen(
    state: VpnGuardState,
    nodes: List<ProxyNode>,
    subscriptions: List<SubscriptionProfile>,
    onImportText: (String) -> NodeUriParser.ParseBatchResult,
    onAddSubscription: suspend (name: String, url: String, allowDirectBootstrap: Boolean) -> Result<VpnGuardEngine.SubscriptionSyncSummary>,
    onRefreshSubscription: suspend (subId: String) -> Result<VpnGuardEngine.SubscriptionSyncSummary>,
    onDeleteSubscription: (subId: String) -> Unit,
    onConnectNode: (String) -> Unit,
    onStopVpn: () -> Unit,
    onDeleteNode: (String) -> Unit,
    onTestNode: suspend (ProxyNode) -> ExitCheckResult,
    onSetSkipTlsVerify: (nodeId: String, skip: Boolean) -> Unit,
    onOpenDashboard: () -> Unit
) {
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()

    var showImportDialog by remember { mutableStateOf(false) }
    var importDialogInitialTab by remember { mutableIntStateOf(0) }
    var feedbackBanner by remember { mutableStateOf<Pair<Boolean, String>?>(null) }
    var testingNodeIds by remember { mutableStateOf<Set<String>>(emptySet()) }
    var refreshingSubIds by remember { mutableStateOf<Set<String>>(emptySet()) }
    var inspectedNodeId by remember { mutableStateOf<String?>(null) }

    var searchQuery by remember { mutableStateOf("") }
    var hideRiskyNodes by remember { mutableStateOf(true) }
    var selectedSubFilter by remember { mutableStateOf<String?>(null) }

    val filteredNodes = remember(nodes, searchQuery, hideRiskyNodes, selectedSubFilter) {
        nodes.filter { node ->
            val matchSub = when (selectedSubFilter) {
                null -> true
                "manual" -> node.subscriptionId == null
                else -> node.subscriptionId == selectedSubFilter
            }
            val matchRisk = !hideRiskyNodes || !isLikelyRiskyOrInfoNode(node.name) || node.id == state.activeNodeId
            val matchQuery = searchQuery.isBlank() ||
                node.name.contains(searchQuery, ignoreCase = true) ||
                node.server.contains(searchQuery, ignoreCase = true) ||
                node.protocol.label.contains(searchQuery, ignoreCase = true)
            matchSub && matchRisk && matchQuery
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(VpnColors.BgDark)
            .padding(horizontal = 16.dp, vertical = 10.dp)
    ) {
        Text("代理节点与机场订阅", color = VpnColors.TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold)
        Text("内置 sing-box 1.14.4 · 支持 Clash YAML / Base64 机场订阅与单节点", color = VpnColors.TextSecondary, fontSize = 11.sp)

        Spacer(Modifier.height(10.dp))

        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = { importDialogInitialTab = 0; showImportDialog = true },
                modifier = Modifier.weight(1.1f),
                colors = ButtonDefaults.buttonColors(containerColor = VpnColors.AccentTeal),
                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 8.dp)
            ) {
                Icon(Icons.Default.CloudSync, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(5.dp))
                Text("添加机场订阅", fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
            }
            OutlinedButton(
                onClick = {
                    val text = clipboard.getText()?.text.orEmpty().trim()
                    if (text.isBlank()) {
                        feedbackBanner = false to "剪贴板为空"
                    } else if ((text.startsWith("http://") || text.startsWith("https://")) && !text.contains("\n")) {
                        importDialogInitialTab = 0
                        showImportDialog = true
                        feedbackBanner = true to "已识别剪贴板订阅链接，请点击拉取保存"
                    } else {
                        val res = onImportText(text)
                        feedbackBanner = if (res.nodes.isNotEmpty()) {
                            true to "成功导入 ${res.nodes.size} 个节点"
                        } else {
                            false to (res.errors.firstOrNull() ?: "未能识别剪贴板内容")
                        }
                    }
                },
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 8.dp)
            ) {
                Icon(Icons.Default.ContentPaste, contentDescription = null, tint = VpnColors.TextPrimary, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp))
                Text("剪贴板导入", color = VpnColors.TextPrimary, fontSize = 12.sp)
            }
            OutlinedButton(
                onClick = { importDialogInitialTab = 1; showImportDialog = true },
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp)
            ) {
                Icon(Icons.Default.Add, contentDescription = "手动添加", tint = VpnColors.TextPrimary, modifier = Modifier.size(17.dp))
            }
        }

        feedbackBanner?.let { (ok, msg) ->
            Spacer(Modifier.height(8.dp))
            Surface(
                color = if (ok) VpnColors.ShieldGreenBg else VpnColors.KillRedBg,
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = msg,
                    color = if (ok) VpnColors.ShieldGreen else VpnColors.KillRed,
                    fontSize = 12.sp,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)
                )
            }
        }

        Spacer(Modifier.height(8.dp))

        LazyColumn(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(10.dp),
            contentPadding = PaddingValues(bottom = 16.dp)
        ) {
            if (subscriptions.isNotEmpty()) {
                item(key = "subs_hdr") {
                    Text("已保存的机场订阅 (${subscriptions.size})", color = VpnColors.TextSecondary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                }
                items(subscriptions, key = { "sub_${it.id}" }) { sub ->
                    val isRefreshing = sub.id in refreshingSubIds
                    SubscriptionCard(
                        sub = sub,
                        isRefreshing = isRefreshing,
                        onRefresh = {
                            refreshingSubIds = refreshingSubIds + sub.id
                            scope.launch {
                                val res = onRefreshSubscription(sub.id)
                                refreshingSubIds = refreshingSubIds - sub.id
                                res.onSuccess { feedbackBanner = true to "「${it.subscription.name}」已更新 ${it.importedCount} 个节点" }
                                    .onFailure { feedbackBanner = false to (it.message ?: "更新失败") }
                            }
                        },
                        onDelete = {
                            if (selectedSubFilter == sub.id) selectedSubFilter = null
                            onDeleteSubscription(sub.id)
                        }
                    )
                }
            }

            if (nodes.isNotEmpty()) {
                item(key = "search_bar") {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedTextField(
                            value = searchQuery,
                            onValueChange = { searchQuery = it },
                            placeholder = { Text("搜索节点（美国 / 日本 / 新加坡 / 台湾 / 家宽）", fontSize = 12.sp) },
                            leadingIcon = { Icon(Icons.Default.Search, contentDescription = null, modifier = Modifier.size(18.dp)) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            FilterChip(
                                selected = hideRiskyNodes,
                                onClick = { hideRiskyNodes = !hideRiskyNodes },
                                label = { Text(if (hideRiskyNodes) "已隐藏香港/提示节点" else "显示全部(含香港)", fontSize = 11.sp) }
                            )
                            FilterChip(
                                selected = selectedSubFilter == null,
                                onClick = { selectedSubFilter = null },
                                label = { Text("全部 (${nodes.size})", fontSize = 11.sp) }
                            )
                            subscriptions.forEach { sub ->
                                FilterChip(
                                    selected = selectedSubFilter == sub.id,
                                    onClick = { selectedSubFilter = sub.id },
                                    label = { Text("${sub.name} (${sub.nodeCount})", fontSize = 11.sp) }
                                )
                            }
                        }
                        Text("显示 ${filteredNodes.size} / ${nodes.size} 个节点", color = VpnColors.TextSecondary, fontSize = 11.sp)
                    }
                }
            }

            if (filteredNodes.isEmpty()) {
                item(key = "empty") {
                    Box(Modifier.fillMaxWidth().padding(vertical = 36.dp), contentAlignment = Alignment.Center) {
                        Text(
                            if (nodes.isEmpty()) "点击上方「添加机场订阅」导入你的机场节点" else "当前筛选下无匹配节点",
                            color = VpnColors.TextSecondary,
                            fontSize = 13.sp
                        )
                    }
                }
            } else {
                items(filteredNodes, key = { it.id }) { node ->
                    val isActive = state.activeNodeId == node.id &&
                        state.status in setOf(VpnGuardStatus.PROTECTED, VpnGuardStatus.STARTING_CORE, VpnGuardStatus.VERIFYING_EXIT)
                    val isTesting = node.id in testingNodeIds
                    val isRisky = isLikelyRiskyOrInfoNode(node.name)
                    NodeCard(
                        node = node,
                        isActive = isActive,
                        isProtected = isActive && state.status == VpnGuardStatus.PROTECTED,
                        isTesting = isTesting,
                        isRisky = isRisky,
                        onConnect = {
                            onConnectNode(node.id)
                            onOpenDashboard()
                        },
                        onStop = onStopVpn,
                        onTest = {
                            testingNodeIds = testingNodeIds + node.id
                            scope.launch {
                                val res = onTestNode(node)
                                testingNodeIds = testingNodeIds - node.id
                                feedbackBanner = if (res.success) {
                                    true to "${node.name}: 出口 ${res.countryCode} (${res.exitIp}) · ${res.latencyMs}ms"
                                } else {
                                    false to "${node.name} 测试失败: ${res.error}"
                                }
                            }
                        },
                        onInspect = { inspectedNodeId = node.id },
                        onDelete = { onDeleteNode(node.id) }
                    )
                }
            }
        }
    }

    val inspectedNode = inspectedNodeId?.let { id -> nodes.firstOrNull { it.id == id } }
    if (inspectedNode != null) {
        NodeInspectorDialog(
            node = inspectedNode,
            onToggleSkipTlsVerify = { skip -> onSetSkipTlsVerify(inspectedNode.id, skip) },
            onTestNode = { onTestNode(inspectedNode) },
            onDismiss = { inspectedNodeId = null }
        )
    }

    if (showImportDialog) {
        val clip = clipboard.getText()?.text.orEmpty().trim()
        val prefill = if ((clip.startsWith("http://") || clip.startsWith("https://")) && !clip.contains("\n")) clip else ""
        ImportNodeDialog(
            initialTab = importDialogInitialTab,
            prefillSubUrl = prefill,
            hasActiveCore = state.coreRunning && state.corePort > 0,
            onDismiss = { showImportDialog = false },
            onAddSub = { name, url, allowDirect, onDone ->
                scope.launch {
                    val res = onAddSubscription(name, url, allowDirect)
                    onDone()
                    res.onSuccess {
                        feedbackBanner = true to "已导入订阅「${it.subscription.name}」共 ${it.importedCount} 个节点"
                        showImportDialog = false
                    }.onFailure {
                        feedbackBanner = false to (it.message ?: "订阅拉取失败")
                    }
                }
            },
            onImportRaw = { text ->
                val res = onImportText(text)
                feedbackBanner = if (res.nodes.isNotEmpty()) {
                    true to "成功导入 ${res.nodes.size} 个节点"
                } else {
                    false to (res.errors.firstOrNull() ?: "解析失败")
                }
                if (res.nodes.isNotEmpty()) showImportDialog = false
            }
        )
    }
}

@Composable
private fun SubscriptionCard(
    sub: SubscriptionProfile,
    isRefreshing: Boolean,
    onRefresh: () -> Unit,
    onDelete: () -> Unit
) {
    Surface(
        color = VpnColors.CardDark,
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth().border(1.dp, VpnColors.BorderDark, RoundedCornerShape(12.dp))
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.CloudSync, contentDescription = null, tint = VpnColors.AccentTeal, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(sub.name, color = VpnColors.TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Spacer(Modifier.width(6.dp))
                    Text("${sub.nodeCount} 节点", color = VpnColors.AccentTeal, fontSize = 11.sp)
                }
                val meta = buildList {
                    val total = sub.totalBytes
                    if (total != null && total > 0) {
                        val used = (sub.uploadBytes ?: 0L) + (sub.downloadBytes ?: 0L)
                        add("已用 ${String.format(Locale.US, "%.1fGB", used / 1073741824.0)} / ${String.format(Locale.US, "%.1fGB", total / 1073741824.0)}")
                    }
                    val exp = sub.expireTimestampSec
                    if (exp != null && exp > 0) {
                        add("到期 ${SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date(exp * 1000L))}")
                    }
                }.joinToString(" · ")
                if (meta.isNotEmpty()) {
                    Text(meta, color = VpnColors.TextSecondary, fontSize = 11.sp)
                }
            }
            IconButton(onClick = onRefresh, enabled = !isRefreshing, modifier = Modifier.size(34.dp)) {
                if (isRefreshing) CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = VpnColors.AccentTeal)
                else Icon(Icons.Default.Refresh, contentDescription = "更新订阅", tint = VpnColors.ShieldGreen, modifier = Modifier.size(19.dp))
            }
            IconButton(onClick = onDelete, modifier = Modifier.size(32.dp)) {
                Icon(Icons.Default.Delete, contentDescription = "删除订阅", tint = VpnColors.TextSecondary, modifier = Modifier.size(17.dp))
            }
        }
    }
}

@Composable
private fun NodeCard(
    node: ProxyNode,
    isActive: Boolean,
    isProtected: Boolean,
    isTesting: Boolean,
    isRisky: Boolean,
    onConnect: () -> Unit,
    onStop: () -> Unit,
    onTest: () -> Unit,
    onInspect: () -> Unit,
    onDelete: () -> Unit
) {
    val borderColor = when {
        isProtected -> VpnColors.ShieldGreen.copy(alpha = 0.7f)
        isActive -> VpnColors.WarnAmber.copy(alpha = 0.7f)
        isRisky -> VpnColors.WarnAmber.copy(alpha = 0.35f)
        else -> VpnColors.BorderDark
    }
    Surface(
        color = VpnColors.SurfaceDark,
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth().border(1.dp, borderColor, RoundedCornerShape(14.dp))
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier.clip(RoundedCornerShape(6.dp)).background(VpnColors.AccentTealBg).padding(horizontal = 7.dp, vertical = 3.dp)
                ) {
                    Text(node.protocol.label, color = VpnColors.AccentTeal, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                }
                Spacer(Modifier.width(8.dp))
                Text(node.name, color = VpnColors.TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                if (isRisky) Icon(Icons.Default.Warning, contentDescription = null, tint = VpnColors.WarnAmber, modifier = Modifier.size(16.dp))
                if (isProtected) Icon(Icons.Default.CheckCircle, contentDescription = null, tint = VpnColors.ShieldGreen, modifier = Modifier.size(18.dp))
            }
            Spacer(Modifier.height(4.dp))
            Text(
                "${node.server}:${node.port}" + if (isRisky) " · 注意：Claude 不支持香港/大陆" else "",
                color = if (isRisky) VpnColors.WarnAmber else VpnColors.TextSecondary,
                fontSize = 11.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            if (node.skipsTlsVerification()) {
                Spacer(Modifier.height(2.dp))
                Text("此节点已关闭 TLS 证书验证 (skip-cert-verify)", color = VpnColors.KillRed, fontSize = 10.sp)
            }
            if (node.lastExitCountry != null || node.lastLatencyMs != null) {
                Spacer(Modifier.height(4.dp))
                Text(
                    listOfNotNull(node.lastExitCountry?.let { "出口: $it" }, node.lastExitIp, node.lastLatencyMs?.let { "${it}ms" }, node.lastExitOrg).joinToString(" · "),
                    color = VpnColors.ShieldGreen,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(Modifier.height(10.dp))
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                if (isActive) {
                    OutlinedButton(onClick = onStop, modifier = Modifier.weight(1f), contentPadding = PaddingValues(vertical = 6.dp)) {
                        Icon(Icons.Default.Stop, contentDescription = null, tint = VpnColors.KillRed, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("关闭隔离VPN", color = VpnColors.KillRed, fontSize = 12.sp)
                    }
                } else {
                    Button(
                        onClick = onConnect,
                        modifier = Modifier.weight(1f),
                        colors = ButtonDefaults.buttonColors(containerColor = VpnColors.AccentTeal),
                        contentPadding = PaddingValues(vertical = 6.dp)
                    ) {
                        Icon(Icons.Default.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("以此节点隔离官方 Claude", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
                OutlinedButton(onClick = onTest, enabled = !isTesting, contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp)) {
                    if (isTesting) CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp)
                    else Icon(Icons.Default.Speed, contentDescription = null, tint = VpnColors.TextPrimary, modifier = Modifier.size(15.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("测速", color = VpnColors.TextPrimary, fontSize = 12.sp)
                }
                IconButton(onClick = onInspect, modifier = Modifier.size(34.dp)) {
                    Icon(Icons.Default.Tune, contentDescription = "TLS/配置诊断", tint = VpnColors.TextSecondary, modifier = Modifier.size(18.dp))
                }
                IconButton(onClick = onDelete, modifier = Modifier.size(34.dp)) {
                    Icon(Icons.Default.Delete, contentDescription = "删除", tint = VpnColors.TextSecondary, modifier = Modifier.size(18.dp))
                }
            }
        }
    }
}

@Composable
private fun ImportNodeDialog(
    initialTab: Int,
    prefillSubUrl: String,
    hasActiveCore: Boolean,
    onDismiss: () -> Unit,
    onAddSub: (name: String, url: String, allowDirect: Boolean, onDone: () -> Unit) -> Unit,
    onImportRaw: (String) -> Unit
) {
    var tab by remember { mutableIntStateOf(initialTab) }
    var subName by remember { mutableStateOf("") }
    var subUrl by remember { mutableStateOf(prefillSubUrl) }
    var allowDirect by remember { mutableStateOf(true) }
    var loading by remember { mutableStateOf(false) }
    var rawText by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = { if (!loading) onDismiss() },
        containerColor = VpnColors.SurfaceDark,
        title = { Text("导入机场订阅 / 节点", color = VpnColors.TextPrimary, fontWeight = FontWeight.Bold) },
        text = {
            Column(modifier = Modifier.fillMaxWidth()) {
                TabRow(selectedTabIndex = tab, containerColor = VpnColors.CardDark, contentColor = VpnColors.AccentTeal) {
                    Tab(selected = tab == 0, onClick = { tab = 0 }, text = { Text("机场订阅", fontSize = 12.sp) })
                    Tab(selected = tab == 1, onClick = { tab = 1 }, text = { Text("链接 / YAML / JSON", fontSize = 12.sp) })
                }
                Spacer(Modifier.height(12.dp))
                if (tab == 0) {
                    OutlinedTextField(
                        value = subName,
                        onValueChange = { subName = it },
                        label = { Text("订阅名称 (可选)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = subUrl,
                        onValueChange = { subUrl = it },
                        label = { Text("机场订阅链接 (Clash / V2Ray)") },
                        leadingIcon = { Icon(Icons.Default.Link, contentDescription = null) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                            Text(
                                if (hasActiveCore) "将通过代理内核拉取订阅" else "无代理时允许直连拉取订阅地址",
                                color = if (hasActiveCore) VpnColors.ShieldGreen else VpnColors.TextPrimary,
                                fontSize = 12.sp
                            )
                            Text("仅拉取机场列表，不影响官方 Claude 隔离", color = VpnColors.TextSecondary, fontSize = 10.sp)
                        }
                        Switch(
                            checked = allowDirect,
                            onCheckedChange = { allowDirect = it },
                            colors = SwitchDefaults.colors(checkedThumbColor = VpnColors.BgDark, checkedTrackColor = VpnColors.AccentTeal)
                        )
                    }
                } else {
                    OutlinedTextField(
                        value = rawText,
                        onValueChange = { rawText = it },
                        label = { Text("粘贴 vless/vmess/trojan/ss/hy2/anytls 链接或 Clash YAML") },
                        minLines = 5,
                        maxLines = 8,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !loading,
                onClick = {
                    if (tab == 0) {
                        if (subUrl.isNotBlank()) {
                            loading = true
                            onAddSub(subName, subUrl.trim(), allowDirect) { loading = false }
                        }
                    } else {
                        onImportRaw(rawText)
                    }
                },
                colors = ButtonDefaults.buttonColors(containerColor = VpnColors.AccentTeal)
            ) {
                if (loading) {
                    CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = VpnColors.BgDark)
                    Spacer(Modifier.width(6.dp))
                    Text("拉取中...")
                } else {
                    Text(if (tab == 0) "拉取并保存" else "导入")
                }
            }
        },
        dismissButton = {
            TextButton(enabled = !loading, onClick = onDismiss) {
                Text("取消", color = VpnColors.TextSecondary)
            }
        }
    )
}

@Composable
private fun NodeInspectorDialog(
    node: ProxyNode,
    onToggleSkipTlsVerify: (Boolean) -> Unit,
    onTestNode: suspend () -> ExitCheckResult,
    onDismiss: () -> Unit
) {
    val scope = rememberCoroutineScope()
    val prettyJson = remember { Json { prettyPrint = true; ignoreUnknownKeys = true } }
    var probing by remember { mutableStateOf(false) }
    var probeBanner by remember { mutableStateOf<Pair<Boolean, String>?>(null) }

    val parsedObj = remember(node.singBoxOutboundJson) {
        runCatching { Json.parseToJsonElement(node.singBoxOutboundJson).jsonObject }.getOrNull()
    }
    val tlsObj = parsedObj?.get("tls")?.let { runCatching { it.jsonObject }.getOrNull() }
    val hasTls = tlsObj?.get("enabled")?.jsonPrimitive?.booleanOrNull == true
    val realityObj = tlsObj?.get("reality")?.let { runCatching { it.jsonObject }.getOrNull() }
    val hasReality = realityObj?.get("enabled")?.jsonPrimitive?.booleanOrNull == true
    val sni = tlsObj?.get("server_name")?.jsonPrimitive?.contentOrNull
    val flow = parsedObj?.get("flow")?.jsonPrimitive?.contentOrNull
    val shortId = realityObj?.get("short_id")?.jsonPrimitive?.contentOrNull.orEmpty()

    val redactedJson = remember(node.singBoxOutboundJson) {
        runCatching {
            val map = Json.parseToJsonElement(node.singBoxOutboundJson).jsonObject.toMutableMap()
            for (k in listOf("uuid", "password", "username")) {
                if (map.containsKey(k)) map[k] = JsonPrimitive("***")
            }
            map["obfs"]?.let { obfsEl ->
                val obfs = obfsEl.jsonObject.toMutableMap()
                if (obfs.containsKey("password")) obfs["password"] = JsonPrimitive("***")
                map["obfs"] = JsonObject(obfs)
            }
            prettyJson.encodeToString(JsonObject.serializer(), JsonObject(map))
        }.getOrDefault("{}")
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = VpnColors.SurfaceDark,
        title = { Text("节点 TLS / 配置诊断", color = VpnColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 16.sp) },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text("名称：${node.name}", color = VpnColors.TextPrimary, fontSize = 12.sp)
                Text("地址：${node.protocol.label} · ${node.server}:${node.port}", color = VpnColors.TextSecondary, fontSize = 11.sp)
                if (!flow.isNullOrBlank()) Text("Flow：$flow", color = VpnColors.TextSecondary, fontSize = 11.sp)
                if (!sni.isNullOrBlank()) Text("TLS SNI：$sni", color = VpnColors.TextSecondary, fontSize = 11.sp)
                if (hasReality) Text("Reality：已启用 (short_id 长度 ${shortId.length})", color = VpnColors.AccentTeal, fontSize = 11.sp)

                if (hasTls && !hasReality) {
                    Row(
                        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(VpnColors.CardDark).padding(10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                            Text("跳过 TLS 证书验证 (skip-cert-verify)", color = VpnColors.TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            Text("仅在节点使用自签证书或纯 IP TLS 时开启。", color = VpnColors.TextSecondary, fontSize = 10.sp)
                        }
                        Switch(
                            checked = node.skipsTlsVerification(),
                            onCheckedChange = onToggleSkipTlsVerify,
                            colors = SwitchDefaults.colors(checkedThumbColor = VpnColors.BgDark, checkedTrackColor = VpnColors.WarnAmber)
                        )
                    }
                }

                Button(
                    enabled = !probing,
                    onClick = {
                        probing = true
                        probeBanner = null
                        scope.launch {
                            val res = onTestNode()
                            probeBanner = if (res.success) {
                                true to "通过：${res.countryCode} · ${res.exitIp} (${res.latencyMs}ms)"
                            } else {
                                false to (res.error ?: "测速失败")
                            }
                            probing = false
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = VpnColors.AccentTeal)
                ) {
                    if (probing) {
                        CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = VpnColors.BgDark)
                        Spacer(Modifier.width(6.dp))
                        Text("正在通过 sing-box 探测...", fontSize = 12.sp)
                    } else {
                        Text("立即测速并查看内核诊断", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    }
                }

                probeBanner?.let { (ok, msg) ->
                    Text(msg, color = if (ok) VpnColors.ShieldGreen else VpnColors.KillRed, fontSize = 11.sp)
                }

                Surface(color = VpnColors.CardDark, shape = RoundedCornerShape(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = redactedJson,
                        color = VpnColors.TextSecondary,
                        fontSize = 10.sp,
                        lineHeight = 14.sp,
                        modifier = Modifier.padding(8.dp)
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("完成", color = VpnColors.AccentTeal) }
        }
    )
}
