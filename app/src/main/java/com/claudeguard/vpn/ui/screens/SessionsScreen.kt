package com.claudeguard.vpn.ui.screens

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Badge
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.SwapHoriz
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.claudeguard.vpn.model.AppIdentitySession
import com.claudeguard.vpn.model.ProxyNode
import com.claudeguard.vpn.model.VpnGuardSettings
import com.claudeguard.vpn.model.VpnGuardState
import com.claudeguard.vpn.model.VpnGuardStatus
import com.claudeguard.vpn.ui.theme.VpnColors

@Composable
fun SessionsScreen(
    state: VpnGuardState,
    sessions: List<AppIdentitySession>,
    nodes: List<ProxyNode>,
    onCreateSession: (name: String, accountHint: String, boundNodeId: String, targetPackage: String) -> AppIdentitySession,
    onActivateSession: (sessionId: String) -> Unit,
    onTripBlackholeBeforeSwitch: (reason: String) -> Unit,
    onRebindNode: (sessionId: String, newNodeId: String) -> Unit,
    onPinSessionIp: (sessionId: String, ip: String) -> Unit,
    onClearSessionIp: (sessionId: String) -> Unit,
    onDeleteSession: (sessionId: String) -> Unit,
    onOpenDashboard: () -> Unit,
    onOpenNodesTab: () -> Unit
) {
    val context = LocalContext.current
    var showCreateDialog by remember { mutableStateOf(false) }
    var rebindSession by remember { mutableStateOf<AppIdentitySession?>(null) }
    var deleteSession by remember { mutableStateOf<AppIdentitySession?>(null) }
    var switchGuardSession by remember { mutableStateOf<AppIdentitySession?>(null) }

    fun openAppDetails(pkg: String) {
        runCatching {
            val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.parse("package:$pkg")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(VpnColors.BgDark)
            .padding(horizontal = 16.dp, vertical = 12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("官方 App 身份会话", color = VpnColors.TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                Text("一会话 = 一账号 = 一固定节点 + 独立锁IP防漂移", color = VpnColors.TextSecondary, fontSize = 11.sp)
            }
            Button(
                onClick = { showCreateDialog = true },
                enabled = nodes.isNotEmpty(),
                colors = ButtonDefaults.buttonColors(containerColor = VpnColors.AccentTeal),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp)
            ) {
                Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp))
                Text("新建身份", fontSize = 12.sp, fontWeight = FontWeight.Bold)
            }
        }

        Spacer(Modifier.height(10.dp))

        // Honest Android sandbox notice + 1-tap App Info shortcut for safe account switching
        Surface(
            color = VpnColors.CardDark,
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier.fillMaxWidth().border(1.dp, VpnColors.BorderDark, RoundedCornerShape(12.dp))
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    "安卓非 Root 沙盒说明：每个身份会话严格绑定专属代理节点与出口 IP。若多个会话共用同一个官方 Claude App，切换时将自动切入黑洞断网，防止旧账号 Token 走新节点 IP 串号（也可配合系统「应用双开/工作资料」或直接使用网页版 ClaudeGuard 物理多开）。",
                    color = VpnColors.TextSecondary,
                    fontSize = 11.sp,
                    lineHeight = 15.sp
                )
                OutlinedButton(
                    onClick = { openAppDetails(VpnGuardSettings.OFFICIAL_CLAUDE_PACKAGE) },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) {
                    Icon(Icons.Default.Settings, contentDescription = null, tint = VpnColors.AccentTeal, modifier = Modifier.size(15.dp))
                    Spacer(Modifier.width(5.dp))
                    Text("打开官方 Claude 应用信息（强行停止 / 清除数据切号）", color = VpnColors.AccentTeal, fontSize = 11.sp)
                }
            }
        }

        Spacer(Modifier.height(10.dp))

        if (nodes.isEmpty()) {
            Box(Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text("请先导入机场订阅或代理节点", color = VpnColors.TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(8.dp))
                    Button(
                        onClick = onOpenNodesTab,
                        colors = ButtonDefaults.buttonColors(containerColor = VpnColors.AccentTeal)
                    ) {
                        Icon(Icons.Default.Dns, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("前往导入节点")
                    }
                }
            }
        } else if (sessions.isEmpty()) {
            Box(Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text("尚未创建官方客户端身份会话", color = VpnColors.TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(8.dp))
                    Button(
                        onClick = { showCreateDialog = true },
                        colors = ButtonDefaults.buttonColors(containerColor = VpnColors.AccentTeal)
                    ) {
                        Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("创建第一个身份会话", fontWeight = FontWeight.Bold)
                    }
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(10.dp),
                contentPadding = PaddingValues(bottom = 16.dp)
            ) {
                items(sessions, key = { it.id }) { session ->
                    val boundNode = nodes.firstOrNull { it.id == session.boundNodeId }
                    val isActive = state.activeSessionId == session.id
                    val isProtected = isActive && state.status == VpnGuardStatus.PROTECTED

                    AppSessionCard(
                        session = session,
                        boundNode = boundNode,
                        isActive = isActive,
                        isProtected = isProtected,
                        currentExitIp = if (isProtected) state.exitIp else null,
                        onActivate = {
                            val switchingSamePkg = state.activeSessionId != null &&
                                state.activeSessionId != session.id &&
                                state.activeSessionPackage == session.targetPackage
                            if (switchingSamePkg) {
                                // Engage Blackhole Kill-Switch FIRST so old token cannot touch new IP!
                                onTripBlackholeBeforeSwitch("正在切换同包名身份「${session.name}」，已先切入黑洞断网防串号")
                                switchGuardSession = session
                            } else {
                                onActivateSession(session.id)
                                onOpenDashboard()
                            }
                        },
                        onRebind = { rebindSession = session },
                        onPinIp = { ip -> onPinSessionIp(session.id, ip) },
                        onClearIp = { onClearSessionIp(session.id) },
                        onDelete = { deleteSession = session }
                    )
                }
            }
        }
    }

    if (showCreateDialog) {
        CreateAppSessionDialog(
            nodes = nodes,
            onDismiss = { showCreateDialog = false },
            onCreate = { name, hint, nodeId, pkg ->
                val created = onCreateSession(name, hint, nodeId, pkg)
                showCreateDialog = false
                onActivateSession(created.id)
                onOpenDashboard()
            }
        )
    }

    switchGuardSession?.let { target ->
        AlertDialog(
            onDismissRequest = { switchGuardSession = null },
            containerColor = VpnColors.SurfaceDark,
            title = { Text("防串号安全切号确认", color = VpnColors.WarnAmber, fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "当前已自动将 ${target.targetPackage} 切入「黑洞断网」状态，避免原账号 Token 走新节点 IP。\n\n为保证「一会话仅登一账号」，请先点击下方按钮打开系统应用信息执行【强行停止 + 清除存储】（或在应用内退出旧账号），再点击「确认激活新身份」。",
                        color = VpnColors.TextPrimary,
                        fontSize = 12.sp,
                        lineHeight = 18.sp
                    )
                    OutlinedButton(
                        onClick = { openAppDetails(target.targetPackage) },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Settings, contentDescription = null, tint = VpnColors.AccentTeal, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("去强行停止 / 清除官方 Claude 数据", color = VpnColors.AccentTeal, fontSize = 12.sp)
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        onActivateSession(target.id)
                        switchGuardSession = null
                        onOpenDashboard()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = VpnColors.AccentTeal)
                ) { Text("已清理，激活「${target.name}」") }
            },
            dismissButton = {
                TextButton(onClick = { switchGuardSession = null }) { Text("保持黑洞", color = VpnColors.TextSecondary) }
            }
        )
    }

    rebindSession?.let { sess ->
        var query by remember { mutableStateOf("") }
        var picked by remember { mutableStateOf(sess.boundNodeId) }
        val filtered = remember(nodes, query) {
            if (query.isBlank()) nodes
            else nodes.filter { it.name.contains(query, ignoreCase = true) || it.server.contains(query, ignoreCase = true) }
        }
        AlertDialog(
            onDismissRequest = { rebindSession = null },
            containerColor = VpnColors.SurfaceDark,
            title = { Text("为「${sess.name}」更换绑定节点", color = VpnColors.TextPrimary, fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = query, onValueChange = { query = it }, placeholder = { Text("搜索节点", fontSize = 12.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    LazyColumn(modifier = Modifier.fillMaxWidth().heightIn(max = 260.dp)) {
                        items(filtered, key = { it.id }) { n ->
                            Row(Modifier.fillMaxWidth().clickable { picked = n.id }.padding(vertical = 3.dp), verticalAlignment = Alignment.CenterVertically) {
                                RadioButton(selected = picked == n.id, onClick = { picked = n.id })
                                Text("${n.name} (${n.protocol.label})", color = VpnColors.TextPrimary, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                        }
                    }
                }
            },
            confirmButton = {
                Button(onClick = { onRebindNode(sess.id, picked); rebindSession = null }, colors = ButtonDefaults.buttonColors(containerColor = VpnColors.AccentTeal)) { Text("确认") }
            },
            dismissButton = {
                TextButton(onClick = { rebindSession = null }) { Text("取消", color = VpnColors.TextSecondary) }
            }
        )
    }

    deleteSession?.let { sess ->
        AlertDialog(
            onDismissRequest = { deleteSession = null },
            containerColor = VpnColors.SurfaceDark,
            title = { Text("删除身份「${sess.name}」？", color = VpnColors.TextPrimary, fontWeight = FontWeight.Bold) },
            text = { Text("删除后若该身份正在运行，系统将自动切入黑洞保护防止官方 Claude 直连。", color = VpnColors.TextSecondary, fontSize = 13.sp) },
            confirmButton = {
                Button(onClick = { onDeleteSession(sess.id); deleteSession = null }, colors = ButtonDefaults.buttonColors(containerColor = VpnColors.KillRed)) { Text("删除") }
            },
            dismissButton = {
                TextButton(onClick = { deleteSession = null }) { Text("取消", color = VpnColors.TextSecondary) }
            }
        )
    }
}

@Composable
private fun AppSessionCard(
    session: AppIdentitySession,
    boundNode: ProxyNode?,
    isActive: Boolean,
    isProtected: Boolean,
    currentExitIp: String?,
    onActivate: () -> Unit,
    onRebind: () -> Unit,
    onPinIp: (String) -> Unit,
    onClearIp: () -> Unit,
    onDelete: () -> Unit
) {
    val borderColor = when {
        isProtected -> VpnColors.ShieldGreen.copy(alpha = 0.75f)
        isActive -> VpnColors.WarnAmber.copy(alpha = 0.7f)
        else -> VpnColors.BorderDark
    }
    Surface(
        color = VpnColors.SurfaceDark,
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().border(1.2.dp, borderColor, RoundedCornerShape(16.dp))
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.Badge, contentDescription = null, tint = if (isProtected) VpnColors.ShieldGreen else VpnColors.AccentTeal, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(session.name, color = VpnColors.TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    if (session.accountHint.isNotBlank()) {
                        Text("单账号备忘: ${session.accountHint}", color = VpnColors.AccentTeal, fontSize = 11.sp)
                    }
                }
                if (isProtected) Icon(Icons.Default.CheckCircle, contentDescription = null, tint = VpnColors.ShieldGreen, modifier = Modifier.size(18.dp))
            }

            Box(modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(VpnColors.CardDark).padding(horizontal = 10.dp, vertical = 8.dp)) {
                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(
                        if (boundNode != null) "绑定节点: [${boundNode.protocol.label}] ${boundNode.name}" else "绑定节点已删除",
                        color = if (boundNode != null) VpnColors.TextPrimary else VpnColors.KillRed,
                        fontSize = 12.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        "目标应用: ${session.targetPackage}" + if (session.lockExitIp && session.pinnedExitIp != null) " · 🔒锁IP ${session.pinnedExitIp}" else "",
                        color = if (session.lockExitIp) VpnColors.ShieldGreen else VpnColors.TextSecondary,
                        fontSize = 11.sp
                    )
                }
            }

            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Button(
                    onClick = onActivate,
                    enabled = boundNode != null,
                    modifier = Modifier.weight(1f),
                    colors = ButtonDefaults.buttonColors(containerColor = if (isProtected) VpnColors.ShieldGreen else VpnColors.AccentTeal),
                    contentPadding = PaddingValues(vertical = 6.dp)
                ) {
                    Icon(Icons.Default.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(if (isProtected) "守护中" else "激活此身份", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                }
                IconButton(onClick = onRebind, modifier = Modifier.size(34.dp)) {
                    Icon(Icons.Default.SwapHoriz, contentDescription = "换绑节点", tint = VpnColors.TextPrimary, modifier = Modifier.size(18.dp))
                }
                if (session.lockExitIp && session.pinnedExitIp != null) {
                    IconButton(onClick = onClearIp, modifier = Modifier.size(34.dp)) {
                        Icon(Icons.Default.LockOpen, contentDescription = "解锁IP", tint = VpnColors.WarnAmber, modifier = Modifier.size(18.dp))
                    }
                } else if (currentExitIp != null) {
                    IconButton(onClick = { onPinIp(currentExitIp) }, modifier = Modifier.size(34.dp)) {
                        Icon(Icons.Default.Lock, contentDescription = "锁IP", tint = VpnColors.ShieldGreen, modifier = Modifier.size(18.dp))
                    }
                }
                IconButton(onClick = onDelete, modifier = Modifier.size(34.dp)) {
                    Icon(Icons.Default.Delete, contentDescription = "删除", tint = VpnColors.KillRed, modifier = Modifier.size(18.dp))
                }
            }
        }
    }
}

@Composable
private fun CreateAppSessionDialog(
    nodes: List<ProxyNode>,
    onDismiss: () -> Unit,
    onCreate: (name: String, accountHint: String, boundNodeId: String, targetPackage: String) -> Unit
) {
    var name by remember { mutableStateOf("") }
    var accountHint by remember { mutableStateOf("") }
    var targetPkg by remember { mutableStateOf(VpnGuardSettings.OFFICIAL_CLAUDE_PACKAGE) }
    var nodeQuery by remember { mutableStateOf("") }
    var selectedNodeId by remember { mutableStateOf(nodes.firstOrNull()?.id.orEmpty()) }
    val filtered = remember(nodes, nodeQuery) {
        if (nodeQuery.isBlank()) nodes
        else nodes.filter { it.name.contains(nodeQuery, ignoreCase = true) || it.server.contains(nodeQuery, ignoreCase = true) }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = VpnColors.SurfaceDark,
        title = { Text("新建官方客户端身份会话", color = VpnColors.TextPrimary, fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = name, onValueChange = { name = it }, label = { Text("身份名称（如：官方主力号）") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(value = accountHint, onValueChange = { accountHint = it }, label = { Text("单账号备忘（可选）") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(value = targetPkg, onValueChange = { targetPkg = it }, label = { Text("目标应用包名（默认官方 Claude）") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(value = nodeQuery, onValueChange = { nodeQuery = it }, placeholder = { Text("筛选专属绑定节点", fontSize = 12.sp) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                LazyColumn(modifier = Modifier.fillMaxWidth().heightIn(max = 180.dp)) {
                    items(filtered, key = { it.id }) { n ->
                        Row(Modifier.fillMaxWidth().clickable { selectedNodeId = n.id }.padding(vertical = 3.dp), verticalAlignment = Alignment.CenterVertically) {
                            RadioButton(selected = selectedNodeId == n.id, onClick = { selectedNodeId = n.id })
                            Text("${n.name} (${n.protocol.label})", color = VpnColors.TextPrimary, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
            }
        },
        confirmButton = {
            Button(enabled = selectedNodeId.isNotBlank(), onClick = { onCreate(name, accountHint, selectedNodeId, targetPkg.trim()) }, colors = ButtonDefaults.buttonColors(containerColor = VpnColors.AccentTeal)) { Text("创建并激活") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消", color = VpnColors.TextSecondary) }
        }
    )
}
