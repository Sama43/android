package com.claudeguard.vpn.core

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import com.claudeguard.vpn.data.VpnGuardStorage
import com.claudeguard.vpn.model.AppIdentitySession
import com.claudeguard.vpn.model.EventLevel
import com.claudeguard.vpn.model.ExitCheckResult
import com.claudeguard.vpn.model.InstalledAppInfo
import com.claudeguard.vpn.model.ProxyNode
import com.claudeguard.vpn.model.SecurityEvent
import com.claudeguard.vpn.model.SubscriptionProfile
import com.claudeguard.vpn.model.VpnGuardSettings
import com.claudeguard.vpn.model.VpnGuardStatus
import com.claudeguard.vpn.model.VpnGuardState
import com.claudeguard.vpn.vpn.ClaudeAppVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject

class VpnGuardEngine(private val appContext: Context) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val storage = VpnGuardStorage(appContext)
    private val connectMutex = Mutex()
    private val verifyMutex = Mutex()

    private val _state = MutableStateFlow(VpnGuardState())
    val state: StateFlow<VpnGuardState> = _state.asStateFlow()

    private val _nodes = MutableStateFlow(storage.loadNodes())
    val nodes: StateFlow<List<ProxyNode>> = _nodes.asStateFlow()

    private val _subscriptions = MutableStateFlow(storage.loadSubscriptions())
    val subscriptions: StateFlow<List<SubscriptionProfile>> = _subscriptions.asStateFlow()

    private val _sessions = MutableStateFlow(storage.loadSessions())
    val sessions: StateFlow<List<AppIdentitySession>> = _sessions.asStateFlow()

    private val _settings = MutableStateFlow(storage.loadSettings())
    val settings: StateFlow<VpnGuardSettings> = _settings.asStateFlow()

    @Volatile
    private var lastNetworkHandle: Long? = null

    @Volatile
    private var consecutiveProbeFailures = 0

    private var watchdogJob: Job? = null
    private var statsJob: Job? = null
    private var networkCallbackRegistered = false

    private val singBoxManager = SingBoxProcessManager(
        context = appContext,
        onLogLine = { line ->
            _state.update { s -> s.copy(coreLogs = (s.coreLogs + line).takeLast(120)) }
        },
        onUnexpectedExit = { code ->
            tripBlackholeKillSwitch("sing-box 代理内核异常退出 (code=$code)，已自动切入黑洞模式封锁官方 Claude 全部流量")
        }
    )

    fun initialize() {
        refreshOfficialClaudeInfo()
        val savedSession = storage.loadActiveSessionId()?.let { id -> _sessions.value.firstOrNull { it.id == id } }
        if (savedSession != null) {
            val boundNode = _nodes.value.firstOrNull { it.id == savedSession.boundNodeId }
            _state.update {
                it.copy(
                    activeSessionId = savedSession.id,
                    activeSessionName = savedSession.name,
                    activeSessionAccountHint = savedSession.accountHint.ifBlank { null },
                    activeSessionPackage = savedSession.targetPackage,
                    activeNodeId = boundNode?.id,
                    activeNodeName = boundNode?.name
                )
            }
        } else {
            val savedId = storage.loadActiveNodeId()
            val savedNode = _nodes.value.firstOrNull { it.id == savedId }
            if (savedNode != null) {
                _state.update { it.copy(activeNodeId = savedNode.id, activeNodeName = savedNode.name) }
            }
        }
        registerNetworkCallback()
        recordEvent(EventLevel.INFO, "INIT", "ClaudeAppGuard 就绪：专注隔离官方 Claude 客户端 (com.anthropic.claude)")
    }

    fun refreshOfficialClaudeInfo() {
        val pm = appContext.packageManager
        val info = runCatching {
            pm.getPackageInfo(VpnGuardSettings.OFFICIAL_CLAUDE_PACKAGE, 0)
        }.getOrNull()
        _state.update {
            it.copy(
                officialClaudeInstalled = info != null,
                officialClaudeVersion = info?.versionName
            )
        }
    }

    fun loadInstalledLauncherApps(): List<InstalledAppInfo> {
        val pm = appContext.packageManager
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved = runCatching { pm.queryIntentActivities(intent, 0) }.getOrDefault(emptyList())
        return resolved
            .mapNotNull { ri ->
                val pkg = ri.activityInfo?.packageName ?: return@mapNotNull null
                if (pkg == appContext.packageName) return@mapNotNull null
                val label = runCatching { ri.loadLabel(pm).toString() }.getOrDefault(pkg)
                InstalledAppInfo(
                    packageName = pkg,
                    label = label,
                    isOfficialClaude = pkg == VpnGuardSettings.OFFICIAL_CLAUDE_PACKAGE
                )
            }
            .distinctBy { it.packageName }
            .sortedWith(compareByDescending<InstalledAppInfo> { it.isOfficialClaude }.thenBy { it.label.lowercase() })
    }

    fun isVpnPermissionGranted(): Boolean = VpnService.prepare(appContext) == null

    fun createVpnPermissionIntent(): Intent? = VpnService.prepare(appContext)

    // region Node & Subscription Management

    fun importNodesFromText(rawText: String): NodeUriParser.ParseBatchResult {
        val result = NodeUriParser.parseInput(rawText)
        if (result.nodes.isNotEmpty()) {
            val updated = _nodes.value + result.nodes
            _nodes.value = updated
            storage.saveNodes(updated)
            recordEvent(EventLevel.SUCCESS, "NODES", "成功导入 ${result.nodes.size} 个代理节点")
        }
        return result
    }

    data class SubscriptionSyncSummary(
        val subscription: SubscriptionProfile,
        val importedCount: Int,
        val fetchedViaProxy: Boolean
    )

    suspend fun addAndSyncSubscription(
        name: String,
        url: String,
        allowDirectBootstrap: Boolean
    ): Result<SubscriptionSyncSummary> {
        val cleanUrl = url.trim()
        if (!cleanUrl.startsWith("http://", ignoreCase = true) && !cleanUrl.startsWith("https://", ignoreCase = true)) {
            return Result.failure(IllegalArgumentException("请输入以 http:// 或 https:// 开头的机场订阅链接"))
        }
        val profile = SubscriptionProfile(
            name = name.trim().ifBlank { "机场订阅" },
            url = cleanUrl,
            allowDirectBootstrap = allowDirectBootstrap
        )
        return syncSubscriptionProfile(profile, isNew = true)
    }

    suspend fun refreshSubscription(subId: String): Result<SubscriptionSyncSummary> {
        val existing = _subscriptions.value.firstOrNull { it.id == subId }
            ?: return Result.failure(IllegalArgumentException("未找到该订阅"))
        return syncSubscriptionProfile(existing, isNew = false)
    }

    private suspend fun syncSubscriptionProfile(
        profile: SubscriptionProfile,
        isNew: Boolean
    ): Result<SubscriptionSyncSummary> {
        val corePort = singBoxManager.activeCorePort.takeIf { it > 0 }
        recordEvent(
            EventLevel.INFO,
            "SUB",
            "正在拉取订阅「${profile.name}」(${if (corePort != null) "通过代理内核" else "首次直连拉取订阅地址"})..."
        )
        val fetched = SubscriptionFetcher.fetchAndParse(
            url = profile.url,
            activeCorePort = corePort,
            allowDirectBootstrap = profile.allowDirectBootstrap
        )
        return fetched.map { (meta, batch) ->
            val taggedNodes = batch.nodes.map { it.copy(subscriptionId = profile.id) }
            val resolvedName = if (profile.name == "机场订阅" && !meta.suggestedName.isNullOrBlank()) {
                meta.suggestedName
            } else {
                profile.name
            }
            val updatedProfile = profile.copy(
                name = resolvedName,
                lastUpdatedMs = System.currentTimeMillis(),
                nodeCount = taggedNodes.size,
                uploadBytes = meta.uploadBytes ?: profile.uploadBytes,
                downloadBytes = meta.downloadBytes ?: profile.downloadBytes,
                totalBytes = meta.totalBytes ?: profile.totalBytes,
                expireTimestampSec = meta.expireTimestampSec ?: profile.expireTimestampSec
            )

            val otherNodes = _nodes.value.filterNot { it.subscriptionId == profile.id }
            val mergedNodes = otherNodes + taggedNodes
            _nodes.value = mergedNodes
            storage.saveNodes(mergedNodes)

            val updatedSubs = if (isNew) {
                _subscriptions.value + updatedProfile
            } else {
                _subscriptions.value.map { if (it.id == profile.id) updatedProfile else it }
            }
            _subscriptions.value = updatedSubs
            storage.saveSubscriptions(updatedSubs)

            recordEvent(EventLevel.SUCCESS, "SUB", "订阅「${updatedProfile.name}」更新完成：共 ${taggedNodes.size} 个节点")
            SubscriptionSyncSummary(updatedProfile, taggedNodes.size, meta.fetchedViaProxy)
        }.onFailure { err ->
            recordEvent(EventLevel.WARN, "SUB", "订阅「${profile.name}」更新失败: ${err.message}")
        }
    }

    fun deleteSubscription(subId: String) {
        val activeId = _state.value.activeNodeId
        if (_nodes.value.any { it.id == activeId && it.subscriptionId == subId }) {
            tripBlackholeKillSwitch("当前节点所属订阅已删除，已切入黑洞模式防直连")
        }
        val remainingNodes = _nodes.value.filterNot { it.subscriptionId == subId }
        _nodes.value = remainingNodes
        storage.saveNodes(remainingNodes)

        val remainingSubs = _subscriptions.value.filterNot { it.id == subId }
        _subscriptions.value = remainingSubs
        storage.saveSubscriptions(remainingSubs)
    }

    fun deleteNode(nodeId: String) {
        if (_state.value.activeNodeId == nodeId && _state.value.status == VpnGuardStatus.PROTECTED) {
            tripBlackholeKillSwitch("当前使用节点已删除，已切入黑洞模式防直连")
        }
        val updated = _nodes.value.filterNot { it.id == nodeId }
        _nodes.value = updated
        storage.saveNodes(updated)
    }

    fun selectNodeOnly(nodeId: String) {
        val node = _nodes.value.firstOrNull { it.id == nodeId } ?: return
        storage.saveActiveNodeId(node.id)
        _state.update { it.copy(activeNodeId = node.id, activeNodeName = node.name) }
    }

    fun setNodeSkipTlsVerification(nodeId: String, skip: Boolean) {
        val current = _nodes.value
        val target = current.firstOrNull { it.id == nodeId } ?: return
        val nextJson = runCatching {
            val outbound = Json.parseToJsonElement(target.singBoxOutboundJson).jsonObject.toMutableMap()
            val tlsObj = outbound["tls"]?.jsonObject?.toMutableMap() ?: return
            if (skip) {
                tlsObj["insecure"] = JsonPrimitive(true)
            } else {
                tlsObj.remove("insecure")
            }
            outbound["tls"] = JsonObject(tlsObj)
            JsonObject(outbound).toString()
        }.getOrNull() ?: return

        val updated = current.map { if (it.id == nodeId) it.copy(singBoxOutboundJson = nextJson) else it }
        _nodes.value = updated
        storage.saveNodes(updated)
        recordEvent(EventLevel.WARN, "NODES", "已${if (skip) "开启" else "关闭"}「${target.name}」跳过 TLS 证书验证")
        if (_state.value.activeNodeId == nodeId && _state.value.vpnInterfaceActive) {
            connectAndProtectInternal(nodeId)
        }
    }

    suspend fun testNodeIsolated(node: ProxyNode): ExitCheckResult {
        recordEvent(EventLevel.INFO, "TEST", "隔离测速: ${node.name}")
        val res = singBoxManager.withTemporaryCore(node) { tempPort, getLogs ->
            val check = ExitIpVerifier.verify(tempPort, enrichGeo = true)
            if (!check.success) {
                delay(120)
                val hint = SingBoxProcessManager.extractErrorHint(getLogs())
                if (hint != null) {
                    recordEvent(EventLevel.WARN, "PROBE", "「${node.name}」测速内核日志: $hint")
                    check.copy(error = "${check.error ?: "测速失败"} | sing-box: $hint")
                } else {
                    check
                }
            } else {
                check
            }
        }
        val check = res.getOrElse { ExitCheckResult(success = false, error = it.message ?: "测速失败") }
        if (check.success) {
            updateNodeTelemetry(node.id, check)
            recordEvent(EventLevel.SUCCESS, "TEST", "${node.name} -> ${check.countryCode} (${check.exitIp}) ${check.latencyMs}ms")
        } else {
            recordEvent(EventLevel.WARN, "TEST", "${node.name} 测速失败: ${check.error}")
        }
        return check
    }

    fun updateSettings(transform: (VpnGuardSettings) -> VpnGuardSettings) {
        val prev = _settings.value
        val next = transform(prev)
        _settings.value = next
        storage.saveSettings(next)

        // If target packages or globalMode changed while VPN is active, hot-reapply TUN immediately!
        if (prev.effectivePackages() != next.effectivePackages() || prev.globalMode != next.globalMode) {
            val svc = ClaudeAppVpnService.activeInstance
            val curState = _state.value
            if (svc != null && svc.isTunActive()) {
                if (curState.status == VpnGuardStatus.PROTECTED && curState.corePort > 0) {
                    val res = svc.enterProtectedTunnelMode(
                        targetPackages = next.effectivePackages(),
                        corePort = curState.corePort,
                        requiredTargets = next.targetPackages,
                        globalMode = next.globalMode
                    )
                    res.onSuccess { captured ->
                        _state.update { it.copy(capturedPackages = captured, globalModeActive = next.globalMode) }
                        recordEvent(
                            EventLevel.INFO,
                            "VPN",
                            if (next.globalMode) "已热切换为整机全局隔离模式（100% 接管全部应用）"
                            else "已热更新隔离应用范围 (${captured.joinToString(", ")})"
                        )
                    }.onFailure { err ->
                        tripBlackholeKillSwitch(err.message ?: "目标应用更新失败")
                    }
                } else {
                    val ok = svc.enterBlackholeMode(next.effectivePackages(), next.targetPackages, next.globalMode)
                    if (ok) {
                        _state.update { it.copy(capturedPackages = svc.currentCapturedApps(), globalModeActive = next.globalMode) }
                    } else {
                        tripBlackholeKillSwitch("未能捕获目标 Claude 应用，请授予「读取应用列表」权限或开启「整机全局隔离模式」")
                    }
                }
            }
        }

        // Re-check region/IP policy immediately if currently protected
        if (_state.value.status == VpnGuardStatus.PROTECTED) {
            val violation = evaluatePolicyViolation(_state.value.exitIp, _state.value.exitCountry, next)
            if (violation != null) {
                tripBlackholeKillSwitch(violation)
            }
        }
    }

    fun pinCurrentExitIp() {
        val ip = _state.value.exitIp ?: return
        updateSettings { it.copy(lockExitIp = true, pinnedExitIp = ip) }
        recordEvent(EventLevel.SUCCESS, "IP_LOCK", "已锁定出口 IP: $ip（发生漂移将瞬间切入黑洞熔断）")
    }

    fun clearPinnedExitIp() {
        updateSettings { it.copy(lockExitIp = false, pinnedExitIp = null) }
        recordEvent(EventLevel.INFO, "IP_LOCK", "已解除出口 IP 锁定")
    }

    // endregion

    // region Identity Session Management (1 Session = 1 Account = 1 Bound Node = 1 Target App)

    fun createSession(
        name: String,
        accountHint: String,
        boundNodeId: String,
        targetPackage: String = VpnGuardSettings.OFFICIAL_CLAUDE_PACKAGE
    ): AppIdentitySession {
        val cleanName = name.trim().ifBlank { "官方身份 #${_sessions.value.size + 1}" }
        val session = AppIdentitySession(
            name = cleanName,
            accountHint = accountHint.trim(),
            boundNodeId = boundNodeId,
            targetPackage = targetPackage.ifBlank { VpnGuardSettings.OFFICIAL_CLAUDE_PACKAGE }
        )
        val updated = _sessions.value + session
        _sessions.value = updated
        storage.saveSessions(updated)
        recordEvent(EventLevel.SUCCESS, "IDENTITY", "已创建官方客户端身份「${session.name}」(目标: ${session.targetPackage})")
        return session
    }

    fun activateSession(sessionId: String) {
        val session = _sessions.value.firstOrNull { it.id == sessionId } ?: return
        val boundNode = _nodes.value.firstOrNull { it.id == session.boundNodeId }
        if (boundNode == null) {
            tripBlackholeKillSwitch("身份会话「${session.name}」绑定的节点已不存在，请先重新绑定节点")
            return
        }

        storage.saveActiveSessionId(session.id)
        val now = System.currentTimeMillis()
        val updated = _sessions.value.map { if (it.id == session.id) it.copy(lastUsedMs = now) else it }
        _sessions.value = updated
        storage.saveSessions(updated)

        // Update targetPackages to match this session's bound app package
        val nextSettings = _settings.value.copy(targetPackages = setOf(session.targetPackage))
        _settings.value = nextSettings
        storage.saveSettings(nextSettings)

        _state.update {
            it.copy(
                activeSessionId = session.id,
                activeSessionName = session.name,
                activeSessionAccountHint = session.accountHint.ifBlank { null },
                activeSessionPackage = session.targetPackage
            )
        }
        recordEvent(EventLevel.INFO, "IDENTITY", "激活身份「${session.name}」(${session.targetPackage}) -> 绑定节点: ${boundNode.name}")
        connectAndProtectInternal(boundNode.id)
    }

    fun rebindSessionNode(sessionId: String, newNodeId: String) {
        val updated = _sessions.value.map { s ->
            if (s.id == sessionId) s.copy(boundNodeId = newNodeId, lockExitIp = false, pinnedExitIp = null) else s
        }
        _sessions.value = updated
        storage.saveSessions(updated)
        if (_state.value.activeSessionId == sessionId && _state.value.vpnInterfaceActive) {
            activateSession(sessionId)
        }
    }

    fun pinSessionExitIp(sessionId: String, ip: String) {
        val updated = _sessions.value.map { s ->
            if (s.id == sessionId) s.copy(lockExitIp = true, pinnedExitIp = ip) else s
        }
        _sessions.value = updated
        storage.saveSessions(updated)
        recordEvent(EventLevel.SUCCESS, "IP_LOCK", "已为该官方身份会话锁定出口 IP: $ip")
    }

    fun clearSessionExitIp(sessionId: String) {
        val updated = _sessions.value.map { s ->
            if (s.id == sessionId) s.copy(lockExitIp = false, pinnedExitIp = null) else s
        }
        _sessions.value = updated
        storage.saveSessions(updated)
        recordEvent(EventLevel.INFO, "IP_LOCK", "已解除该会话的出口 IP 锁定")
    }

    fun deleteSession(sessionId: String) {
        val session = _sessions.value.firstOrNull { it.id == sessionId } ?: return
        if (_state.value.activeSessionId == sessionId) {
            if (_state.value.vpnInterfaceActive) {
                tripBlackholeKillSwitch("身份会话「${session.name}」已删除，已保持黑洞封锁防止官方客户端直连")
            }
            storage.saveActiveSessionId(null)
            _state.update {
                it.copy(
                    activeSessionId = null,
                    activeSessionName = null,
                    activeSessionAccountHint = null,
                    activeSessionPackage = null
                )
            }
        }
        val remaining = _sessions.value.filterNot { it.id == sessionId }
        _sessions.value = remaining
        storage.saveSessions(remaining)
        recordEvent(EventLevel.SUCCESS, "IDENTITY", "已删除身份会话「${session.name}」")
    }

    // endregion

    // region VPN Protection & Blackhole Kill-Switch Lifecycle

    fun onServiceReadyFromSystemAlwaysOn() {
        val savedSessionId = _state.value.activeSessionId ?: storage.loadActiveSessionId()
        if (savedSessionId != null && _sessions.value.any { it.id == savedSessionId }) {
            activateSession(savedSessionId)
            return
        }
        val savedId = _state.value.activeNodeId ?: storage.loadActiveNodeId()
        if (savedId != null && _nodes.value.any { it.id == savedId }) {
            connectAndProtect(savedId)
        } else {
            _state.update {
                it.copy(
                    status = VpnGuardStatus.BLACKHOLE_KILL_SWITCH,
                    vpnInterfaceActive = true,
                    tproxyRunning = false,
                    capturedPackages = ClaudeAppVpnService.activeInstance?.currentCapturedApps().orEmpty(),
                    killSwitchReason = "系统「始终开启 VPN」已自动拉起黑洞保护，请选择身份会话或节点后恢复官方 Claude 网络"
                )
            }
        }
    }

    fun onVpnPermissionRevoked() {
        watchdogJob?.cancel()
        statsJob?.cancel()
        singBoxManager.stop()
        _state.update {
            it.copy(
                status = VpnGuardStatus.STOPPED,
                vpnInterfaceActive = false,
                tproxyRunning = false,
                coreRunning = false,
                corePort = -1,
                killSwitchReason = "系统 VPN 权限被其他 VPN 抢占或撤销，隔离通道已停止！请勿在无隔离状态打开官方 Claude"
            )
        }
        recordEvent(EventLevel.CRITICAL, "VPN", "系统 VPN 权限被撤销/抢占！官方 Claude 当前不受隔离保护")
    }

    /**
     * Convenience entry from Nodes/Dashboard: activates an existing session bound to nodeId,
     * or auto-creates a dedicated 1:1 session bound to it.
     */
    fun connectAndProtect(nodeId: String) {
        val existing = _sessions.value.firstOrNull { it.boundNodeId == nodeId }
        if (existing != null) {
            activateSession(existing.id)
        } else {
            val node = _nodes.value.firstOrNull { it.id == nodeId } ?: return
            val created = createSession(
                name = node.name.take(18),
                accountHint = "",
                boundNodeId = node.id,
                targetPackage = _settings.value.targetPackages.firstOrNull() ?: VpnGuardSettings.OFFICIAL_CLAUDE_PACKAGE
            )
            activateSession(created.id)
        }
    }

    private fun connectAndProtectInternal(nodeId: String) {
        scope.launch {
            connectMutex.withLock {
                refreshOfficialClaudeInfo()

                if (!isVpnPermissionGranted()) {
                    recordEvent(EventLevel.WARN, "VPN", "尚未授予系统 VPN 权限")
                    return@withLock
                }

                val curSettings = _settings.value
                val targetPkgs = curSettings.effectivePackages()
                val requiredPkgs = curSettings.targetPackages
                val globalMode = curSettings.globalMode

                val node = _nodes.value.firstOrNull { it.id == nodeId }
                if (node == null) {
                    recordEvent(EventLevel.WARN, "CORE", "请先添加并选择一个代理节点")
                    return@withLock
                }

                storage.saveActiveNodeId(node.id)
                watchdogJob?.cancel()
                statsJob?.cancel()

                // Step 1: Start VpnService & immediately seal into Blackhole TUN BEFORE starting core!
                val svc = ensureVpnServiceBound()
                if (svc == null) {
                    _state.update {
                        it.copy(
                            status = VpnGuardStatus.STOPPED,
                            killSwitchReason = "启动系统 VPN 服务超时，请重试"
                        )
                    }
                    return@withLock
                }
                val blackholeOk = svc.enterBlackholeMode(targetPkgs, requiredPkgs, globalMode)
                if (!blackholeOk) {
                    val msg = if (globalMode) {
                        "建立整机全局隔离 TUN 失败，请检查系统 VPN 权限"
                    } else {
                        "安全拦截：未捕获到目标应用 (${requiredPkgs.joinToString(", ")})！已拒绝假绿盾启动防止直连泄露。小米/澎湃OS 请先授予本应用「读取应用列表」权限，或直接在首页开启「整机全局隔离模式」。"
                    }
                    _state.update {
                        it.copy(
                            status = VpnGuardStatus.STOPPED,
                            vpnInterfaceActive = false,
                            globalModeActive = false,
                            killSwitchReason = msg
                        )
                    }
                    recordEvent(EventLevel.CRITICAL, "VPN", msg)
                    return@withLock
                }

                _state.update {
                    it.copy(
                        status = VpnGuardStatus.STARTING_CORE,
                        vpnInterfaceActive = true,
                        globalModeActive = globalMode,
                        tproxyRunning = false,
                        activeNodeId = node.id,
                        activeNodeName = node.name,
                        capturedPackages = svc.currentCapturedApps(),
                        killSwitchReason = null,
                        coreRunning = false,
                        corePort = -1
                    )
                }
                svc.updateNotification()
                val scopeDesc = if (globalMode) "整机全部应用（全局防漏模式）" else svc.currentCapturedApps().joinToString(", ")
                recordEvent(EventLevel.INFO, "VPN", "黑洞隔离 TUN 已锁定 $scopeDesc，正在启动 sing-box -> ${node.name}")

                // Step 2: Start sing-box 1.14.4
                val startResult = singBoxManager.start(node)
                if (startResult.isFailure) {
                    val err = startResult.exceptionOrNull()?.message ?: "启动失败"
                    tripBlackholeKillSwitch("内核启动失败: $err（官方 Claude 保持黑洞断网，零直连）")
                    return@withLock
                }

                val corePort = startResult.getOrThrow()
                _state.update {
                    it.copy(
                        status = VpnGuardStatus.VERIFYING_EXIT,
                        coreRunning = true,
                        corePort = corePort
                    )
                }
                svc.updateNotification()
                recordEvent(EventLevel.INFO, "VERIFY", "sing-box 已监听 127.0.0.1:$corePort，正在校验出口 IP 与国家地区...")

                // Step 3: Verify Exit IP & Country strictly through sing-box BEFORE opening tunnel!
                val ok = verifyAndMaybeOpenTunnel(corePort, enrichGeo = true, activateTunnel = true)
                if (ok) {
                    startWatchdogAndStatsLoops()
                }
            }
        }
    }

    fun reverifyAndRecover() {
        val activeId = _state.value.activeNodeId ?: storage.loadActiveNodeId() ?: return
        val svc = ClaudeAppVpnService.activeInstance
        val corePort = singBoxManager.activeCorePort
        if (svc != null && svc.isTunActive() && corePort > 0 && singBoxManager.isRunning) {
            scope.launch {
                _state.update { it.copy(status = VpnGuardStatus.VERIFYING_EXIT, killSwitchReason = null) }
                svc.updateNotification()
                val ok = verifyAndMaybeOpenTunnel(corePort, enrichGeo = true, activateTunnel = true)
                if (ok) startWatchdogAndStatsLoops()
            }
        } else {
            connectAndProtect(activeId)
        }
    }

    /**
     * Engages Fail-Closed Blackhole Kill-Switch:
     * Stops TProxy forwarding immediately while keeping Android VPN TUN UP so 100% of Claude App
     * traffic falls into a blackhole (zero direct internet leak!).
     */
    fun tripBlackholeKillSwitch(reason: String) {
        watchdogJob?.cancel()
        statsJob?.cancel()
        val svc = ClaudeAppVpnService.activeInstance
        var blackholeActive = false
        val cfg = _settings.value
        if (svc != null) {
            blackholeActive = svc.enterBlackholeMode(cfg.effectivePackages(), cfg.targetPackages, cfg.globalMode)
        }
        _state.update {
            it.copy(
                status = if (blackholeActive) VpnGuardStatus.BLACKHOLE_KILL_SWITCH else VpnGuardStatus.STOPPED,
                vpnInterfaceActive = blackholeActive,
                tproxyRunning = false,
                coreRunning = singBoxManager.isRunning,
                corePort = singBoxManager.activeCorePort,
                killSwitchReason = reason
            )
        }
        svc?.updateNotification()
        recordEvent(EventLevel.CRITICAL, "KILL_SWITCH", reason)
    }

    /**
     * One-tap clear Claude background:
     * 1. Calls ActivityManager.killBackgroundProcesses for official Claude / active session package.
     * 2. If VPN TUN is active, atomically swaps to blackhole (stopping TProxy to RST all live/background Claude sockets),
     *    then restores protected forwarding after 250ms if it was PROTECTED.
     * Returns a user-facing status summary.
     */
    fun clearClaudeBackground(): String {
        val targetPkg = _state.value.activeSessionPackage ?: VpnGuardSettings.OFFICIAL_CLAUDE_PACKAGE
        val am = appContext.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        runCatching { am?.killBackgroundProcesses(targetPkg) }

        val svc = ClaudeAppVpnService.activeInstance
        val cur = _state.value
        val hadActiveTun = svc != null && svc.isTunActive()
        if (svc != null && hadActiveTun) {
            val cfg = _settings.value
            val pkgs = cfg.effectivePackages()
            val reqPkgs = cfg.targetPackages
            val globalMode = cfg.globalMode
            val wasProtected = cur.status == VpnGuardStatus.PROTECTED && cur.corePort > 0 && singBoxManager.isRunning
            val corePort = cur.corePort
            svc.enterBlackholeMode(pkgs, reqPkgs, globalMode)
            if (wasProtected) {
                scope.launch {
                    delay(250)
                    if (_state.value.status == VpnGuardStatus.PROTECTED &&
                        singBoxManager.isRunning &&
                        singBoxManager.activeCorePort == corePort
                    ) {
                        val restored = svc.enterProtectedTunnelMode(pkgs, corePort, reqPkgs, globalMode)
                        if (restored.isFailure) {
                            tripBlackholeKillSwitch("清断后台连接后恢复隧道失败，请重新校验")
                        }
                    }
                }
            }
        }

        val android14Note = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            "（Android 14+ 若需系统级强行停止，可点右侧打开应用信息页）"
        } else {
            ""
        }
        val msg = if (hadActiveTun) {
            "已清断官方 Claude 全部后台连接并请求清理后台进程$android14Note"
        } else {
            "已请求清理官方 Claude 后台进程$android14Note"
        }
        recordEvent(EventLevel.SUCCESS, "CLEAR_BG", msg)
        return msg
    }

    /**
     * User taps Disconnect: first severs Claude background sockets & requests background kill,
     * then tears down VPN completely.
     */
    fun stopVpnCompletely() {
        watchdogJob?.cancel()
        statsJob?.cancel()
        val targetPkg = _state.value.activeSessionPackage ?: VpnGuardSettings.OFFICIAL_CLAUDE_PACKAGE
        runCatching {
            val am = appContext.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
            am?.killBackgroundProcesses(targetPkg)
        }
        singBoxManager.stop()
        ClaudeAppVpnService.activeInstance?.tearDownAndStop()
        _state.update {
            it.copy(
                status = VpnGuardStatus.STOPPED,
                vpnInterfaceActive = false,
                tproxyRunning = false,
                coreRunning = false,
                corePort = -1,
                capturedPackages = emptyList(),
                exitIp = null,
                exitCountry = null,
                exitCity = null,
                exitOrg = null,
                latencyMs = null,
                txBytes = 0L,
                rxBytes = 0L,
                killSwitchReason = null
            )
        }
        recordEvent(EventLevel.INFO, "VPN", "已完全关闭系统 VPN 隔离通道（提示：关闭后请勿直接打开官方 Claude）")
    }

    // endregion

    // region Watchdog & Policy Validation

    private suspend fun verifyAndMaybeOpenTunnel(
        corePort: Int,
        enrichGeo: Boolean,
        activateTunnel: Boolean
    ): Boolean = verifyMutex.withLock {
        if (!singBoxManager.isRunning) {
            tripBlackholeKillSwitch("sing-box 内核未运行，已切入黑洞熔断")
            return@withLock false
        }

        val check = ExitIpVerifier.verify(
            corePort = corePort,
            enrichGeo = enrichGeo,
            timeoutSec = if (enrichGeo) 8 else 6
        )
        if (!check.success || check.exitIp == null || check.countryCode == null) {
            if (!activateTunnel && _state.value.status == VpnGuardStatus.PROTECTED && consecutiveProbeFailures == 0) {
                consecutiveProbeFailures = 1
                recordEvent(EventLevel.WARN, "VERIFY", "出口巡检偶发波动 (1/2)：${check.error ?: "无响应"}，1 秒后立即复检")
                delay(1000)
                val retryCheck = ExitIpVerifier.verify(corePort = corePort, enrichGeo = false, timeoutSec = 6)
                if (retryCheck.success && retryCheck.exitIp != null && retryCheck.countryCode != null) {
                    consecutiveProbeFailures = 0
                    val curSettings = _settings.value
                    val violation = evaluatePolicyViolation(retryCheck.exitIp, retryCheck.countryCode, curSettings)
                    if (violation != null) {
                        tripBlackholeKillSwitch(violation)
                        return@withLock false
                    }
                    _state.value.activeNodeId?.let { updateNodeTelemetry(it, retryCheck) }
                    _state.update {
                        it.copy(
                            exitIp = retryCheck.exitIp,
                            exitCountry = retryCheck.countryCode,
                            latencyMs = retryCheck.latencyMs,
                            lastVerifiedMs = System.currentTimeMillis()
                        )
                    }
                    return@withLock true
                }
            }
            consecutiveProbeFailures += 1
            tripBlackholeKillSwitch("代理链路断开或出口探测连续超时：${check.error ?: "无响应"}（已切入黑洞熔断，官方 Claude 零直连）")
            return@withLock false
        }
        consecutiveProbeFailures = 0

        val curSettings = _settings.value
        val violation = evaluatePolicyViolation(check.exitIp, check.countryCode, curSettings)
        if (violation != null) {
            _state.update {
                it.copy(
                    exitIp = check.exitIp,
                    exitCountry = check.countryCode,
                    exitCity = check.city ?: it.exitCity,
                    exitOrg = check.org ?: it.exitOrg,
                    latencyMs = check.latencyMs
                )
            }
            tripBlackholeKillSwitch(violation)
            return@withLock false
        }

        _state.value.activeNodeId?.let { updateNodeTelemetry(it, check) }

        val svc = ClaudeAppVpnService.activeInstance
        if (svc == null) {
            tripBlackholeKillSwitch("VPN 服务意外离线")
            return@withLock false
        }

        if (activateTunnel || !svc.isTProxyRunning()) {
            val res = svc.enterProtectedTunnelMode(
                targetPackages = curSettings.effectivePackages(),
                corePort = corePort,
                requiredTargets = curSettings.targetPackages,
                globalMode = curSettings.globalMode
            )
            if (res.isFailure) {
                tripBlackholeKillSwitch("隧道转发启动失败: ${res.exceptionOrNull()?.message}")
                return@withLock false
            }
            _state.update { it.copy(capturedPackages = res.getOrThrow(), globalModeActive = curSettings.globalMode) }
        }

        _state.update {
            it.copy(
                status = VpnGuardStatus.PROTECTED,
                vpnInterfaceActive = true,
                tproxyRunning = true,
                exitIp = check.exitIp,
                exitCountry = check.countryCode,
                exitCity = check.city ?: it.exitCity,
                exitOrg = check.org ?: it.exitOrg,
                latencyMs = check.latencyMs,
                killSwitchReason = null,
                lastVerifiedMs = System.currentTimeMillis()
            )
        }
        svc.updateNotification()
        recordEvent(
            EventLevel.SUCCESS,
            "PROTECTED",
            "官方 Claude 已隔离放行 -> 出口 ${check.countryCode} · ${check.exitIp} (${check.latencyMs}ms)${check.org?.let { " · $it" } ?: ""}"
        )
        return@withLock true
    }

    private fun evaluatePolicyViolation(
        exitIp: String?,
        countryCode: String?,
        settings: VpnGuardSettings
    ): String? {
        if (countryCode.isNullOrBlank()) return "无法确认出口地区，已切入黑洞熔断"
        val cc = countryCode.uppercase()
        if (cc in settings.blockedCountries) {
            return "高危地区黑洞熔断！出口位于禁止地区 [$cc] ($exitIp)，官方 Claude 流量已彻底封锁"
        }
        if (settings.allowedCountries.isNotEmpty() && cc !in settings.allowedCountries) {
            return "地区白名单黑洞熔断！出口 [$cc] 不在允许列表 ${settings.allowedCountries} 中"
        }
        if (settings.lockExitIp && !settings.pinnedExitIp.isNullOrBlank() && exitIp != settings.pinnedExitIp) {
            return "全局出口 IP 漂移黑洞熔断！锁定 IP ${settings.pinnedExitIp} 已变为 $exitIp ($cc)"
        }
        val activeSession = _sessions.value.firstOrNull { it.id == _state.value.activeSessionId }
        if (activeSession != null && activeSession.lockExitIp &&
            !activeSession.pinnedExitIp.isNullOrBlank() && exitIp != activeSession.pinnedExitIp
        ) {
            return "身份会话「${activeSession.name}」IP 漂移黑洞熔断！该账号锁定 IP ${activeSession.pinnedExitIp}，检测到新 IP $exitIp ($cc)"
        }
        return null
    }

    private fun startWatchdogAndStatsLoops() {
        watchdogJob?.cancel()
        watchdogJob = scope.launch {
            while (isActive) {
                val intervalMs = (_settings.value.watchdogIntervalSec.coerceIn(3, 120)) * 1000L
                delay(intervalMs)
                if (_state.value.status != VpnGuardStatus.PROTECTED) break
                val corePort = singBoxManager.activeCorePort
                if (corePort <= 0 || !singBoxManager.isRunning) {
                    tripBlackholeKillSwitch("后台巡检发现 sing-box 停止，已切入黑洞熔断")
                    break
                }
                val ok = verifyAndMaybeOpenTunnel(corePort, enrichGeo = false, activateTunnel = false)
                if (!ok) break
            }
        }

        statsJob?.cancel()
        statsJob = scope.launch {
            while (isActive && _state.value.status == VpnGuardStatus.PROTECTED) {
                val (tx, rx) = ClaudeAppVpnService.activeInstance?.readTrafficBytes() ?: (0L to 0L)
                _state.update { it.copy(txBytes = tx, rxBytes = rx) }
                delay(1500)
            }
        }
    }

    private suspend fun ensureVpnServiceBound(): ClaudeAppVpnService? {
        ClaudeAppVpnService.activeInstance?.let { return it }
        ClaudeAppVpnService.startServiceForBlackhole(appContext)
        val deadline = System.currentTimeMillis() + 4000
        while (System.currentTimeMillis() < deadline) {
            ClaudeAppVpnService.activeInstance?.let { return it }
            delay(100)
        }
        return null
    }

    private fun registerNetworkCallback() {
        if (networkCallbackRegistered) return
        val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()

        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val handle = network.networkHandle
                val prev = lastNetworkHandle
                lastNetworkHandle = handle

                if (prev != null && prev != handle && _settings.value.killOnNetworkChange) {
                    if (_state.value.status == VpnGuardStatus.PROTECTED) {
                        tripBlackholeKillSwitch("检测到 Wi-Fi/蜂窝网络切换，已瞬时切入黑洞并重新校验出口...")
                        reverifyAndRecover()
                    }
                }
            }

            override fun onLost(network: Network) {
                if (_state.value.status == VpnGuardStatus.PROTECTED) {
                    tripBlackholeKillSwitch("检测到物理网络断开！已瞬时切入黑洞封锁官方 Claude 流量，绝不直连")
                }
            }
        }

        runCatching {
            cm.registerNetworkCallback(request, callback)
            networkCallbackRegistered = true
        }
    }

    // endregion

    private fun updateNodeTelemetry(nodeId: String, check: ExitCheckResult) {
        val updated = _nodes.value.map { n ->
            if (n.id == nodeId) {
                n.copy(
                    lastLatencyMs = check.latencyMs,
                    lastExitIp = check.exitIp,
                    lastExitCountry = check.countryCode,
                    lastExitOrg = check.org ?: n.lastExitOrg
                )
            } else n
        }
        _nodes.value = updated
        storage.saveNodes(updated)
    }

    fun recordEvent(level: EventLevel, tag: String, message: String) {
        val ev = SecurityEvent(level = level, tag = tag, message = message)
        _state.update { s -> s.copy(recentEvents = (listOf(ev) + s.recentEvents).take(120)) }
    }

    fun clearLogs() {
        _state.update { it.copy(recentEvents = emptyList(), coreLogs = emptyList()) }
    }
}
