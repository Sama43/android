package com.claudeguard.vpn.core

import android.content.Context
import com.claudeguard.vpn.model.ProxyNode
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Collections
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/**
 * Manages the embedded sing-box native executable (packaged as jniLibs/<abi>/libsingbox.so).
 */
class SingBoxProcessManager(
    private val context: Context,
    private val onLogLine: (String) -> Unit,
    private val onUnexpectedExit: (Int) -> Unit
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val stateLock = Any()
    private val instanceGen = AtomicLong(0L)

    @Volatile
    private var process: Process? = null

    @Volatile
    private var currentPort: Int = -1

    private var monitorJob: Job? = null

    val isRunning: Boolean
        get() = process?.isAlive == true

    val activeCorePort: Int
        get() = if (isRunning) currentPort else -1

    fun binaryFile(): File = File(context.applicationInfo.nativeLibraryDir, "libsingbox.so")

    private fun configureCertEnv(pb: ProcessBuilder) {
        // Android 14+ (API 34+) moved system root CA certificates to /apex/com.android.conscrypt/cacerts.
        // Go's x509 root loader in libsingbox.so checks SSL_CERT_DIR first when set.
        val certDirs = listOf(
            "/apex/com.android.conscrypt/cacerts",
            "/system/etc/security/cacerts"
        ).filter { File(it).isDirectory }
        if (certDirs.isNotEmpty()) {
            pb.environment()["SSL_CERT_DIR"] = certDirs.joinToString(":")
        }
    }

    suspend fun start(node: ProxyNode): Result<Int> = withContext(Dispatchers.IO) {
        stop()

        val bin = binaryFile()
        if (!bin.exists()) {
            return@withContext Result.failure(
                IllegalStateException("未找到内置 sing-box 内核 (${bin.absolutePath})")
            )
        }

        val port = allocateEphemeralPort()
        val configJson = runCatching { SingBoxConfigGenerator.generate(node, port) }
            .getOrElse { return@withContext Result.failure(it) }

        val configFile = File(context.noBackupFilesDir, "singbox_active.json")
        configFile.writeText(configJson, Charsets.UTF_8)

        val pb = ProcessBuilder(bin.absolutePath, "run", "-c", configFile.absolutePath)
            .directory(context.noBackupFilesDir)
            .redirectErrorStream(true)
        configureCertEnv(pb)

        val proc = try {
            pb.start()
        } catch (e: Exception) {
            return@withContext Result.failure(
                IllegalStateException("启动 sing-box 内核失败: ${e.message}", e)
            )
        }

        val myGen = synchronized(stateLock) {
            val gen = instanceGen.incrementAndGet()
            process = proc
            currentPort = port
            gen
        }

        monitorJob = scope.launch {
            try {
                BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                    while (true) {
                        val rawLine = reader.readLine() ?: break
                        if (instanceGen.get() != myGen) break
                        val clean = cleanLogLine(rawLine)
                        if (clean != null) onLogLine(clean)
                    }
                }
            } catch (_: Exception) {
            }
            val code = runCatching { proc.waitFor() }.getOrDefault(-1)
            val isStillCurrent = synchronized(stateLock) {
                if (instanceGen.get() == myGen && process === proc) {
                    process = null
                    currentPort = -1
                    true
                } else {
                    false
                }
            }
            if (isStillCurrent) {
                onUnexpectedExit(code)
            }
        }

        val ready = waitForPortReady(port, proc, timeoutMs = 8000)
        if (!ready) {
            val alive = proc.isAlive
            if (!alive) {
                delay(250)
            }
            stop()
            return@withContext Result.failure(
                IllegalStateException(
                    if (!alive) "sing-box 启动后立即退出，请检查节点配置与内核日志"
                    else "sing-box 本地端口 127.0.0.1:$port 启动超时"
                )
            )
        }

        Result.success(port)
    }

    fun stop() {
        val oldProc: Process?
        val oldJob: Job?
        synchronized(stateLock) {
            instanceGen.incrementAndGet()
            oldProc = process
            oldJob = monitorJob
            process = null
            monitorJob = null
            currentPort = -1
        }
        oldJob?.cancel()
        if (oldProc != null) {
            runCatching { oldProc.destroy() }
            runCatching {
                if (!oldProc.waitFor(250, TimeUnit.MILLISECONDS) && oldProc.isAlive) {
                    oldProc.destroyForcibly()
                }
            }
        }
    }

    /**
     * Spins up an isolated temporary sing-box instance on a separate port to test an inactive node
     * while continuously draining and capturing sing-box logs for TLS/Reality diagnostics.
     */
    suspend fun <T> withTemporaryCore(
        node: ProxyNode,
        block: suspend (port: Int, getLogs: () -> List<String>) -> T
    ): Result<T> =
        withContext(Dispatchers.IO) {
            val bin = binaryFile()
            if (!bin.exists()) {
                return@withContext Result.failure(IllegalStateException("缺少 sing-box 内核"))
            }
            val tempPort = allocateEphemeralPort()
            val tempCfg = File(context.cacheDir, "singbox_test_${System.currentTimeMillis()}_${tempPort}.json")
            var proc: Process? = null
            var drainJob: Job? = null
            val capturedLogs = Collections.synchronizedList(ArrayList<String>(40))
            try {
                tempCfg.writeText(SingBoxConfigGenerator.generate(node, tempPort), Charsets.UTF_8)
                val pb = ProcessBuilder(bin.absolutePath, "run", "-c", tempCfg.absolutePath)
                    .directory(context.cacheDir)
                    .redirectErrorStream(true)
                configureCertEnv(pb)
                proc = pb.start()

                val activeProc = proc
                drainJob = scope.launch {
                    runCatching {
                        BufferedReader(InputStreamReader(activeProc.inputStream)).use { reader ->
                            while (true) {
                                val rawLine = reader.readLine() ?: break
                                val clean = cleanLogLine(rawLine) ?: continue
                                synchronized(capturedLogs) {
                                    capturedLogs.add(clean)
                                    if (capturedLogs.size > 40) capturedLogs.removeAt(0)
                                }
                            }
                        }
                    }
                }

                val ready = waitForPortReady(tempPort, activeProc, timeoutMs = 6000)
                if (!ready) {
                    delay(150)
                    val errPreview = synchronized(capturedLogs) {
                        capturedLogs.takeLast(3).joinToString(" | ").take(240)
                    }
                    return@withContext Result.failure(
                        IllegalStateException("测试内核启动失败: $errPreview")
                    )
                }

                val snapshotLogs: () -> List<String> = {
                    synchronized(capturedLogs) { capturedLogs.toList() }
                }
                Result.success(block(tempPort, snapshotLogs))
            } catch (e: Exception) {
                Result.failure(e)
            } finally {
                runCatching { proc?.destroy() }
                runCatching { if (proc?.isAlive == true) proc.destroyForcibly() }
                drainJob?.cancel()
                runCatching { tempCfg.delete() }
            }
        }

    private suspend fun waitForPortReady(port: Int, proc: Process, timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (!proc.isAlive) return false
            val ok = runCatching {
                Socket().use { s ->
                    s.connect(InetSocketAddress(LoopbackV4.ADDRESS, port), 300)
                }
                true
            }.getOrDefault(false)
            if (ok) return true
            delay(100)
        }
        return false
    }

    private fun allocateEphemeralPort(): Int {
        ServerSocket(0, 1, LoopbackV4.ADDRESS).use { ss ->
            return ss.localPort
        }
    }

    companion object {
        private val ANSI_REGEX = Regex("\\u001B\\[[0-9;]*[A-Za-z]")
        private val ERROR_KEYWORDS = listOf(
            "error", "fatal", "warn", "x509", "certificate", "handshake",
            "eof", "refused", "reset", "timeout", "short_id", "reality",
            "failed", "unreachable", "denied"
        )

        fun stripAnsi(text: String): String = text.replace(ANSI_REGEX, "")

        fun cleanLogLine(raw: String): String? {
            val clean = stripAnsi(raw).trim()
            if (clean.isEmpty()) return null
            val low = clean.lowercase()
            if (low.contains("trace[") || low.contains("debug[") ||
                low.contains("xtlspadding") || low.contains("xtlsfiltertls")
            ) {
                return null
            }
            return clean
        }

        fun extractErrorHint(lines: List<String>): String? {
            val cleaned = lines.mapNotNull { cleanLogLine(it) }
            if (cleaned.isEmpty()) return null
            val hit = cleaned.lastOrNull { line ->
                val low = line.lowercase()
                ERROR_KEYWORDS.any { low.contains(it) }
            }
            return hit?.takeLast(180)
        }
    }
}
