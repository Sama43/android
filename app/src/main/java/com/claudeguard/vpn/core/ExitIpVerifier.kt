package com.claudeguard.vpn.core

import com.claudeguard.vpn.model.ExitCheckResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ProxySelector
import java.net.SocketAddress
import java.net.URI
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLException

/**
 * Verifies proxy exit IP, country code, and ISP/Org strictly through the local sing-box core.
 *
 * Zero-Leak Guarantee:
 * - Custom ProxySelector returns ONLY HTTP proxy 127.0.0.1:<corePort> (NEVER Proxy.NO_PROXY).
 * - Custom Dns ALWAYS throws UnknownHostException so OkHttp can NEVER resolve remote domains locally.
 */
object ExitIpVerifier {

    private val json = Json { ignoreUnknownKeys = true }

    private val failClosedDns = object : Dns {
        override fun lookup(hostname: String): List<InetAddress> {
            if (hostname == "127.0.0.1") return listOf(LoopbackV4.ADDRESS)
            throw UnknownHostException("Local DNS blocked by ClaudeGuard fail-closed verifier: $hostname")
        }
    }

    fun buildStrictProxiedClient(corePort: Int, timeoutSec: Long = 10): OkHttpClient {
        val loopbackProxy = Proxy(
            Proxy.Type.HTTP,
            InetSocketAddress(LoopbackV4.ADDRESS, corePort)
        )
        val strictSelector = object : ProxySelector() {
            override fun select(uri: URI?): List<Proxy> = listOf(loopbackProxy)
            override fun connectFailed(uri: URI?, sa: SocketAddress?, ioe: IOException?) {
                // Never fall back to direct!
            }
        }
        return OkHttpClient.Builder()
            .proxy(loopbackProxy)
            .proxySelector(strictSelector)
            .dns(failClosedDns)
            .connectTimeout(timeoutSec, TimeUnit.SECONDS)
            .readTimeout(timeoutSec, TimeUnit.SECONDS)
            .writeTimeout(timeoutSec, TimeUnit.SECONDS)
            .callTimeout(timeoutSec + 4, TimeUnit.SECONDS)
            .retryOnConnectionFailure(false)
            .build()
    }

    private fun parseCloudflareTrace(body: String): Pair<String, String> {
        val map = body.lines()
            .mapNotNull { line ->
                val idx = line.indexOf('=')
                if (idx > 0) line.substring(0, idx) to line.substring(idx + 1).trim() else null
            }
            .toMap()
        val ip = map["ip"]?.takeIf { it.isNotBlank() }
            ?: throw IOException("响应缺少 IP 字段")
        if (ip.contains(':')) {
            throw IOException("检测到 IPv6 出口 ($ip)，已强制要求 IPv4")
        }
        val loc = map["loc"]?.uppercase()?.takeIf { it.isNotBlank() }
            ?: throw IOException("响应缺少地区字段")
        return ip to loc
    }

    private fun describeError(e: Throwable): String {
        return when (e) {
            is SSLException -> "TLS握手中断/证书异常 (${e.message ?: e.javaClass.simpleName})"
            else -> e.message ?: e.javaClass.simpleName
        }
    }

    suspend fun verify(
        corePort: Int,
        enrichGeo: Boolean = true,
        timeoutSec: Long = 10
    ): ExitCheckResult =
        withContext(Dispatchers.IO) {
            if (corePort <= 0) {
                return@withContext ExitCheckResult(success = false, error = "代理内核端口无效")
            }

            val client = buildStrictProxiedClient(corePort, timeoutSec = timeoutSec)
            val startMs = System.currentTimeMillis()
            val errors = LinkedHashSet<String>()

            var pair: Pair<String, String>? = null

            // 1. Primary fast IPv4-literal check: Cloudflare 1.1.1.1 (zero DNS overhead, strictly IPv4 egress)
            runCatching {
                val req = Request.Builder()
                    .url("https://1.1.1.1/cdn-cgi/trace")
                    .header("User-Agent", "Mozilla/5.0")
                    .build()
                client.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) throw IOException("1.1.1.1 HTTP ${resp.code}")
                    parseCloudflareTrace(resp.body?.string().orEmpty())
                }
            }.onSuccess { pair = it }.onFailure { errors.add(describeError(it)) }

            // 2. Hostname fallback: Cloudflare trace (resolved to IPv4 via sing-box ipv4_only rule)
            if (pair == null) {
                runCatching {
                    val req = Request.Builder()
                        .url("https://www.cloudflare.com/cdn-cgi/trace")
                        .header("User-Agent", "Mozilla/5.0")
                        .build()
                    client.newCall(req).execute().use { resp ->
                        if (!resp.isSuccessful) throw IOException("CF HTTP ${resp.code}")
                        parseCloudflareTrace(resp.body?.string().orEmpty())
                    }
                }.onSuccess { pair = it }.onFailure { errors.add(describeError(it)) }
            }

            // 3. Secondary fallback: api.country.is (resolved to IPv4)
            if (pair == null) {
                runCatching {
                    val req = Request.Builder()
                        .url("https://api.country.is/")
                        .header("User-Agent", "Mozilla/5.0")
                        .build()
                    client.newCall(req).execute().use { resp ->
                        if (!resp.isSuccessful) throw IOException("country.is HTTP ${resp.code}")
                        val obj = json.parseToJsonElement(resp.body?.string().orEmpty()).jsonObject
                        val ip = obj["ip"]?.jsonPrimitive?.contentOrNull
                            ?: throw IOException("缺少 IP")
                        if (ip.contains(':')) {
                            throw IOException("检测到 IPv6 出口 ($ip)，已强制要求 IPv4")
                        }
                        val country = obj["country"]?.jsonPrimitive?.contentOrNull?.uppercase()
                            ?: throw IOException("缺少国家代码")
                        ip to country
                    }
                }.onSuccess { pair = it }.onFailure { errors.add(describeError(it)) }
            }

            val latency = (System.currentTimeMillis() - startMs).coerceAtLeast(1L)
            val resolved = pair ?: return@withContext ExitCheckResult(
                success = false,
                error = "代理出口探测失败: ${errors.take(2).joinToString(" / ").ifBlank { "无响应" }}"
            )

            val (ip, country) = resolved
            var city: String? = null
            var org: String? = null

            if (enrichGeo) {
                runCatching {
                    val enrichClient = buildStrictProxiedClient(corePort, timeoutSec = 5)
                    val req = Request.Builder()
                        .url("https://ipwho.is/$ip")
                        .header("User-Agent", "Mozilla/5.0")
                        .build()
                    enrichClient.newCall(req).execute().use { resp ->
                        if (resp.isSuccessful) {
                            val obj = json.parseToJsonElement(resp.body?.string().orEmpty()).jsonObject
                            city = obj["city"]?.jsonPrimitive?.contentOrNull
                            val conn = obj["connection"]?.jsonObject
                            org = conn?.get("isp")?.jsonPrimitive?.contentOrNull
                                ?: conn?.get("org")?.jsonPrimitive?.contentOrNull
                        }
                    }
                }
            }

            ExitCheckResult(
                success = true,
                exitIp = ip,
                countryCode = country,
                city = city,
                org = org,
                latencyMs = latency
            )
        }

    suspend fun fetchUrlStrictlyProxied(url: String, corePort: Int): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching {
                val client = buildStrictProxiedClient(corePort, timeoutSec = 15)
                val req = Request.Builder()
                    .url(url)
                    .header("User-Agent", "clash-verge/v1.7.7")
                    .build()
                client.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) throw IOException("HTTP ${resp.code}")
                    resp.body?.string() ?: throw IOException("空响应")
                }
            }
        }
}
