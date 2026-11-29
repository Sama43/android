package com.claudeguard.vpn.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.IOException
import java.net.URLDecoder
import java.util.concurrent.TimeUnit

data class SubscriptionFetchResult(
    val body: String,
    val suggestedName: String?,
    val uploadBytes: Long?,
    val downloadBytes: Long?,
    val totalBytes: Long?,
    val expireTimestampSec: Long?,
    val fetchedViaProxy: Boolean
)

/**
 * Fetches airport subscription URLs (Clash YAML, Base64 URI list, or sing-box JSON)
 * and parses standard `subscription-userinfo` traffic/expiry headers.
 *
 * Security note:
 * - Prefers routing through the active sing-box proxy tunnel whenever available.
 * - Optional cold-start `allowDirectBootstrap` ONLY fetches the user's airport subscription URL;
 *   WebView and LocalGuardProxy remain strictly locked closed (zero Claude traffic ever leaks).
 */
object SubscriptionFetcher {

    private val USER_AGENTS = listOf(
        "clash-verge/v2.0.0",
        "v2rayNG/1.9.25"
    )

    suspend fun fetchAndParse(
        url: String,
        activeCorePort: Int?,
        allowDirectBootstrap: Boolean
    ): Result<Pair<SubscriptionFetchResult, NodeUriParser.ParseBatchResult>> = withContext(Dispatchers.IO) {
        val useProxy = activeCorePort != null && activeCorePort > 0
        if (!useProxy && !allowDirectBootstrap) {
            return@withContext Result.failure(
                IllegalStateException("当前未连接代理且未开启「首次直连拉取订阅」。请先开启该开关或先导入一个节点后再更新。")
            )
        }

        val client = if (useProxy) {
            ExitIpVerifier.buildStrictProxiedClient(activeCorePort!!, timeoutSec = 18)
        } else {
            OkHttpClient.Builder()
                .connectTimeout(15, TimeUnit.SECONDS)
                .readTimeout(20, TimeUnit.SECONDS)
                .callTimeout(25, TimeUnit.SECONDS)
                .followRedirects(true)
                .build()
        }

        var lastError: String? = null
        for (ua in USER_AGENTS) {
            val attempt = runCatching {
                val req = Request.Builder()
                    .url(url)
                    .header("User-Agent", ua)
                    .header("Accept", "*/*")
                    .build()
                client.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) {
                        throw IOException("HTTP ${resp.code} ${resp.message}")
                    }
                    val body = resp.body?.string().orEmpty()
                    if (body.isBlank()) throw IOException("订阅返回空内容")

                    val userInfo = parseUserInfoHeader(resp.header("subscription-userinfo"))
                    val suggestedName = parseContentDispositionName(resp.header("content-disposition"))
                    val meta = SubscriptionFetchResult(
                        body = body,
                        suggestedName = suggestedName,
                        uploadBytes = userInfo["upload"],
                        downloadBytes = userInfo["download"],
                        totalBytes = userInfo["total"],
                        expireTimestampSec = userInfo["expire"],
                        fetchedViaProxy = useProxy
                    )
                    val parsed = NodeUriParser.parseInput(body)
                    meta to parsed
                }
            }

            if (attempt.isSuccess) {
                val pair = attempt.getOrThrow()
                if (pair.second.nodes.isNotEmpty()) {
                    return@withContext Result.success(pair)
                }
                lastError = pair.second.errors.firstOrNull() ?: "未能从订阅响应中解析出有效节点"
            } else {
                lastError = attempt.exceptionOrNull()?.message
            }
        }

        Result.failure(IOException("拉取/解析机场订阅失败: ${lastError ?: "未知错误"}"))
    }

    internal fun parseUserInfoHeader(header: String?): Map<String, Long> {
        if (header.isNullOrBlank()) return emptyMap()
        val result = mutableMapOf<String, Long>()
        for (part in header.split(';')) {
            val idx = part.indexOf('=')
            if (idx > 0) {
                val k = part.substring(0, idx).trim().lowercase()
                val v = part.substring(idx + 1).trim().toLongOrNull()
                if (v != null) result[k] = v
            }
        }
        return result
    }

    private fun parseContentDispositionName(header: String?): String? {
        if (header.isNullOrBlank()) return null
        val utf8Match = Regex("filename\\*=UTF-8''([^;]+)", RegexOption.IGNORE_CASE).find(header)
        if (utf8Match != null) {
            return runCatching { URLDecoder.decode(utf8Match.groupValues[1].trim(), "UTF-8") }.getOrNull()
                ?.removeSuffix(".yaml")?.removeSuffix(".yml")?.removeSuffix(".txt")
        }
        val plainMatch = Regex("filename=\"?([^\";]+)\"?", RegexOption.IGNORE_CASE).find(header)
        return plainMatch?.groupValues?.get(1)?.trim()
            ?.removeSuffix(".yaml")?.removeSuffix(".yml")?.removeSuffix(".txt")
    }
}
