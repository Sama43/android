package com.claudeguard.vpn.core

import com.claudeguard.vpn.model.ProxyNode
import com.claudeguard.vpn.model.ProxyProtocol
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.net.URI
import java.net.URLDecoder
import java.util.Base64

object NodeUriParser {

    private val json = Json {
        ignoreUnknownKeys = true
        prettyPrint = false
    }

    data class ParseBatchResult(
        val nodes: List<ProxyNode>,
        val errors: List<String>
    )

    fun parseInput(rawInput: String): ParseBatchResult {
        val trimmed = rawInput.trim()
        if (trimmed.isEmpty()) return ParseBatchResult(emptyList(), listOf("输入内容为空"))

        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            return parseRawSingBoxJson(trimmed)
        }

        if (ClashYamlParser.looksLikeClashYaml(trimmed)) {
            val yamlResult = ClashYamlParser.parse(trimmed)
            if (yamlResult.nodes.isNotEmpty()) return yamlResult
        }

        val linesSource = if (!trimmed.contains("://")) {
            val decoded = tryDecodeBase64(trimmed)
            if (decoded != null) {
                if (ClashYamlParser.looksLikeClashYaml(decoded)) {
                    val yamlResult = ClashYamlParser.parse(decoded)
                    if (yamlResult.nodes.isNotEmpty()) return yamlResult
                }
                if (decoded.contains("://")) decoded else trimmed
            } else trimmed
        } else {
            trimmed
        }

        val lines = linesSource
            .lines()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }

        val nodes = mutableListOf<ProxyNode>()
        val errors = mutableListOf<String>()

        for (line in lines) {
            runCatching { parseSingleUri(line) }
                .onSuccess { nodes.add(it) }
                .onFailure { errors.add("${line.take(36)}... -> ${it.message}") }
        }

        return ParseBatchResult(nodes, errors)
    }

    fun parseSingleUri(uriString: String): ProxyNode {
        val trimmed = uriString.trim()
        val scheme = trimmed.substringBefore("://", "").lowercase()
        return when (scheme) {
            "vless" -> parseVless(trimmed)
            "vmess" -> parseVmess(trimmed)
            "trojan" -> parseTrojan(trimmed)
            "ss" -> parseShadowsocks(trimmed)
            "hysteria2", "hy2" -> parseHysteria2(trimmed)
            "tuic" -> parseTuic(trimmed)
            "anytls" -> parseAnytls(trimmed)
            "socks", "socks5" -> parseSocks5(trimmed)
            "http", "https" -> parseHttp(trimmed)
            else -> throw IllegalArgumentException("不支持的协议: $scheme")
        }
    }

    /** Splits #fragment before URI parsing so unescaped spaces/Unicode in node names never fail URI parsing. */
    private fun splitUriAndFragment(raw: String): Pair<URI, String?> {
        val hashIdx = raw.indexOf('#')
        val base = if (hashIdx >= 0) raw.substring(0, hashIdx) else raw
        val frag = if (hashIdx >= 0) urlDecode(raw.substring(hashIdx + 1)).takeIf { it.isNotBlank() } else null
        return URI(base) to frag
    }

    private fun parseVless(raw: String): ProxyNode {
        val (uri, fragmentName) = splitUriAndFragment(raw)
        val uuid = uri.userInfo?.let { urlDecode(it) }?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("VLESS 缺少 UUID")
        val host = uri.host?.trim('[', ']') ?: throw IllegalArgumentException("VLESS 缺少服务器地址")
        val port = uri.port.takeIf { it > 0 } ?: 443
        val params = parseQuery(uri.rawQuery)
        val name = fragmentName ?: "VLESS-$host:$port"

        val realityPub = params.firstNonEmpty("pbk", "publickey", "public-key", "public_key")
        val realitySid = normalizeShortId(params.firstNonEmpty("sid", "shortid", "short-id", "short_id"))
        val rawSec = (params.firstNonEmpty("security") ?: when {
            realityPub != null -> "reality"
            isTruthy(params.firstNonEmpty("tls")) -> "tls"
            else -> "none"
        }).lowercase()
        val isReality = rawSec == "reality" || realityPub != null
        val hasTls = isReality || rawSec == "tls" || rawSec == "xtls"

        val flow = normalizeVlessFlow(params.firstNonEmpty("flow"))
        val pkt = (params.firstNonEmpty("packetencoding", "packet-encoding", "packet_encoding") ?: "xudp").lowercase()
        val transportType = (params.firstNonEmpty("type", "net") ?: "tcp").lowercase()
        val headerType = (params.firstNonEmpty("headertype") ?: "").lowercase()
        val hostHeader = params.firstNonEmpty("host", "sni", "servername")

        val outbound = buildJsonObject {
            put("type", "vless")
            put("tag", "proxy")
            put("server", host)
            put("server_port", port)
            put("uuid", uuid)
            if (flow != null) put("flow", flow)
            if (pkt == "xudp" || pkt == "packetaddr") put("packet_encoding", pkt)

            if (hasTls) {
                val sni = params.firstNonEmpty("sni", "servername", "peer", "host") ?: host
                val insecure = isTruthy(params.firstNonEmpty("allowinsecure", "insecure", "skip-cert-verify", "skip_cert_verify", "allow_insecure"))
                val fp = normalizeFingerprint(params.firstNonEmpty("fp", "fingerprint", "client-fingerprint"), requiredForReality = isReality)
                put("tls", buildTlsObject(
                    serverName = sni,
                    insecure = insecure,
                    alpn = params.firstNonEmpty("alpn"),
                    fingerprint = fp,
                    realityPublicKey = if (isReality) realityPub else null,
                    realityShortId = if (isReality) realitySid else null
                ))
            }

            buildTransportObject(
                type = transportType,
                headerType = headerType,
                path = params.firstNonEmpty("path"),
                hostHeader = hostHeader,
                serviceName = params.firstNonEmpty("servicename", "service-name")
            )?.let { put("transport", it) }
        }

        return ProxyNode(
            name = name,
            protocol = ProxyProtocol.VLESS,
            server = host,
            port = port,
            rawUri = raw,
            singBoxOutboundJson = outbound.toString()
        )
    }

    private fun parseVmess(raw: String): ProxyNode {
        val b64 = raw.removePrefix("vmess://").trim()
        val decoded = tryDecodeBase64(b64)
            ?: throw IllegalArgumentException("VMess Base64 解码失败")
        val obj = json.parseToJsonElement(decoded).jsonObject

        val host = obj.str("add") ?: throw IllegalArgumentException("VMess 缺少 add")
        val port = obj["port"]?.jsonPrimitive?.contentOrNull?.toIntOrNull()
            ?: throw IllegalArgumentException("VMess 缺少 port")
        val uuid = obj.str("id") ?: throw IllegalArgumentException("VMess 缺少 id")
        val alterId = obj["aid"]?.jsonPrimitive?.contentOrNull?.toIntOrNull() ?: 0
        val security = obj.str("scy")?.takeIf { it.isNotBlank() } ?: "auto"
        val net = obj.str("net")?.lowercase() ?: "tcp"
        val headerType = obj.str("type")?.lowercase().orEmpty()
        val tls = obj.str("tls")?.lowercase() ?: ""
        val sni = obj.str("sni")?.takeIf { it.isNotBlank() }
            ?: obj.str("host")?.takeIf { it.isNotBlank() } ?: host
        val name = obj.str("ps")?.takeIf { it.isNotBlank() } ?: "VMess-$host:$port"

        val outbound = buildJsonObject {
            put("type", "vmess")
            put("tag", "proxy")
            put("server", host)
            put("server_port", port)
            put("uuid", uuid)
            put("security", security)
            put("alter_id", alterId)

            if (tls == "tls") {
                put("tls", buildTlsObject(
                    serverName = sni,
                    insecure = isTruthy(obj.str("skip-cert-verify") ?: obj.str("allowInsecure") ?: obj.str("insecure")),
                    alpn = obj.str("alpn"),
                    fingerprint = normalizeFingerprint(obj.str("fp"), requiredForReality = false),
                    realityPublicKey = null,
                    realityShortId = null
                ))
            }

            buildTransportObject(
                type = net,
                headerType = headerType,
                path = obj.str("path"),
                hostHeader = obj.str("host"),
                serviceName = obj.str("path")
            )?.let { put("transport", it) }
        }

        return ProxyNode(
            name = name,
            protocol = ProxyProtocol.VMESS,
            server = host,
            port = port,
            rawUri = raw,
            singBoxOutboundJson = outbound.toString()
        )
    }

    private fun parseTrojan(raw: String): ProxyNode {
        val (uri, fragmentName) = splitUriAndFragment(raw)
        val password = uri.userInfo?.let { urlDecode(it) }?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("Trojan 缺少密码")
        val host = uri.host?.trim('[', ']') ?: throw IllegalArgumentException("Trojan 缺少服务器")
        val port = uri.port.takeIf { it > 0 } ?: 443
        val params = parseQuery(uri.rawQuery)
        val name = fragmentName ?: "Trojan-$host:$port"

        val realityPub = params.firstNonEmpty("pbk", "publickey", "public-key")
        val realitySid = normalizeShortId(params.firstNonEmpty("sid", "shortid", "short-id"))
        val security = (params.firstNonEmpty("security") ?: if (realityPub != null) "reality" else "tls").lowercase()
        val isReality = security == "reality" || realityPub != null

        val outbound = buildJsonObject {
            put("type", "trojan")
            put("tag", "proxy")
            put("server", host)
            put("server_port", port)
            put("password", password)

            if (security != "none") {
                put("tls", buildTlsObject(
                    serverName = params.firstNonEmpty("sni", "peer", "servername", "host") ?: host,
                    insecure = isTruthy(params.firstNonEmpty("allowinsecure", "insecure", "skip-cert-verify", "skip_cert_verify")),
                    alpn = params.firstNonEmpty("alpn"),
                    fingerprint = normalizeFingerprint(params.firstNonEmpty("fp", "fingerprint", "client-fingerprint"), requiredForReality = isReality),
                    realityPublicKey = if (isReality) realityPub else null,
                    realityShortId = if (isReality) realitySid else null
                ))
            }

            buildTransportObject(
                type = (params.firstNonEmpty("type", "net") ?: "tcp").lowercase(),
                headerType = (params.firstNonEmpty("headertype") ?: "").lowercase(),
                path = params.firstNonEmpty("path"),
                hostHeader = params.firstNonEmpty("host", "sni", "peer"),
                serviceName = params.firstNonEmpty("servicename", "service-name")
            )?.let { put("transport", it) }
        }

        return ProxyNode(
            name = name,
            protocol = ProxyProtocol.TROJAN,
            server = host,
            port = port,
            rawUri = raw,
            singBoxOutboundJson = outbound.toString()
        )
    }

    private fun parseShadowsocks(raw: String): ProxyNode {
        val withoutScheme = raw.removePrefix("ss://")
        val fragmentIndex = withoutScheme.indexOf('#')
        val name = if (fragmentIndex >= 0) {
            urlDecode(withoutScheme.substring(fragmentIndex + 1)).takeIf { it.isNotBlank() }
        } else null
        val mainPart = if (fragmentIndex >= 0) withoutScheme.substring(0, fragmentIndex) else withoutScheme
        val beforeQuery = mainPart.substringBefore('?')

        val method: String
        val password: String
        val host: String
        val port: Int

        if (beforeQuery.contains('@')) {
            val userPart = beforeQuery.substringBeforeLast('@')
            val hostPort = beforeQuery.substringAfterLast('@')
            val decodedUser = if (userPart.contains(':')) {
                urlDecode(userPart)
            } else {
                tryDecodeBase64(userPart) ?: throw IllegalArgumentException("SS 用户信息解码失败")
            }
            method = decodedUser.substringBefore(':')
            password = decodedUser.substringAfter(':', "")
            val hp = splitHostPort(hostPort)
            host = hp.first
            port = hp.second
        } else {
            val decoded = tryDecodeBase64(beforeQuery)
                ?: throw IllegalArgumentException("SS Base64 解码失败")
            val userPart = decoded.substringBeforeLast('@')
            val hostPort = decoded.substringAfterLast('@')
            method = userPart.substringBefore(':')
            password = userPart.substringAfter(':', "")
            val hp = splitHostPort(hostPort)
            host = hp.first
            port = hp.second
        }

        val outbound = buildJsonObject {
            put("type", "shadowsocks")
            put("tag", "proxy")
            put("server", host)
            put("server_port", port)
            put("method", method)
            put("password", password)
        }

        return ProxyNode(
            name = name ?: "SS-$host:$port",
            protocol = ProxyProtocol.SHADOWSOCKS,
            server = host,
            port = port,
            rawUri = raw,
            singBoxOutboundJson = outbound.toString()
        )
    }

    private fun parseHysteria2(raw: String): ProxyNode {
        val normalized = if (raw.startsWith("hy2://", ignoreCase = true)) {
            "hysteria2://" + raw.substring(6)
        } else raw
        val (uri, fragmentName) = splitUriAndFragment(normalized)
        val password = uri.userInfo?.let { urlDecode(it) }.orEmpty()
        val host = uri.host?.trim('[', ']') ?: throw IllegalArgumentException("Hysteria2 缺少服务器")
        val port = uri.port.takeIf { it > 0 } ?: 443
        val params = parseQuery(uri.rawQuery)
        val name = fragmentName ?: "Hy2-$host:$port"

        val outbound = buildJsonObject {
            put("type", "hysteria2")
            put("tag", "proxy")
            put("server", host)
            put("server_port", port)
            put("password", password)

            val obfs = params.firstNonEmpty("obfs")
            if (!obfs.isNullOrBlank() && !obfs.equals("none", ignoreCase = true)) {
                put("obfs", buildJsonObject {
                    put("type", obfs)
                    params.firstNonEmpty("obfs-password", "obfs_password")?.let { put("password", it) }
                })
            }

            put("tls", buildTlsObject(
                serverName = params.firstNonEmpty("sni", "servername", "peer") ?: host,
                insecure = isTruthy(params.firstNonEmpty("insecure", "allowinsecure", "skip-cert-verify", "skip_cert_verify")),
                alpn = params.firstNonEmpty("alpn"),
                fingerprint = null,
                realityPublicKey = null,
                realityShortId = null
            ))
        }

        return ProxyNode(
            name = name,
            protocol = ProxyProtocol.HYSTERIA2,
            server = host,
            port = port,
            rawUri = raw,
            singBoxOutboundJson = outbound.toString()
        )
    }

    private fun parseTuic(raw: String): ProxyNode {
        val (uri, fragmentName) = splitUriAndFragment(raw)
        val userInfo = uri.userInfo?.let { urlDecode(it) } ?: throw IllegalArgumentException("TUIC 缺少认证信息")
        val uuid = userInfo.substringBefore(':')
        val password = userInfo.substringAfter(':', "")
        val host = uri.host?.trim('[', ']') ?: throw IllegalArgumentException("TUIC 缺少服务器")
        val port = uri.port.takeIf { it > 0 } ?: 443
        val params = parseQuery(uri.rawQuery)
        val name = fragmentName ?: "TUIC-$host:$port"

        val outbound = buildJsonObject {
            put("type", "tuic")
            put("tag", "proxy")
            put("server", host)
            put("server_port", port)
            put("uuid", uuid)
            if (password.isNotEmpty()) put("password", password)
            put("congestion_control", params.firstNonEmpty("congestion_control", "congestion-control") ?: "bbr")
            put("udp_relay_mode", params.firstNonEmpty("udp_relay_mode", "udp-relay-mode") ?: "native")
            put("tls", buildTlsObject(
                serverName = params.firstNonEmpty("sni", "servername", "peer") ?: host,
                insecure = isTruthy(params.firstNonEmpty("allow_insecure", "allowinsecure", "insecure", "skip-cert-verify")),
                alpn = params.firstNonEmpty("alpn") ?: "h3",
                fingerprint = null,
                realityPublicKey = null,
                realityShortId = null
            ))
        }

        return ProxyNode(
            name = name,
            protocol = ProxyProtocol.TUIC,
            server = host,
            port = port,
            rawUri = raw,
            singBoxOutboundJson = outbound.toString()
        )
    }

    private fun parseAnytls(raw: String): ProxyNode {
        val (uri, fragmentName) = splitUriAndFragment(raw)
        val password = uri.userInfo?.takeIf { it.isNotBlank() }
            ?: uri.rawUserInfo?.let { urlDecode(it) }?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("AnyTLS 缺少密码")
        val host = uri.host?.trim('[', ']') ?: throw IllegalArgumentException("AnyTLS 缺少服务器")
        val port = uri.port.takeIf { it > 0 } ?: 443
        val params = parseQuery(uri.rawQuery)
        val name = fragmentName ?: "AnyTLS-$host:$port"

        val idleCheck = formatGoDuration(
            params.firstNonEmpty("idle_session_check_interval", "idle-session-check-interval")
        )
        val idleTimeout = formatGoDuration(
            params.firstNonEmpty("idle_session_timeout", "idle-session-timeout")
        )
        val minIdle = params.firstNonEmpty("min_idle_session", "min-idle-session")?.toIntOrNull()
        val fp = normalizeFingerprint(
            params.firstNonEmpty("fp", "fingerprint", "client-fingerprint"),
            requiredForReality = false
        )

        val outbound = buildJsonObject {
            put("type", "anytls")
            put("tag", "proxy")
            put("server", host)
            put("server_port", port)
            put("password", password)
            idleCheck?.let { put("idle_session_check_interval", it) }
            idleTimeout?.let { put("idle_session_timeout", it) }
            if (minIdle != null && minIdle >= 0) put("min_idle_session", minIdle)
            put("tls", buildTlsObject(
                serverName = params.firstNonEmpty("sni", "servername", "peer") ?: host,
                insecure = isTruthy(params.firstNonEmpty("insecure", "allowinsecure", "allow_insecure", "skip-cert-verify", "skip_cert_verify")),
                alpn = params.firstNonEmpty("alpn"),
                fingerprint = fp,
                realityPublicKey = null,
                realityShortId = null
            ))
        }

        return ProxyNode(
            name = name,
            protocol = ProxyProtocol.ANYTLS,
            server = host,
            port = port,
            rawUri = raw,
            singBoxOutboundJson = outbound.toString()
        )
    }

    private fun parseSocks5(raw: String): ProxyNode {
        val (uri, fragmentName) = splitUriAndFragment(raw)
        val host = uri.host?.trim('[', ']') ?: throw IllegalArgumentException("SOCKS5 缺少服务器")
        val port = uri.port.takeIf { it > 0 } ?: 1080
        val name = fragmentName ?: "SOCKS5-$host:$port"
        val userInfo = uri.userInfo

        val outbound = buildJsonObject {
            put("type", "socks")
            put("tag", "proxy")
            put("server", host)
            put("server_port", port)
            put("version", "5")
            if (!userInfo.isNullOrBlank()) {
                val decoded = if (userInfo.contains(':')) urlDecode(userInfo)
                else tryDecodeBase64(userInfo) ?: urlDecode(userInfo)
                if (decoded.contains(':')) {
                    put("username", decoded.substringBefore(':'))
                    put("password", decoded.substringAfter(':'))
                }
            }
        }

        return ProxyNode(
            name = name,
            protocol = ProxyProtocol.SOCKS5,
            server = host,
            port = port,
            rawUri = raw,
            singBoxOutboundJson = outbound.toString()
        )
    }

    private fun parseHttp(raw: String): ProxyNode {
        val (uri, fragmentName) = splitUriAndFragment(raw)
        val isHttps = uri.scheme.equals("https", ignoreCase = true)
        val host = uri.host?.trim('[', ']') ?: throw IllegalArgumentException("HTTP 代理缺少服务器")
        val port = uri.port.takeIf { it > 0 } ?: if (isHttps) 443 else 8080
        val name = fragmentName ?: "HTTP-$host:$port"
        val userInfo = uri.userInfo

        val outbound = buildJsonObject {
            put("type", "http")
            put("tag", "proxy")
            put("server", host)
            put("server_port", port)
            if (!userInfo.isNullOrBlank()) {
                val decoded = urlDecode(userInfo)
                if (decoded.contains(':')) {
                    put("username", decoded.substringBefore(':'))
                    put("password", decoded.substringAfter(':'))
                }
            }
            if (isHttps) {
                put("tls", buildTlsObject(host, false, null, null, null, null))
            }
        }

        return ProxyNode(
            name = name,
            protocol = ProxyProtocol.HTTP,
            server = host,
            port = port,
            rawUri = raw,
            singBoxOutboundJson = outbound.toString()
        )
    }

    private fun parseRawSingBoxJson(rawJson: String): ParseBatchResult {
        return runCatching {
            val elem = json.parseToJsonElement(rawJson)
            val outboundObjects: List<JsonObject> = when {
                elem is JsonArray -> elem.map { it.jsonObject }
                elem is JsonObject && elem.containsKey("outbounds") -> {
                    elem["outbounds"]!!.jsonArray.map { it.jsonObject }.filter {
                        val t = it.str("type")?.lowercase() ?: ""
                        t !in setOf("direct", "block", "dns", "selector", "urltest")
                    }
                }
                elem is JsonObject && elem.containsKey("type") -> listOf(elem)
                else -> throw IllegalArgumentException("无法识别的 sing-box JSON 结构")
            }

            if (outboundObjects.isEmpty()) {
                throw IllegalArgumentException("未在 JSON 中找到有效的代理 outbound")
            }

            val nodes = outboundObjects.mapIndexed { idx, obj ->
                val type = obj.str("type") ?: "custom"
                val server = obj.str("server") ?: "custom"
                val port = obj["server_port"]?.jsonPrimitive?.intOrNull ?: 0
                val tag = obj.str("tag")?.takeIf { it.isNotBlank() } ?: "$type-${idx + 1}"
                val normalized = JsonObject(obj.toMutableMap().apply {
                    put("tag", JsonPrimitive("proxy"))
                })
                ProxyNode(
                    name = tag,
                    protocol = when (type.lowercase()) {
                        "vless" -> ProxyProtocol.VLESS
                        "vmess" -> ProxyProtocol.VMESS
                        "trojan" -> ProxyProtocol.TROJAN
                        "shadowsocks" -> ProxyProtocol.SHADOWSOCKS
                        "hysteria2" -> ProxyProtocol.HYSTERIA2
                        "tuic" -> ProxyProtocol.TUIC
                        "anytls" -> ProxyProtocol.ANYTLS
                        "socks" -> ProxyProtocol.SOCKS5
                        "http" -> ProxyProtocol.HTTP
                        else -> ProxyProtocol.RAW_SINGBOX
                    },
                    server = server,
                    port = port,
                    rawUri = normalized.toString(),
                    singBoxOutboundJson = normalized.toString()
                )
            }
            ParseBatchResult(nodes, emptyList())
        }.getOrElse {
            ParseBatchResult(emptyList(), listOf("JSON 解析失败: ${it.message}"))
        }
    }

    private fun normalizeVlessFlow(raw: String?): String? {
        val flow = raw?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val low = flow.lowercase()
        if (low == "none") return null
        if (low == "xtls-rprx-vision-udp443") return "xtls-rprx-vision"
        return flow
    }

    private fun normalizeFingerprint(raw: String?, requiredForReality: Boolean): String? {
        val cleaned = raw?.trim()?.lowercase()
        if (!cleaned.isNullOrEmpty() && cleaned != "none") {
            return if (cleaned == "random") "randomized" else cleaned
        }
        return if (requiredForReality) "chrome" else null
    }

    private fun formatGoDuration(raw: String?): String? {
        val clean = raw?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        return if (clean.all { it.isDigit() }) "${clean}s" else clean
    }

    private fun normalizeShortId(raw: String?): String? {
        val sid = raw?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        return if (sid.length % 2 == 1) "0$sid" else sid
    }

    private fun buildTlsObject(
        serverName: String?,
        insecure: Boolean,
        alpn: String?,
        fingerprint: String?,
        realityPublicKey: String?,
        realityShortId: String?
    ): JsonObject = buildJsonObject {
        put("enabled", true)
        if (!serverName.isNullOrBlank()) {
            put("server_name", serverName)
        }
        if (insecure) {
            put("insecure", true)
        }
        if (!alpn.isNullOrBlank()) {
            val parts = alpn.split(',').map { it.trim() }.filter { it.isNotEmpty() }
            if (parts.isNotEmpty()) {
                put("alpn", buildJsonArray { parts.forEach { add(JsonPrimitive(it)) } })
            }
        }
        if (!fingerprint.isNullOrBlank()) {
            put("utls", buildJsonObject {
                put("enabled", true)
                put("fingerprint", fingerprint)
            })
        }
        if (!realityPublicKey.isNullOrBlank()) {
            put("reality", buildJsonObject {
                put("enabled", true)
                put("public_key", realityPublicKey)
                if (!realityShortId.isNullOrBlank()) {
                    put("short_id", realityShortId)
                }
            })
        }
    }

    private fun buildTransportObject(
        type: String,
        headerType: String,
        path: String?,
        hostHeader: String?,
        serviceName: String?
    ): JsonObject? {
        return when (type) {
            "ws", "websocket" -> {
                val (cleanPath, maxEd) = splitWsEarlyData(path)
                buildJsonObject {
                    put("type", "ws")
                    if (!cleanPath.isNullOrBlank()) put("path", cleanPath)
                    if (!hostHeader.isNullOrBlank()) {
                        put("headers", buildJsonObject { put("Host", hostHeader) })
                    }
                    if (maxEd != null && maxEd > 0) {
                        put("max_early_data", maxEd)
                        put("early_data_header_name", "Sec-WebSocket-Protocol")
                    }
                }
            }
            "grpc" -> buildJsonObject {
                put("type", "grpc")
                if (!serviceName.isNullOrBlank()) put("service_name", serviceName)
            }
            "httpupgrade" -> buildJsonObject {
                put("type", "httpupgrade")
                if (!path.isNullOrBlank()) put("path", path)
                if (!hostHeader.isNullOrBlank()) put("host", hostHeader)
            }
            "h2", "http" -> buildJsonObject {
                put("type", "http")
                if (!path.isNullOrBlank()) put("path", path)
                if (!hostHeader.isNullOrBlank()) {
                    put("host", buildJsonArray { add(JsonPrimitive(hostHeader)) })
                }
            }
            "tcp" -> if (headerType == "http") {
                buildJsonObject {
                    put("type", "http")
                    if (!path.isNullOrBlank()) put("path", path)
                    if (!hostHeader.isNullOrBlank()) {
                        put("host", buildJsonArray { add(JsonPrimitive(hostHeader)) })
                    }
                }
            } else null
            else -> null
        }
    }

    private fun splitWsEarlyData(rawPath: String?): Pair<String?, Int?> {
        if (rawPath.isNullOrEmpty()) return null to null
        val idx = rawPath.indexOf("?ed=")
        if (idx < 0) return rawPath to null
        val base = rawPath.substring(0, idx).ifEmpty { "/" }
        val tail = rawPath.substring(idx + 4).substringBefore('&')
        return base to tail.toIntOrNull()
    }

    private fun parseQuery(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val result = mutableMapOf<String, String>()
        for (pair in rawQuery.split('&')) {
            val idx = pair.indexOf('=')
            if (idx > 0) {
                val key = urlDecode(pair.substring(0, idx)).trim().lowercase()
                val value = urlDecode(pair.substring(idx + 1)).trim()
                if (key.isNotEmpty() && value.isNotEmpty()) {
                    result[key] = value
                }
            }
        }
        return result
    }

    private fun Map<String, String>.firstNonEmpty(vararg keys: String): String? {
        for (k in keys) {
            val v = this[k.lowercase()]?.trim()
            if (!v.isNullOrEmpty()) return v
        }
        return null
    }

    private fun splitHostPort(hostPort: String): Pair<String, Int> {
        return if (hostPort.startsWith("[")) {
            val endBracket = hostPort.indexOf(']')
            val h = hostPort.substring(1, endBracket)
            val p = hostPort.substring(endBracket + 2).toInt()
            h to p
        } else {
            val idx = hostPort.lastIndexOf(':')
            require(idx > 0) { "无效的地址端口: $hostPort" }
            hostPort.substring(0, idx) to hostPort.substring(idx + 1).toInt()
        }
    }

    private fun tryDecodeBase64(input: String): String? {
        val cleaned = input.replace("\n", "").replace("\r", "").replace(" ", "")
        if (cleaned.isEmpty()) return null
        val padded = when (cleaned.length % 4) {
            2 -> "$cleaned=="
            3 -> "$cleaned="
            else -> cleaned
        }
        return runCatching {
            val std = padded.replace('-', '+').replace('_', '/')
            String(Base64.getDecoder().decode(std), Charsets.UTF_8)
        }.getOrNull()
    }

    private fun urlDecode(s: String): String =
        runCatching { URLDecoder.decode(s, "UTF-8") }.getOrDefault(s)

    private fun isTruthy(v: String?): Boolean {
        val clean = v?.trim()?.lowercase() ?: return false
        return clean == "1" || clean == "true" || clean == "yes"
    }

    private fun JsonObject.str(key: String): String? =
        (this[key] as? JsonPrimitive)?.contentOrNull
}
