package com.claudeguard.vpn.core

import com.claudeguard.vpn.model.ProxyNode
import com.claudeguard.vpn.model.ProxyProtocol
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.yaml.snakeyaml.LoaderOptions
import org.yaml.snakeyaml.Yaml
import org.yaml.snakeyaml.constructor.SafeConstructor
import org.yaml.snakeyaml.nodes.MappingNode
import org.yaml.snakeyaml.nodes.Node
import org.yaml.snakeyaml.nodes.ScalarNode
import org.yaml.snakeyaml.nodes.SequenceNode
import org.yaml.snakeyaml.nodes.Tag
import java.io.StringReader

/**
 * Parses Clash / Mihomo YAML subscription configs ("proxies:" list) into sing-box 1.14.x ProxyNodes.
 * Uses SnakeYAML compose() so raw scalars like Reality short-id ("00123456" / "1234e5") or numeric passwords
 * NEVER lose leading zeros or get coerced into Int/Double.
 */
object ClashYamlParser {

    fun looksLikeClashYaml(text: String): Boolean {
        val trimmed = text.trimStart()
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) return false
        return trimmed.contains("\nproxies:") ||
            trimmed.startsWith("proxies:") ||
            (trimmed.contains("type:") && trimmed.contains("server:") && trimmed.contains("port:"))
    }

    fun parse(yamlText: String): NodeUriParser.ParseBatchResult {
        val nodes = mutableListOf<ProxyNode>()
        val errors = mutableListOf<String>()

        val loaderOptions = LoaderOptions().apply {
            codePointLimit = 10 * 1024 * 1024 // 10 MB max for huge airport subscriptions
            maxAliasesForCollections = 200
        }
        val parsed = runCatching {
            val rootNode = Yaml(SafeConstructor(loaderOptions)).compose(StringReader(yamlText))
            if (rootNode != null) unwrapNode(rootNode) else null
        }.getOrElse {
            return NodeUriParser.ParseBatchResult(emptyList(), listOf("Clash YAML 解析失败: ${it.message}"))
        }

        val proxyList: List<*> = when (parsed) {
            is Map<*, *> -> (parsed["proxies"] as? List<*>) ?: emptyList<Any>()
            is List<*> -> parsed
            else -> emptyList<Any>()
        }

        if (proxyList.isEmpty()) {
            return NodeUriParser.ParseBatchResult(emptyList(), listOf("YAML 中未找到 proxies 列表"))
        }

        for (item in proxyList) {
            val map = item as? Map<*, *> ?: continue
            val name = map.str("name")?.takeIf { it.isNotBlank() } ?: "Unnamed"
            val type = map.str("type")?.lowercase() ?: continue
            val server = map.str("server")?.trim() ?: continue
            val port = map.int("port") ?: continue

            if (server.isEmpty() || port !in 1..65535) continue

            runCatching { convertEntry(name, type, server, port, map) }
                .onSuccess { node -> if (node != null) nodes.add(node) }
                .onFailure { err -> errors.add("$name ($type): ${err.message}") }
        }

        return NodeUriParser.ParseBatchResult(nodes, errors)
    }

    private fun unwrapNode(node: Node): Any? {
        return when (node) {
            is ScalarNode -> {
                if (node.tag == Tag.NULL || (node.isPlain && (node.value == "null" || node.value == "~"))) {
                    null
                } else {
                    node.value
                }
            }
            is MappingNode -> {
                val map = LinkedHashMap<String, Any?>(node.value.size)
                for (tuple in node.value) {
                    val key = (unwrapNode(tuple.keyNode) as? String) ?: continue
                    map[key] = unwrapNode(tuple.valueNode)
                }
                map
            }
            is SequenceNode -> node.value.map { unwrapNode(it) }
            else -> null
        }
    }

    private fun convertEntry(
        name: String,
        type: String,
        server: String,
        port: Int,
        m: Map<*, *>
    ): ProxyNode? {
        val insecure = m.bool("skip-cert-verify") ||
            m.bool("skip_cert_verify") ||
            m.bool("allow-insecure") ||
            m.bool("allowInsecure") ||
            m.bool("insecure")
        val transportHost = extractTransportHost(m)

        return when (type) {
            "vless" -> {
                val uuid = m.str("uuid") ?: throw IllegalArgumentException("缺少 uuid")
                val flow = normalizeVlessFlow(m.str("flow"))
                val reality = (m["reality-opts"] as? Map<*, *>) ?: (m["reality_opts"] as? Map<*, *>)
                val realityPub = reality?.let { it.str("public-key") ?: it.str("public_key") ?: it.str("pbk") }
                val realitySid = reality?.let { normalizeShortId(it.str("short-id") ?: it.str("short_id") ?: it.str("sid")) }
                val hasReality = !realityPub.isNullOrBlank()
                val tlsEnabled = m.bool("tls") || hasReality
                val pkt = (m.str("packet-encoding") ?: m.str("packet_encoding") ?: "xudp").lowercase()

                val outbound = buildJsonObject {
                    put("type", "vless")
                    put("tag", "proxy")
                    put("server", server)
                    put("server_port", port)
                    put("uuid", uuid)
                    if (flow != null) put("flow", flow)
                    if (pkt == "xudp" || pkt == "packetaddr") put("packet_encoding", pkt)
                    if (tlsEnabled) {
                        val fp = normalizeFingerprint(
                            m.str("client-fingerprint") ?: m.str("fingerprint") ?: m.str("fp"),
                            requiredForReality = hasReality
                        )
                        put("tls", buildClashTls(
                            server = server,
                            sni = m.str("servername") ?: m.str("sni") ?: m.str("peer") ?: transportHost,
                            insecure = insecure,
                            alpn = m.strList("alpn"),
                            fp = fp,
                            realityPub = realityPub,
                            realitySid = realitySid
                        ))
                    }
                    buildClashTransport(m)?.let { put("transport", it) }
                }
                ProxyNode(name = name, protocol = ProxyProtocol.VLESS, server = server, port = port, singBoxOutboundJson = outbound.toString())
            }

            "vmess" -> {
                val uuid = m.str("uuid") ?: throw IllegalArgumentException("缺少 uuid")
                val alterId = m.int("alterId") ?: m.int("alter-id") ?: 0
                val cipher = m.str("cipher")?.takeIf { it.isNotBlank() } ?: "auto"
                val tlsEnabled = m.bool("tls")
                val outbound = buildJsonObject {
                    put("type", "vmess")
                    put("tag", "proxy")
                    put("server", server)
                    put("server_port", port)
                    put("uuid", uuid)
                    put("security", cipher)
                    put("alter_id", alterId)
                    if (tlsEnabled) {
                        val fp = normalizeFingerprint(
                            m.str("client-fingerprint") ?: m.str("fingerprint") ?: m.str("fp"),
                            requiredForReality = false
                        )
                        put("tls", buildClashTls(
                            server = server,
                            sni = m.str("servername") ?: m.str("sni") ?: m.str("peer") ?: transportHost,
                            insecure = insecure,
                            alpn = m.strList("alpn"),
                            fp = fp,
                            realityPub = null,
                            realitySid = null
                        ))
                    }
                    buildClashTransport(m)?.let { put("transport", it) }
                }
                ProxyNode(name = name, protocol = ProxyProtocol.VMESS, server = server, port = port, singBoxOutboundJson = outbound.toString())
            }

            "trojan" -> {
                val password = m.str("password") ?: throw IllegalArgumentException("缺少 password")
                val reality = (m["reality-opts"] as? Map<*, *>) ?: (m["reality_opts"] as? Map<*, *>)
                val realityPub = reality?.let { it.str("public-key") ?: it.str("public_key") ?: it.str("pbk") }
                val realitySid = reality?.let { normalizeShortId(it.str("short-id") ?: it.str("short_id") ?: it.str("sid")) }
                val hasReality = !realityPub.isNullOrBlank()
                val fp = normalizeFingerprint(
                    m.str("client-fingerprint") ?: m.str("fingerprint") ?: m.str("fp"),
                    requiredForReality = hasReality
                )
                val outbound = buildJsonObject {
                    put("type", "trojan")
                    put("tag", "proxy")
                    put("server", server)
                    put("server_port", port)
                    put("password", password)
                    put("tls", buildClashTls(
                        server = server,
                        sni = m.str("sni") ?: m.str("servername") ?: m.str("peer") ?: transportHost,
                        insecure = insecure,
                        alpn = m.strList("alpn"),
                        fp = fp,
                        realityPub = realityPub,
                        realitySid = realitySid
                    ))
                    buildClashTransport(m)?.let { put("transport", it) }
                }
                ProxyNode(name = name, protocol = ProxyProtocol.TROJAN, server = server, port = port, singBoxOutboundJson = outbound.toString())
            }

            "ss" -> {
                val cipher = m.str("cipher") ?: throw IllegalArgumentException("缺少 cipher")
                val password = m.str("password") ?: throw IllegalArgumentException("缺少 password")
                val outbound = buildJsonObject {
                    put("type", "shadowsocks")
                    put("tag", "proxy")
                    put("server", server)
                    put("server_port", port)
                    put("method", cipher)
                    put("password", password)
                }
                ProxyNode(name = name, protocol = ProxyProtocol.SHADOWSOCKS, server = server, port = port, singBoxOutboundJson = outbound.toString())
            }

            "hysteria2" -> {
                val password = m.str("password") ?: m.str("auth").orEmpty()
                val obfs = m.str("obfs")
                val outbound = buildJsonObject {
                    put("type", "hysteria2")
                    put("tag", "proxy")
                    put("server", server)
                    put("server_port", port)
                    put("password", password)
                    if (!obfs.isNullOrBlank() && obfs != "none") {
                        put("obfs", buildJsonObject {
                            put("type", obfs)
                            (m.str("obfs-password") ?: m.str("obfs_password"))?.let { put("password", it) }
                        })
                    }
                    put("tls", buildClashTls(
                        server = server,
                        sni = m.str("sni") ?: m.str("servername") ?: m.str("peer"),
                        insecure = insecure,
                        alpn = m.strList("alpn"),
                        fp = null,
                        realityPub = null,
                        realitySid = null
                    ))
                }
                ProxyNode(name = name, protocol = ProxyProtocol.HYSTERIA2, server = server, port = port, singBoxOutboundJson = outbound.toString())
            }

            "tuic" -> {
                val uuid = m.str("uuid") ?: throw IllegalArgumentException("缺少 uuid")
                val password = m.str("password").orEmpty()
                val outbound = buildJsonObject {
                    put("type", "tuic")
                    put("tag", "proxy")
                    put("server", server)
                    put("server_port", port)
                    put("uuid", uuid)
                    if (password.isNotEmpty()) put("password", password)
                    put("congestion_control", m.str("congestion-controller") ?: m.str("congestion-control") ?: "bbr")
                    put("udp_relay_mode", m.str("udp-relay-mode") ?: m.str("udp_relay_mode") ?: "native")
                    put("tls", buildClashTls(
                        server = server,
                        sni = m.str("sni") ?: m.str("servername") ?: m.str("peer"),
                        insecure = insecure,
                        alpn = m.strList("alpn").ifEmpty { listOf("h3") },
                        fp = null,
                        realityPub = null,
                        realitySid = null
                    ))
                }
                ProxyNode(name = name, protocol = ProxyProtocol.TUIC, server = server, port = port, singBoxOutboundJson = outbound.toString())
            }

            "anytls" -> {
                val password = m.str("password") ?: throw IllegalArgumentException("缺少 password")
                val idleCheck = formatGoDuration(
                    m.str("idle-session-check-interval") ?: m.str("idle_session_check_interval")
                )
                val idleTimeout = formatGoDuration(
                    m.str("idle-session-timeout") ?: m.str("idle_session_timeout")
                )
                val minIdle = m.int("min-idle-session") ?: m.int("min_idle_session")
                val fp = normalizeFingerprint(
                    m.str("client-fingerprint") ?: m.str("fingerprint") ?: m.str("fp"),
                    requiredForReality = false
                )
                val outbound = buildJsonObject {
                    put("type", "anytls")
                    put("tag", "proxy")
                    put("server", server)
                    put("server_port", port)
                    put("password", password)
                    idleCheck?.let { put("idle_session_check_interval", it) }
                    idleTimeout?.let { put("idle_session_timeout", it) }
                    if (minIdle != null && minIdle >= 0) put("min_idle_session", minIdle)
                    put("tls", buildClashTls(
                        server = server,
                        sni = m.str("sni") ?: m.str("servername") ?: m.str("peer"),
                        insecure = insecure,
                        alpn = m.strList("alpn"),
                        fp = fp,
                        realityPub = null,
                        realitySid = null
                    ))
                }
                ProxyNode(name = name, protocol = ProxyProtocol.ANYTLS, server = server, port = port, singBoxOutboundJson = outbound.toString())
            }

            "socks5" -> {
                val outbound = buildJsonObject {
                    put("type", "socks")
                    put("tag", "proxy")
                    put("server", server)
                    put("server_port", port)
                    put("version", "5")
                    m.str("username")?.takeIf { it.isNotBlank() }?.let { put("username", it) }
                    m.str("password")?.takeIf { it.isNotBlank() }?.let { put("password", it) }
                }
                ProxyNode(name = name, protocol = ProxyProtocol.SOCKS5, server = server, port = port, singBoxOutboundJson = outbound.toString())
            }

            "http" -> {
                val outbound = buildJsonObject {
                    put("type", "http")
                    put("tag", "proxy")
                    put("server", server)
                    put("server_port", port)
                    m.str("username")?.takeIf { it.isNotBlank() }?.let { put("username", it) }
                    m.str("password")?.takeIf { it.isNotBlank() }?.let { put("password", it) }
                    if (m.bool("tls")) {
                        put("tls", buildClashTls(
                            server = server,
                            sni = m.str("sni") ?: m.str("servername"),
                            insecure = insecure,
                            alpn = emptyList(),
                            fp = null,
                            realityPub = null,
                            realitySid = null
                        ))
                    }
                }
                ProxyNode(name = name, protocol = ProxyProtocol.HTTP, server = server, port = port, singBoxOutboundJson = outbound.toString())
            }

            else -> null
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

    private fun extractTransportHost(m: Map<*, *>): String? {
        val ws = m["ws-opts"] as? Map<*, *>
        val wsHeaders = (ws?.get("headers") as? Map<*, *>) ?: (m["ws-headers"] as? Map<*, *>)
        (wsHeaders?.str("Host") ?: wsHeaders?.str("host"))?.let { return it }

        val h2 = m["h2-opts"] as? Map<*, *>
        h2?.strList("host")?.firstOrNull()?.let { return it }

        val http = m["http-opts"] as? Map<*, *>
        val httpHeaders = http?.get("headers") as? Map<*, *>
        (httpHeaders?.strList("Host")?.firstOrNull() ?: httpHeaders?.strList("host")?.firstOrNull())?.let { return it }

        return null
    }

    private fun buildClashTls(
        server: String,
        sni: String?,
        insecure: Boolean,
        alpn: List<String>,
        fp: String?,
        realityPub: String?,
        realitySid: String?
    ): JsonObject = buildJsonObject {
        put("enabled", true)
        put("server_name", sni?.takeIf { it.isNotBlank() } ?: server)
        if (insecure) put("insecure", true)
        if (alpn.isNotEmpty()) {
            put("alpn", buildJsonArray { alpn.forEach { add(JsonPrimitive(it)) } })
        }
        if (!fp.isNullOrBlank()) {
            put("utls", buildJsonObject {
                put("enabled", true)
                put("fingerprint", fp)
            })
        }
        if (!realityPub.isNullOrBlank()) {
            put("reality", buildJsonObject {
                put("enabled", true)
                put("public_key", realityPub)
                if (!realitySid.isNullOrBlank()) put("short_id", realitySid)
            })
        }
    }

    private fun buildClashTransport(m: Map<*, *>): JsonObject? {
        val network = m.str("network")?.lowercase() ?: return null
        return when (network) {
            "ws" -> {
                val ws = m["ws-opts"] as? Map<*, *>
                val rawPath = ws?.str("path") ?: m.str("ws-path")
                val headers = (ws?.get("headers") as? Map<*, *>) ?: (m["ws-headers"] as? Map<*, *>)
                val hostHeader = headers?.str("Host") ?: headers?.str("host")
                val (cleanPath, parsedEd) = splitWsEarlyData(rawPath)
                val maxEd = ws?.int("max-early-data") ?: parsedEd
                buildJsonObject {
                    put("type", "ws")
                    if (!cleanPath.isNullOrBlank()) put("path", cleanPath)
                    if (!hostHeader.isNullOrBlank()) {
                        put("headers", buildJsonObject { put("Host", hostHeader) })
                    }
                    if (maxEd != null && maxEd > 0) {
                        put("max_early_data", maxEd)
                        put("early_data_header_name", ws?.str("early-data-header-name") ?: "Sec-WebSocket-Protocol")
                    }
                }
            }
            "grpc" -> {
                val grpc = m["grpc-opts"] as? Map<*, *>
                val svc = grpc?.str("grpc-service-name") ?: m.str("grpc-service-name")
                buildJsonObject {
                    put("type", "grpc")
                    if (!svc.isNullOrBlank()) put("service_name", svc)
                }
            }
            "h2" -> {
                val h2 = m["h2-opts"] as? Map<*, *>
                val path = h2?.str("path")
                val hosts = h2?.strList("host").orEmpty()
                buildJsonObject {
                    put("type", "http")
                    if (!path.isNullOrBlank()) put("path", path)
                    if (hosts.isNotEmpty()) {
                        put("host", buildJsonArray { hosts.forEach { add(JsonPrimitive(it)) } })
                    }
                }
            }
            "http" -> {
                val http = m["http-opts"] as? Map<*, *>
                val path = http?.strList("path")?.firstOrNull()
                val headers = http?.get("headers") as? Map<*, *>
                val hosts = (headers?.strList("Host").orEmpty() + headers?.strList("host").orEmpty()).distinct()
                buildJsonObject {
                    put("type", "http")
                    if (!path.isNullOrBlank()) put("path", path)
                    if (hosts.isNotEmpty()) {
                        put("host", buildJsonArray { hosts.forEach { add(JsonPrimitive(it)) } })
                    }
                }
            }
            "httpupgrade" -> {
                val ws = (m["ws-opts"] as? Map<*, *>) ?: (m["httpupgrade-opts"] as? Map<*, *>)
                val path = ws?.str("path")
                val headers = ws?.get("headers") as? Map<*, *>
                val hostHeader = headers?.str("Host") ?: headers?.str("host")
                buildJsonObject {
                    put("type", "httpupgrade")
                    if (!path.isNullOrBlank()) put("path", path)
                    if (!hostHeader.isNullOrBlank()) put("host", hostHeader)
                }
            }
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

    private fun Map<*, *>.str(key: String): String? = this[key]?.toString()?.trim()?.takeIf { it.isNotEmpty() }

    private fun Map<*, *>.int(key: String): Int? = when (val v = this[key]) {
        is Number -> v.toInt()
        is String -> v.trim().toIntOrNull()
        else -> null
    }

    private fun Map<*, *>.bool(key: String): Boolean = when (val v = this[key]) {
        is Boolean -> v
        is String -> v.trim().equals("true", ignoreCase = true) || v.trim() == "1"
        is Number -> v.toInt() != 0
        else -> false
    }

    private fun Map<*, *>.strList(key: String): List<String> = when (val v = this[key]) {
        is List<*> -> v.mapNotNull { it?.toString()?.trim()?.takeIf { s -> s.isNotEmpty() } }
        is String -> v.split(',').map { it.trim() }.filter { it.isNotEmpty() }
        else -> emptyList()
    }
}
