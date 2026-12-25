package com.claudeguard.vpn.core

import com.claudeguard.vpn.model.ProxyNode
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put

/**
 * Generates a strict, fail-closed, IPv4-only sing-box 1.12+/1.14+ JSON configuration.
 *
 * Security invariants:
 * 1. Inbound listens ONLY on 127.0.0.1:<corePort> (mixed SOCKS5 + HTTP).
 * 2. Outbounds contain ONLY the user's proxy outbound ("proxy") — NO "direct" outbound exists in routing!
 * 3. End-to-end IPv4-only enforcement:
 *    - DNS rules suppress AAAA/HTTPS/SVCB records (predefined NOERROR) and global strategy is "ipv4_only".
 *    - Route rule immediately rejects any IPv6 destination (ip_version = 6) arriving on mixed-in.
 *    - Route rule resolves every domain arriving on mixed-in to an IPv4 literal via dns_remote (1.1.1.1 DoH over proxy)
 *      BEFORE dialing "proxy", so dual-stack remote servers (e.g. HiNet/VPS) ALWAYS egress strictly over IPv4!
 * 4. Bootstrap DNS (UDP 223.5.5.5, ipv4_only) is attached ONLY as domain_resolver for the proxy server hostname.
 * 5. QUIC (UDP 443) is rejected so Cronet / Google Play / Claude fall back cleanly to TCP TLS 1.3.
 */
object SingBoxConfigGenerator {

    private val json = Json {
        prettyPrint = true
        ignoreUnknownKeys = true
    }

    fun generate(node: ProxyNode, corePort: Int): String {
        val rawOutbound = json.parseToJsonElement(node.singBoxOutboundJson).jsonObject
        val proxyOutboundMap = rawOutbound.toMutableMap()
        proxyOutboundMap["tag"] = JsonPrimitive("proxy")
        // Resolve the proxy node's own server hostname strictly to IPv4 via bootstrap DNS
        if (!proxyOutboundMap.containsKey("domain_resolver")) {
            proxyOutboundMap["domain_resolver"] = buildJsonObject {
                put("server", "dns_bootstrap")
                put("strategy", "ipv4_only")
            }
        }
        val proxyOutbound = JsonObject(proxyOutboundMap)

        val root = buildJsonObject {
            put("log", buildJsonObject {
                put("level", "info")
                put("timestamp", true)
            })

            put("dns", buildJsonObject {
                put("servers", buildJsonArray {
                    add(buildJsonObject {
                        put("tag", "dns_remote")
                        put("type", "https")
                        put("server", "1.1.1.1")
                        put("server_port", 443)
                        put("path", "/dns-query")
                        put("detour", "proxy")
                    })
                    add(buildJsonObject {
                        put("tag", "dns_bootstrap")
                        put("type", "udp")
                        put("server", "223.5.5.5")
                        put("server_port", 53)
                    })
                })
                put("rules", buildJsonArray {
                    add(buildJsonObject {
                        put("query_type", buildJsonArray {
                            add(JsonPrimitive("AAAA"))
                            add(JsonPrimitive("HTTPS"))
                            add(JsonPrimitive("SVCB"))
                        })
                        put("action", "predefined")
                        put("rcode", "NOERROR")
                    })
                })
                put("final", "dns_remote")
                put("strategy", "ipv4_only")
            })

            put("inbounds", buildJsonArray {
                add(buildJsonObject {
                    put("type", "mixed")
                    put("tag", "mixed-in")
                    put("listen", "127.0.0.1")
                    put("listen_port", corePort)
                })
            })

            put("outbounds", buildJsonArray {
                add(proxyOutbound)
            })

            put("route", buildJsonObject {
                put("rules", buildJsonArray {
                    // Reject any IPv6 destination immediately so dual-stack nodes or apps NEVER exit via IPv6
                    add(buildJsonObject {
                        put("inbound", buildJsonArray { add(JsonPrimitive("mixed-in")) })
                        put("ip_version", 6)
                        put("action", "reject")
                    })
                    // Reject QUIC (UDP 443) so Cronet / Google Play / Claude immediately fall back to reliable TCP TLS 1.3
                    add(buildJsonObject {
                        put("network", "udp")
                        put("port", buildJsonArray { add(JsonPrimitive(443)) })
                        put("action", "reject")
                    })
                    // Force IPv4-only resolution BEFORE dialing "proxy" so dual-stack remote servers cannot flip to IPv6
                    add(buildJsonObject {
                        put("inbound", buildJsonArray { add(JsonPrimitive("mixed-in")) })
                        put("action", "resolve")
                        put("server", "dns_remote")
                        put("strategy", "ipv4_only")
                    })
                    add(buildJsonObject {
                        put("inbound", buildJsonArray { add(JsonPrimitive("mixed-in")) })
                        put("outbound", "proxy")
                    })
                })
                put("final", "proxy")
                put("default_domain_resolver", buildJsonObject {
                    put("server", "dns_bootstrap")
                    put("strategy", "ipv4_only")
                })
            })
        }

        return json.encodeToString(JsonObject.serializer(), root)
    }
}
