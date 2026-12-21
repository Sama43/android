package com.claudeguard.vpn.core

import com.claudeguard.vpn.model.ProxyProtocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ClashYamlParserTest {

    @Test
    fun parsesFullAirportClashYaml() {
        val yaml = """
            port: 7890
            proxies:
              - name: "🇺🇸 美国-01 Reality"
                type: vless
                server: us1.airport.example
                port: 443
                uuid: 11111111-2222-3333-4444-555555555555
                flow: xtls-rprx-vision
                tls: true
                servername: www.microsoft.com
                client-fingerprint: chrome
                reality-opts:
                  public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
                  short-id: 01ab
              - {name: "🇯🇵 日本-02 WS", type: vmess, server: jp1.airport.example, port: 443, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: auto, tls: true, servername: jp1.airport.example, network: ws, ws-opts: {path: /v2, headers: {Host: jp1.airport.example}}}
              - name: "🇸🇬 新加坡-03 Trojan"
                type: trojan
                server: sg1.airport.example
                port: 443
                password: trojan-secret-password
                sni: sg1.airport.example
                skip-cert-verify: false
              - name: "🇬🇧 英国-04 SS"
                type: ss
                server: uk1.airport.example
                port: 8388
                cipher: 2022-blake3-aes-128-gcm
                password: ss2022password
              - name: "🇺🇸 美国-05 Hy2"
                type: hysteria2
                server: hy2.airport.example
                port: 443
                password: hy2password
                sni: hy2.airport.example
                obfs: salamander
                obfs-password: obfspassword
              - name: "🇯🇵 日本-06 TUIC"
                type: tuic
                server: tuic.airport.example
                port: 443
                uuid: 11111111-2222-3333-4444-555555555555
                password: tuicpassword
                sni: tuic.airport.example
                congestion-controller: bbr
              - name: "🇺🇸 美国-07 AnyTLS"
                type: anytls
                server: anytls.airport.example
                port: 443
                password: anytls-secret-password
                sni: anytls.airport.example
                client-fingerprint: chrome
                alpn:
                  - h2
                  - http/1.1
                idle-session-check-interval: 30
                idle-session-timeout: 45s
                min-idle-session: 2
                skip-cert-verify: false
        """.trimIndent()

        val result = NodeUriParser.parseInput(yaml)
        assertEquals(7, result.nodes.size)
        assertEquals(ProxyProtocol.VLESS, result.nodes[0].protocol)
        assertEquals(ProxyProtocol.VMESS, result.nodes[1].protocol)
        assertEquals(ProxyProtocol.TROJAN, result.nodes[2].protocol)
        assertEquals(ProxyProtocol.SHADOWSOCKS, result.nodes[3].protocol)
        assertEquals(ProxyProtocol.HYSTERIA2, result.nodes[4].protocol)
        assertEquals(ProxyProtocol.TUIC, result.nodes[5].protocol)
        assertEquals(ProxyProtocol.ANYTLS, result.nodes[6].protocol)

        val anytlsCfg = SingBoxConfigGenerator.generate(result.nodes[6], 10808)
        assertTrue(anytlsCfg.contains("\"type\": \"anytls\""))
        assertTrue(anytlsCfg.contains("\"password\": \"anytls-secret-password\""))
        assertTrue(anytlsCfg.contains("\"idle_session_check_interval\": \"30s\""))
        assertTrue(anytlsCfg.contains("\"idle_session_timeout\": \"45s\""))
        assertTrue(anytlsCfg.contains("\"min_idle_session\": 2"))
        assertTrue(anytlsCfg.contains("\"fingerprint\": \"chrome\""))

        // Verify all 7 generate clean sing-box configs with NO direct outbound
        result.nodes.forEach { node ->
            val cfg = SingBoxConfigGenerator.generate(node, 10808)
            assertTrue("Missing proxy outbound for ${node.name}", cfg.contains("\"tag\": \"proxy\""))
            assertTrue("Must never include direct outbound", !cfg.contains("\"type\": \"direct\""))
        }
    }

    @Test
    fun parsesSubscriptionUserInfoHeader() {
        val header = "upload=1073741824; download=21474836480; total=107374182400; expire=1798761600"
        val map = SubscriptionFetcher.parseUserInfoHeader(header)
        assertEquals(1073741824L, map["upload"])
        assertEquals(21474836480L, map["download"])
        assertEquals(107374182400L, map["total"])
        assertEquals(1798761600L, map["expire"])
    }

    @Test
    fun preservesLeadingZeroAndScientificShortIdAndVariants() {
        val yaml = """
            proxies:
              - name: "TW-LeadingZero"
                type: vless
                server: tw.example.com
                port: 18569
                uuid: 11111111-2222-3333-4444-555555555555
                flow: xtls-rprx-vision-udp443
                tls: true
                servername: www.cloudflare.com
                client-fingerprint: random
                reality-opts:
                  public-key: pubkey123
                  short-id: 00123456
              - name: "TW-SciShortId"
                type: vless
                server: tw2.example.com
                port: 443
                uuid: 11111111-2222-3333-4444-555555555555
                tls: true
                reality_opts:
                  public_key: pubkey456
                  short_id: 1234e5
              - name: "TW-OddShortId"
                type: vless
                server: tw3.example.com
                port: 443
                uuid: 11111111-2222-3333-4444-555555555555
                skip_cert_verify: true
                tls: true
                network: ws
                ws-opts:
                  path: /ws?ed=2048
                  headers:
                    Host: cdn.example.com
        """.trimIndent()
        val res = ClashYamlParser.parse(yaml)
        assertEquals(3, res.nodes.size)
        assertTrue(res.nodes[0].singBoxOutboundJson.contains("\"short_id\":\"00123456\""))
        assertTrue(res.nodes[0].singBoxOutboundJson.contains("\"flow\":\"xtls-rprx-vision\""))
        assertTrue(res.nodes[0].singBoxOutboundJson.contains("\"fingerprint\":\"randomized\""))
        assertTrue(res.nodes[1].singBoxOutboundJson.contains("\"short_id\":\"1234e5\""))
        assertTrue(res.nodes[2].skipsTlsVerification())
        assertTrue(res.nodes[2].singBoxOutboundJson.contains("\"server_name\":\"cdn.example.com\""))
        assertTrue(res.nodes[2].singBoxOutboundJson.contains("\"max_early_data\":2048"))
    }
}
