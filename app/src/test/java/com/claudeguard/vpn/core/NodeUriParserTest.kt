package com.claudeguard.vpn.core

import com.claudeguard.vpn.model.ProxyProtocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class NodeUriParserTest {

    @Test
    fun parsesVlessRealityUri() {
        val uri = "vless://11111111-2222-3333-4444-555555555555@us.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=abc123pubkey&sid=01ab&type=tcp#US-Reality"
        val node = NodeUriParser.parseSingleUri(uri)
        assertEquals(ProxyProtocol.VLESS, node.protocol)
        assertEquals("US-Reality", node.name)
        assertEquals("us.example.com", node.server)
        assertEquals(443, node.port)
        val cfg = SingBoxConfigGenerator.generate(node, 10808)
        assertTrue(cfg.contains("\"type\": \"vless\""))
        assertTrue(cfg.contains("\"public_key\": \"abc123pubkey\""))
        assertTrue(cfg.contains("\"flow\": \"xtls-rprx-vision\""))
        assertTrue(!cfg.contains("\"type\": \"direct\""))
    }

    @Test
    fun parsesVmessBase64Uri() {
        val vmessJson = """{"v":"2","ps":"JP-VMess","add":"jp.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","type":"none","host":"jp.example.com","path":"/ws","tls":"tls","sni":"jp.example.com"}"""
        val encoded = Base64.getEncoder().encodeToString(vmessJson.toByteArray())
        val node = NodeUriParser.parseSingleUri("vmess://$encoded")
        assertEquals(ProxyProtocol.VMESS, node.protocol)
        assertEquals("JP-VMess", node.name)
        assertEquals("jp.example.com", node.server)
        assertEquals(443, node.port)
        val cfg = SingBoxConfigGenerator.generate(node, 10808)
        assertTrue(cfg.contains("\"type\": \"vmess\""))
        assertTrue(cfg.contains("\"type\": \"ws\""))
    }

    @Test
    fun parsesTrojanAndShadowsocksAndHy2() {
        val trojan = NodeUriParser.parseSingleUri("trojan://secretpass@sg.example.com:443?security=tls&sni=sg.example.com&type=tcp#SG-Trojan")
        assertEquals(ProxyProtocol.TROJAN, trojan.protocol)
        assertEquals("SG-Trojan", trojan.name)

        val ssAuth = Base64.getUrlEncoder().withoutPadding().encodeToString("aes-256-gcm:mypassword".toByteArray())
        val ss = NodeUriParser.parseSingleUri("ss://$ssAuth@uk.example.com:8388#UK-SS")
        assertEquals(ProxyProtocol.SHADOWSOCKS, ss.protocol)
        assertEquals("UK-SS", ss.name)
        assertEquals(8388, ss.port)

        val hy2 = NodeUriParser.parseSingleUri("hy2://pass123@us2.example.com:443?sni=us2.example.com&insecure=0#US-Hy2")
        assertEquals(ProxyProtocol.HYSTERIA2, hy2.protocol)
        assertEquals("US-Hy2", hy2.name)
    }

    @Test
    fun parsesBatchBase64Subscription() {
        val plain = "socks5://user:pass@1.2.3.4:1080#Node1\nhttp://5.6.7.8:8080#Node2"
        val b64 = Base64.getEncoder().encodeToString(plain.toByteArray())
        val res = NodeUriParser.parseInput(b64)
        assertEquals(2, res.nodes.size)
        assertEquals("Node1", res.nodes[0].name)
        assertEquals("Node2", res.nodes[1].name)
    }

    @Test
    fun parsesUnescapedSpacesEmojiAndCaseInsensitiveParams() {
        val uri = "vless://11111111-2222-3333-4444-555555555555@cfgj25.example.lol:18569?Security=REALITY&SNI=www.apple.com&FP=random&PBK=pubabc&SID=1ab&Flow=xtls-rprx-vision-udp443#🇹🇼 台湾-01 ISP 家宽"
        val node = NodeUriParser.parseSingleUri(uri)
        assertEquals("🇹🇼 台湾-01 ISP 家宽", node.name)
        assertTrue(node.singBoxOutboundJson.contains("\"short_id\":\"01ab\""))
        assertTrue(node.singBoxOutboundJson.contains("\"flow\":\"xtls-rprx-vision\""))
        assertTrue(node.singBoxOutboundJson.contains("\"fingerprint\":\"randomized\""))
    }

    @Test
    fun parsesAnytlsUriAndRawSingBoxJson() {
        val uri = "anytls://p%40ss:word+1@anytls.example.com:8443?sni=cdn.example.com&insecure=1&fp=chrome&alpn=h2,http/1.1&idle_session_check_interval=30&idle_session_timeout=60s&min_idle_session=3#🇺🇸 AnyTLS-家宽"
        val node = NodeUriParser.parseSingleUri(uri)
        assertEquals(ProxyProtocol.ANYTLS, node.protocol)
        assertEquals("🇺🇸 AnyTLS-家宽", node.name)
        assertEquals("anytls.example.com", node.server)
        assertEquals(8443, node.port)
        assertTrue(node.skipsTlsVerification())
        val cfg = SingBoxConfigGenerator.generate(node, 10808)
        assertTrue(cfg.contains("\"type\": \"anytls\""))
        assertTrue(cfg.contains("\"password\": \"p@ss:word+1\""))
        assertTrue(cfg.contains("\"server_name\": \"cdn.example.com\""))
        assertTrue(cfg.contains("\"idle_session_check_interval\": \"30s\""))
        assertTrue(cfg.contains("\"idle_session_timeout\": \"60s\""))
        assertTrue(cfg.contains("\"min_idle_session\": 3"))
        assertTrue(cfg.contains("\"fingerprint\": \"chrome\""))
        assertTrue(cfg.contains("\"ip_version\": 6"))
        assertTrue(cfg.contains("\"action\": \"resolve\""))
        assertTrue(cfg.contains("\"strategy\": \"ipv4_only\""))
        assertTrue(cfg.contains("\"AAAA\""))
        assertTrue(!cfg.contains("\"type\": \"direct\""))

        val rawJson = """{"type":"anytls","tag":"JP-AnyTLS","server":"jp.anytls.example","server_port":443,"password":"secret","tls":{"enabled":true,"server_name":"jp.anytls.example"}}"""
        val jsonRes = NodeUriParser.parseInput(rawJson)
        assertEquals(1, jsonRes.nodes.size)
        assertEquals(ProxyProtocol.ANYTLS, jsonRes.nodes[0].protocol)
        assertEquals("JP-AnyTLS", jsonRes.nodes[0].name)
    }
}
