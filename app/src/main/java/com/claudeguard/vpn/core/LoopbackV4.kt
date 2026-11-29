package com.claudeguard.vpn.core

import java.net.InetAddress

object LoopbackV4 {
    /** Explicit IPv4 127.0.0.1 — on Android, InetAddress.getLoopbackAddress() returns IPv6 ::1! */
    val ADDRESS: InetAddress = InetAddress.getByAddress("127.0.0.1", byteArrayOf(127, 0, 0, 1))
}
