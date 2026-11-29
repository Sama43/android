package com.claudeguard.vpn

import android.app.Application
import com.claudeguard.vpn.core.VpnGuardEngine

class ClaudeAppGuardApp : Application() {

    override fun onCreate() {
        super.onCreate()
        engine = VpnGuardEngine(applicationContext)
        engine.initialize()
    }

    companion object {
        lateinit var engine: VpnGuardEngine
            private set
    }
}
