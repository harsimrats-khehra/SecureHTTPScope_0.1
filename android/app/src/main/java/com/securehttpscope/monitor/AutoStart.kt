package com.securehttpscope.monitor

import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import com.securehttpscope.data.Settings

/**
 * Decides whether protection should start by itself. It never bypasses the
 * user: it needs accepted consent, auto-protect switched on, no manual Stop
 * since, and the one-time Android VPN approval already granted.
 */
object AutoStart {
    fun shouldStart(context: Context, settings: Settings = Settings(context)): Boolean =
        settings.consentAccepted && settings.autoProtect && !settings.userStopped &&
            VpnService.prepare(context) == null

    /** Starts the service when allowed. Returns true if a start was requested. */
    fun ensureRunning(context: Context): Boolean {
        if (MonitorState.status.value == Protection.RUNNING ||
            MonitorState.status.value == Protection.PAUSED ||
            MonitorState.status.value == Protection.STARTING) return false
        if (!shouldStart(context)) return false
        start(context)
        return true
    }

    fun start(context: Context) {
        ContextCompat.startForegroundService(
            context, Intent(context, MonitorVpnService::class.java).setAction(MonitorVpnService.ACTION_START))
    }

    fun send(context: Context, action: String) {
        ContextCompat.startForegroundService(
            context, Intent(context, MonitorVpnService::class.java).setAction(action))
    }
}
