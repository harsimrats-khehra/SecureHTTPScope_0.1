package com.securehttpscope.monitor

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Brings protection back after a reboot or an app update, if the user allows it. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED ||
            intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            AutoStart.ensureRunning(context)
        }
    }
}
