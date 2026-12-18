package com.securehttpscope.monitor

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.securehttpscope.MainActivity
import com.securehttpscope.R
import com.securehttpscope.core.PacketSink
import com.securehttpscope.core.PacketSource
import com.securehttpscope.core.SocketProtector
import com.securehttpscope.core.VpnEngine
import com.securehttpscope.data.Settings
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.runBlocking

/**
 * Visible, user-controlled VPN service that collects connection metadata.
 * It keeps the notification on screen the whole time it runs.
 */
class MonitorVpnService : VpnService() {
    private var tunnel: ParcelFileDescriptor? = null
    private var engine: VpnEngine? = null
    private var engineThread: Thread? = null
    private var sampler: ScheduledExecutorService? = null
    private lateinit var settings: Settings
    private var lastUpload = System.currentTimeMillis()

    override fun onCreate() {
        super.onCreate()
        settings = Settings(this)
        createChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Android requires startForeground() soon after startForegroundService().
        postNotification()
        when (intent?.action) {
            ACTION_START -> {                 // the user (or the app UI) asked explicitly
                settings.userStopped = false
                startProtection()
            }
            ACTION_PAUSE -> setPaused(true)
            ACTION_RESUME -> setPaused(false)
            ACTION_STOP -> {
                settings.userStopped = true   // manual control wins over auto-start
                stopProtection()
            }
            // null = Android restarted us; "android.net.VpnService" = Always-on VPN.
            // Neither is a user request, so the saved choices decide.
            else -> if (AutoStart.shouldStart(this, settings)) startProtection() else stopProtection()
        }
        return START_STICKY
    }

    private fun startProtection() {
        if (engine != null) return
        postNotification()
        if (!settings.consentAccepted || VpnService.prepare(this) != null) {
            MonitorState.setStatus(Protection.PERMISSION_NEEDED)
            stopSelf()
            return
        }
        MonitorState.setStatus(Protection.STARTING)

        val pfd = Builder()
            .setSession("SecureHTTPScope")
            .addAddress("10.8.0.2", 32)
            .addRoute("0.0.0.0", 0)            // IPv4 only; IPv6 bypasses the tunnel
            .setMtu(1500)
            .setBlocking(true)
            .apply { runCatching { addDisallowedApplication(packageName) } } // never watch ourselves
            .establish()

        if (pfd == null) {
            MonitorState.setStatus(Protection.PERMISSION_NEEDED)
            stopSelf()
            return
        }
        tunnel = pfd

        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val protector = object : SocketProtector {
            override fun protect(socket: Socket) = this@MonitorVpnService.protect(socket)
            override fun protect(socket: DatagramSocket) = this@MonitorVpnService.protect(socket)
        }
        val vpn = VpnEngine(
            source = PacketSource { buffer -> input.read(buffer) },
            sink = PacketSink { packet -> output.write(packet) },
            protector = protector,
            collector = MonitorState.collector,
        )
        engine = vpn
        engineThread = Thread({
            try { vpn.run() } catch (_: Exception) { }
            if (engine === vpn) onTunnelEnded()
        }, "securehttpscope-engine").also { it.start() }

        MonitorState.collector.paused = false
        MonitorState.setStatus(Protection.RUNNING)
        startSampler()
        postNotification()
    }

    private fun onTunnelEnded() {
        engine = null
        MonitorState.setStatus(Protection.STOPPED)
        stopSampler()
        // Another VPN or Android closed the tunnel. Try once more if the user allows it.
        if (AutoStart.shouldStart(this, settings)) {
            Thread.sleep(3_000)
            if (engine == null) AutoStart.start(this)
        } else {
            stopSelf()
        }
    }

    private fun setPaused(paused: Boolean) {
        if (engine == null) return
        MonitorState.collector.paused = paused
        MonitorState.setStatus(if (paused) Protection.PAUSED else Protection.RUNNING)
        postNotification()
    }

    private fun stopProtection() {
        val running = engine
        engine = null
        running?.stop()
        stopSampler()
        runCatching { tunnel?.close() }
        tunnel = null
        MonitorState.setStatus(Protection.STOPPED)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        // The user (or another VPN) revoked our permission. Do not fight it.
        engine?.stop(); engine = null
        MonitorState.setStatus(Protection.PERMISSION_NEEDED)
        stopSampler()
        stopSelf()
    }

    override fun onDestroy() {
        stopSampler()
        engine?.stop(); engine = null
        runCatching { tunnel?.close() }
        super.onDestroy()
    }

    // ------------------------------------------------------- sampling / schedule

    private fun startSampler() {
        stopSampler()
        sampler = Executors.newSingleThreadScheduledExecutor().also { pool ->
            pool.scheduleWithFixedDelay({
                MonitorState.sample()
                if (MonitorState.status.value == Protection.RUNNING) {
                    postNotification()
                    maybeAutoAnalyze()
                }
            }, 1, 1, TimeUnit.SECONDS)
        }
    }

    private fun stopSampler() { sampler?.shutdownNow(); sampler = null }

    /** Uploads only if the user turned scheduled analysis on and set a backend. */
    private fun maybeAutoAnalyze() {
        if (!settings.autoAnalyze || !settings.backendConfigured) return
        val due = lastUpload + settings.autoAnalyzeMinutes.coerceAtLeast(5) * 60_000L
        if (System.currentTimeMillis() < due) return
        lastUpload = System.currentTimeMillis()
        runBlocking { AnalysisRunner.run(applicationContext) }
    }

    // ------------------------------------------------------------ notification

    private fun createChannel() {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL, "Protection status", NotificationManager.IMPORTANCE_LOW)
                .apply { description = "Shown while SecureHTTPScope is monitoring connection metadata." },
        )
    }

    private fun action(label: String, action: String, code: Int) = NotificationCompat.Action(
        0, label,
        PendingIntent.getService(
            this, code, Intent(this, MonitorVpnService::class.java).setAction(action),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT),
    )

    private fun buildNotification(): Notification {
        val stats = MonitorState.stats.value
        val paused = MonitorState.status.value == Protection.PAUSED
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle(if (paused) "Monitoring paused" else "SecureHTTPScope is monitoring")
            .setContentText("${stats.flows} connections observed. Only metadata is collected.")
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(if (paused) action("Resume", ACTION_RESUME, 2) else action("Pause", ACTION_PAUSE, 1))
            .addAction(action("Stop", ACTION_STOP, 3))
            .build()
    }

    private fun postNotification() {
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    companion object {
        const val ACTION_START = "com.securehttpscope.START"
        const val ACTION_STOP = "com.securehttpscope.STOP"
        const val ACTION_PAUSE = "com.securehttpscope.PAUSE"
        const val ACTION_RESUME = "com.securehttpscope.RESUME"
        private const val CHANNEL = "protection"
        private const val NOTIFICATION_ID = 7
    }
}
