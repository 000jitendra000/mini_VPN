package com.tinyvpn.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import com.tinyvpn.R

class HostForegroundService : Service() {

    companion object {
        const val ACTION_START = "com.tinyvpn.app.ACTION_START_HOST"
        const val ACTION_STOP = "com.tinyvpn.app.ACTION_STOP_HOST"

        private const val CHANNEL_ID = "tinyvpn_host_channel"
        private const val NOTIF_ID = 1001
        private const val POLL_INTERVAL_MS = 250L

        fun start(context: Context) {
            val intent = Intent(context, HostForegroundService::class.java).apply {
                action = ACTION_START
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, HostForegroundService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }

    private val handler = Handler(Looper.getMainLooper())
    private var wakeLock: PowerManager.WakeLock? = null
    private var isPolling = false
    private var lastNotifSummary = ""

    private val pollRunnable = object : Runnable {
        override fun run() {
            if (!isPolling) return

            val batch = try {
                NativeBridge.pollEvents()
            } catch (t: Throwable) {
                HostStateHolder.appendClientLog("[ERROR] pollEvents failed: ${t.message}")
                ""
            }

            if (batch.isNotEmpty()) {
                for (line in batch.split('\n')) {
                    HostStateHolder.applyEventLine(line)
                }
                val snap = HostStateHolder.snapshot()
                updateNotificationIfNeeded(snap)
                if (!snap.running && (snap.status == "Idle" || snap.status == "Error")) {
                    stopHostingAndSelf(snap.status)
                    return
                }
            }

            if (isPolling) {
                handler.postDelayed(this, POLL_INTERVAL_MS)
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopHostingAndSelf("Idle")
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                startHosting()
                return START_NOT_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    private fun startHosting() {
        if (isPolling) return

        val notification = buildNotification("Starting Userspace NAT host...")
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIF_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIF_ID, notification)
        }

        acquireWakeLock()
        HostStateHolder.resetForStart()

        val started = try {
            NativeBridge.startHost()
        } catch (t: Throwable) {
            HostStateHolder.applyEventLine("ERROR|Failed to start native host: ${t.message}")
            false
        }

        if (!started) {
            HostStateHolder.applyEventLine("ERROR|NativeBridge.startHost() returned false")
            stopHostingAndSelf("Error")
            return
        }

        isPolling = true
        lastNotifSummary = ""
        handler.post(pollRunnable)
    }

    private fun stopHostingAndSelf(finalStatus: String?) {
        isPolling = false
        handler.removeCallbacks(pollRunnable)
        try {
            NativeBridge.stopHost()
        } catch (_: Throwable) {
            // Best-effort cleanup.
        }
        releaseWakeLock()
        HostStateHolder.markStopped(finalStatus)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        isPolling = false
        handler.removeCallbacks(pollRunnable)
        try {
            NativeBridge.stopHost()
        } catch (_: Throwable) {
            // Best-effort cleanup.
        }
        releaseWakeLock()
        super.onDestroy()
    }

    private fun acquireWakeLock() {
        if (wakeLock?.isHeld == true) return
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "TinyVPN::HostNatWakeLock").apply {
            setReferenceCounted(false)
            acquire(24 * 60 * 60 * 1000L)
        }
    }

    private fun releaseWakeLock() {
        try {
            if (wakeLock?.isHeld == true) {
                wakeLock?.release()
            }
        } catch (_: Throwable) {
            // Ignore already-released wake lock.
        }
        wakeLock = null
    }

    private fun updateNotificationIfNeeded(state: HostUiState) {
        val label = HostStateHolder.statusDisplay(state.status)
        val summary = if (state.status == "Connected") {
            "$label · TCP ${state.activeTcp} UDP ${state.activeUdp} · ↓${HostStateHolder.formatBytes(state.rxBytes)} ↑${HostStateHolder.formatBytes(state.txBytes)}"
        } else {
            label
        }
        if (summary == lastNotifSummary) return
        lastNotifSummary = summary
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID, buildNotification(summary))
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPi = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val stopIntent = Intent(this, HostForegroundService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPi = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_launcher_tinyvpn)
            .setContentTitle("TinyVPN Host Active")
            .setContentText(text)
            .setContentIntent(openPi)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .addAction(0, "Stop", stopPi)
            .build()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "TinyVPN Host Service",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Shows live status while hosting a Userspace NAT VPN session"
            }
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.createNotificationChannel(channel)
        }
    }
}
