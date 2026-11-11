package org.sentinel.app.core

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import org.sentinel.app.MainActivity
import org.sentinel.app.R

/**
 * Keeps the encrypted link to the relay alive while the app is in the background, with a
 * permanent, visible notification. Nothing runs hidden: the user can always see that
 * Sentinel is connected, and stop it by signing out.
 */
class LinkService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        Notify.channels(this)
        val n = Notification.Builder(this, Notify.LINK).setSmallIcon(R.drawable.ic_stat).setContentTitle("Sentinel is connected")
            .setContentText("Secure link to your organisation is active").setOngoing(true).setContentIntent(Notify.open(this)).build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING) else startForeground(1, n)
        return START_STICKY
    }

    companion object {
        fun start(ctx: Context) = runCatching { ctx.startForegroundService(Intent(ctx, LinkService::class.java)) }
        fun stop(ctx: Context) = runCatching { ctx.stopService(Intent(ctx, LinkService::class.java)) }
    }
}

/**
 * Notifications never contain message text, sender names or group names. The lock screen
 * and notification history therefore reveal only that something arrived.
 */
object Notify {
    const val LINK = "link"
    private const val MSG = "messages"
    private const val URGENT = "urgent"
    @Volatile var foreground = false

    fun channels(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(LINK, "Connection status", NotificationManager.IMPORTANCE_LOW))
        nm.createNotificationChannel(NotificationChannel(MSG, "Messages", NotificationManager.IMPORTANCE_DEFAULT).apply { lockscreenVisibility = Notification.VISIBILITY_PRIVATE })
        nm.createNotificationChannel(NotificationChannel(URGENT, "Priority and emergency", NotificationManager.IMPORTANCE_HIGH).apply { lockscreenVisibility = Notification.VISIBILITY_PRIVATE })
    }

    fun open(ctx: Context): PendingIntent =
        PendingIntent.getActivity(ctx, 0, Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

    fun incoming(ctx: Context, urgent: Boolean, emergency: Boolean = false) {
        if (foreground && !emergency) return
        if (Build.VERSION.SDK_INT >= 33 && ctx.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        channels(ctx)
        val title = if (emergency) "Emergency alert" else if (urgent) "Priority message" else "New secure message"
        val n = Notification.Builder(ctx, if (urgent || emergency) URGENT else MSG).setSmallIcon(R.drawable.ic_stat).setContentTitle(title)
            .setContentText("Open Sentinel to read").setAutoCancel(true).setContentIntent(open(ctx)).setVisibility(Notification.VISIBILITY_PRIVATE).build()
        ctx.getSystemService(NotificationManager::class.java).notify(if (emergency) 3 else 2, n)
    }

    fun clear(ctx: Context) = ctx.getSystemService(NotificationManager::class.java).cancel(2)
}
