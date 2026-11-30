package org.sentinel.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.fragment.app.FragmentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import org.sentinel.app.core.Engine
import org.sentinel.app.core.LinkService
import org.sentinel.app.core.Notify
import org.sentinel.app.ui.Root

class MainActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // Release builds keep the app out of screenshots, screen recordings and the
        // recent-apps preview. Debug builds allow capture so the demo can be projected.
        if (!BuildConfig.DEBUG) {
            window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
            if (Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(false)
        }
        handle(intent)
        setContent { Root() }
    }

    override fun onStart() {
        super.onStart()
        Notify.foreground = true
        Notify.clear(this)
        if (Engine.enrolled.value) {
            if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
            LinkService.start(this)
        }
    }

    override fun onStop() {
        super.onStop()
        Notify.foreground = false
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    private fun handle(i: Intent?) {
        val d = i?.data ?: return
        if (d.scheme == "sentinel" && d.host == "enrol" && !Engine.enrolled.value) Engine.enrol(d.toString())
        if (d.scheme == "sentinel" && d.host == "add" && Engine.enrolled.value) {
            val q = d.getQueryParameter("q") ?: d.getQueryParameter("u") ?: d.getQueryParameter("pid")
            if (!q.isNullOrBlank()) Engine.pendingAddQuery.value = q
        }
        intent = Intent(this, MainActivity::class.java)
    }
}
