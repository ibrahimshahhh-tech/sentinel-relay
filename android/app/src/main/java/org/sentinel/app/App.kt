package org.sentinel.app

import android.app.Application
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import org.sentinel.app.core.Engine
import org.sentinel.app.core.Lock

class App : Application() {
    override fun onCreate() {
        super.onCreate()
        Lock.init(this)
        Engine.init(this)
        // Process-level, so the fingerprint dialog or a permission prompt does not count as leaving.
        ProcessLifecycleOwner.get().lifecycle.addObserver(object : DefaultLifecycleObserver {
            override fun onStart(owner: LifecycleOwner) = Lock.onForeground()
            override fun onStop(owner: LifecycleOwner) = Lock.onBackground()
        })
    }
}
