package org.sentinel.app

import android.app.Application
import org.sentinel.app.core.Engine

class App : Application() {
    override fun onCreate() {
        super.onCreate()
        Engine.init(this)
    }
}
