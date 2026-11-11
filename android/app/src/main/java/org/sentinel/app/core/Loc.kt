package org.sentinel.app.core

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.compose.runtime.mutableStateOf
import org.json.JSONArray
import org.json.JSONObject

/**
 * Position sharing. Nothing here runs unless the user started a share from the map
 * screen: the relay also refuses positions outside an active share. While sharing, a
 * permanent notification says so. There is no hidden collection and no system-level
 * mock location: demonstration mode feeds a synthetic route into this app only, and
 * every point it produces is flagged simulated.
 */
object Loc {
    val running = mutableStateOf(false)
    val demo = mutableStateOf(false)
    val last = mutableStateOf<Location?>(null)
    val queued = mutableStateOf(0)
    private val main = Handler(Looper.getMainLooper())
    private val queue = ArrayList<JSONObject>()
    private var listener: LocationListener? = null
    private var demoTick: Runnable? = null

    // Synthetic walk near the exercise area (offsets in degrees from its centre).
    private const val C_LAT = 46.2044
    private const val C_LON = 6.1432
    private val route = listOf(0.0034 to -0.0012, 0.0046 to 0.0004, 0.0058 to 0.0022, 0.0049 to 0.0041, 0.0031 to 0.0030, 0.0022 to 0.0008)

    fun hasPermission(ctx: Context) = ctx.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED ||
        ctx.checkSelfPermission(Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED

    @SuppressLint("MissingPermission")
    fun lastKnown(ctx: Context): Location? {
        last.value?.let { return it }
        if (!hasPermission(ctx)) return null
        val lm = ctx.getSystemService(Context.LOCATION_SERVICE) as LocationManager
        return lm.getProviders(true).mapNotNull { runCatching { lm.getLastKnownLocation(it) }.getOrNull() }.maxByOrNull { it.time }
    }

    @SuppressLint("MissingPermission")
    fun start(ctx: Context, intervalSec: Int, useDemo: Boolean) = main.post {
        stopInternal(ctx)
        demo.value = useDemo
        if (useDemo) {
            var seg = 0; var lat = C_LAT + route[0].first; var lon = C_LON + route[0].second
            val step = object : Runnable {
                override fun run() {
                    val (tLat, tLon) = route[(seg + 1) % route.size].let { C_LAT + it.first to C_LON + it.second }
                    val dLat = (tLat - lat) * 111_320; val dLon = (tLon - lon) * 111_320 * Math.cos(Math.toRadians(lat))
                    val dist = Math.hypot(dLat, dLon); val move = 1.6 * intervalSec
                    if (dist <= move) { lat = tLat; lon = tLon; seg = (seg + 1) % route.size } else { lat += (tLat - lat) * move / dist; lon += (tLon - lon) * move / dist }
                    val l = Location("sentinel-demo").apply { latitude = lat; longitude = lon; accuracy = 5f; speed = 1.6f; bearing = ((Math.toDegrees(Math.atan2(dLon, dLat)) + 360) % 360).toFloat(); time = System.currentTimeMillis() }
                    accept(ctx, l, true)
                    main.postDelayed(this, intervalSec * 1000L)
                }
            }
            demoTick = step; main.post(step)
        } else {
            if (!hasPermission(ctx)) return@post
            val lm = ctx.getSystemService(Context.LOCATION_SERVICE) as LocationManager
            val l = LocationListener { loc -> accept(ctx, loc, false) }
            listener = l
            val providers = if (Build.VERSION.SDK_INT >= 31 && lm.hasProvider(LocationManager.FUSED_PROVIDER)) listOf(LocationManager.FUSED_PROVIDER)
            else listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER).filter { runCatching { lm.isProviderEnabled(it) }.getOrDefault(false) }
            for (p in providers) runCatching { lm.requestLocationUpdates(p, intervalSec * 1000L, 0f, l, Looper.getMainLooper()) }
            lastKnown(ctx)?.let { if (System.currentTimeMillis() - it.time < 120_000) accept(ctx, it, false) }
        }
        running.value = true
        LinkService.start(ctx, sharing = true)
    }

    fun stop(ctx: Context) = main.post { stopInternal(ctx); if (Engine.enrolled.value) LinkService.start(ctx, sharing = false) }

    private fun stopInternal(ctx: Context) {
        listener?.let { runCatching { (ctx.getSystemService(Context.LOCATION_SERVICE) as LocationManager).removeUpdates(it) } }
        listener = null
        demoTick?.let { main.removeCallbacks(it) }
        demoTick = null
        running.value = false
        synchronized(queue) { queue.clear() }; queued.value = 0
    }

    private fun accept(ctx: Context, l: Location, sim: Boolean) {
        last.value = l
        val p = JSONObject().put("lat", l.latitude).put("lon", l.longitude).put("ts", System.currentTimeMillis()).put("sim", sim)
        if (l.hasAccuracy()) p.put("acc", l.accuracy.toDouble())
        if (l.hasSpeed()) p.put("spd", l.speed.toDouble().coerceIn(0.0, 999.0))
        if (l.hasBearing()) p.put("hdg", l.bearing.toDouble().coerceIn(0.0, 360.0))
        // Points wait here while the relay is unreachable and go out together on reconnect.
        synchronized(queue) { queue.add(p); while (queue.size > 400) queue.removeAt(0) }
        flush(ctx)
    }

    private fun flush(ctx: Context) {
        val batch = synchronized(queue) { JSONArray(queue.toList()) }
        if (batch.length() == 0) return
        Engine.postPoints(batch) { ok, shareGone ->
            if (ok) synchronized(queue) { repeat(minOf(batch.length(), queue.size)) { queue.removeAt(0) } }
            queued.value = synchronized(queue) { queue.size }
            if (shareGone) stop(ctx)
        }
    }
}
