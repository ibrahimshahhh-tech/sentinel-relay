package org.sentinel.app.ui

import android.Manifest
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import org.json.JSONArray
import org.json.JSONObject
import org.maplibre.android.MapLibre
import org.maplibre.android.camera.CameraPosition
import org.maplibre.android.camera.CameraUpdateFactory
import org.maplibre.android.geometry.LatLng
import org.maplibre.android.geometry.LatLngBounds
import org.maplibre.android.maps.MapLibreMap
import org.maplibre.android.maps.MapView
import org.maplibre.android.maps.Style
import org.maplibre.android.module.http.HttpRequestUtil
import org.maplibre.android.style.expressions.Expression
import org.maplibre.android.style.layers.FillLayer
import org.maplibre.android.style.layers.LineLayer
import org.maplibre.android.style.layers.PropertyFactory
import org.maplibre.android.style.layers.SymbolLayer
import org.maplibre.android.style.sources.GeoJsonSource
import org.sentinel.app.core.Engine
import org.sentinel.app.core.Loc
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private fun styleJson() = JSONObject()
    .put("version", 8)
    .put("sources", JSONObject().put("base", JSONObject().put("type", "raster").put("tiles", JSONArray().put(Engine.tileUrl)).put("tileSize", 256).put("maxzoom", 19)))
    .put("layers", JSONArray()
        .put(JSONObject().put("id", "bg").put("type", "background").put("paint", JSONObject().put("background-color", "#0B0D0F")))
        .put(JSONObject().put("id", "base").put("type", "raster").put("source", "base").put("paint", JSONObject()
            .put("raster-saturation", -1).put("raster-brightness-min", 1).put("raster-brightness-max", 0.12).put("raster-contrast", 0.25))))
    .toString()

/** Marker chip drawn as a bitmap: the raster map style has no glyph server, so text is painted here. */
private fun chip(label: String, color: Int, sim: Boolean, density: Float): Bitmap {
    val text = Paint(Paint.ANTI_ALIAS_FLAG).apply { this.color = 0xFFE9EBED.toInt(); textSize = 12f * density; typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD) }
    val tag = Paint(Paint.ANTI_ALIAS_FLAG).apply { this.color = 0xFFE0B25A.toInt(); textSize = 9.5f * density; typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD) }
    val dot = 12f * density; val pad = 7f * density; val h = 26f * density
    val w = pad + dot + pad * 0.8f + text.measureText(label) + (if (sim) pad * 0.8f + tag.measureText("SIM") else 0f) + pad
    val bmp = Bitmap.createBitmap(w.toInt() + 2, h.toInt() + 2, Bitmap.Config.ARGB_8888)
    val c = Canvas(bmp)
    val r = RectF(1f, 1f, w, h)
    c.drawRoundRect(r, h / 2, h / 2, Paint(Paint.ANTI_ALIAS_FLAG).apply { this.color = 0xF0131619.toInt() })
    c.drawRoundRect(r, h / 2, h / 2, Paint(Paint.ANTI_ALIAS_FLAG).apply { this.color = color; style = Paint.Style.STROKE; strokeWidth = 1.2f * density })
    c.drawCircle(pad + dot / 2, h / 2, dot / 2.4f, Paint(Paint.ANTI_ALIAS_FLAG).apply { this.color = color })
    val base = h / 2 - (text.descent() + text.ascent()) / 2
    c.drawText(label, pad + dot + pad * 0.8f, base, text)
    if (sim) c.drawText("SIM", pad + dot + pad * 1.6f + text.measureText(label), base, tag)
    return bmp
}

private fun ring(lat: Double, lon: Double, radiusM: Double): JSONArray {
    val out = JSONArray()
    for (i in 0..48) {
        val a = 2 * Math.PI * i / 48
        out.put(JSONArray().put(lon + radiusM * Math.sin(a) / (111_320.0 * Math.cos(Math.toRadians(lat)))).put(lat + radiusM * Math.cos(a) / 111_320.0))
    }
    return JSONArray().put(out)
}

private fun render(style: Style, team: List<JSONObject>, fences: List<JSONObject>, density: Float, known: MutableSet<String>) {
    val pts = JSONArray()
    for (p in team) {
        val self = p.optString("pid") == Engine.pid
        val sim = p.optBoolean("simulated"); val sos = p.optBoolean("sos"); val live = p.optBoolean("live")
        val color = if (sos) 0xFFE5484D.toInt() else if (!live) 0xFF8B949C.toInt() else if (self) 0xFFFFFFFF.toInt() else 0xFF8FD3A8.toInt()
        val label = (if (self) "YOU" else p.optString("callsign")) + (if (sos) "  SOS" else "") + (if (!live) "  last known" else "")
        val icon = "$label|$color|$sim"
        if (known.add(icon)) style.addImage(icon, chip(label, color, sim, density))
        pts.put(JSONObject().put("type", "Feature").put("properties", JSONObject().put("icon", icon))
            .put("geometry", JSONObject().put("type", "Point").put("coordinates", JSONArray().put(p.optDouble("lon")).put(p.optDouble("lat")))))
    }
    val polys = JSONArray()
    for (f in fences) polys.put(JSONObject().put("type", "Feature")
        .put("properties", JSONObject().put("c", when (f.optString("kind")) { "restricted" -> "#E5484D"; "checkpoint" -> "#E0B25A"; else -> "#8FD3A8" }))
        .put("geometry", JSONObject().put("type", "Polygon").put("coordinates", ring(f.optDouble("lat"), f.optDouble("lon"), f.optDouble("radius_m")))))
    style.getSourceAs<GeoJsonSource>("people")?.setGeoJson(JSONObject().put("type", "FeatureCollection").put("features", pts).toString())
    style.getSourceAs<GeoJsonSource>("fences")?.setGeoJson(JSONObject().put("type", "FeatureCollection").put("features", polys).toString())
}

@Composable
fun TeamMap() {
    val ctx = LocalContext.current
    val density = ctx.resources.displayMetrics.density
    val team by Engine.team
    val fences by Engine.fences
    val t = Engine.tick.intValue
    var style by remember { mutableStateOf<Style?>(null) }
    var map by remember { mutableStateOf<MapLibreMap?>(null) }
    val known = remember { mutableSetOf<String>() }
    var fitted by remember { mutableStateOf(false) }
    val mapView = remember {
        MapLibre.getInstance(ctx)
        // Tiles come from the relay over the pinned connection, never from a third party.
        Engine.tileClient()?.let { HttpRequestUtil.setOkHttpClient(it) }
        MapView(ctx).apply { onCreate(null) }
    }
    val owner = LocalLifecycleOwner.current
    DisposableEffect(owner) {
        val obs = LifecycleEventObserver { _, e ->
            when (e) {
                Lifecycle.Event.ON_START -> mapView.onStart(); Lifecycle.Event.ON_RESUME -> mapView.onResume()
                Lifecycle.Event.ON_PAUSE -> mapView.onPause(); Lifecycle.Event.ON_STOP -> mapView.onStop(); else -> {}
            }
        }
        owner.lifecycle.addObserver(obs)
        mapView.onStart(); mapView.onResume()
        onDispose { owner.lifecycle.removeObserver(obs); mapView.onPause(); mapView.onStop(); mapView.onDestroy() }
    }
    LaunchedEffect(Unit) {
        Engine.loadTeam()
        mapView.getMapAsync { m ->
            map = m
            m.uiSettings.isLogoEnabled = false; m.uiSettings.isAttributionEnabled = false; m.uiSettings.isRotateGesturesEnabled = false
            m.cameraPosition = CameraPosition.Builder().target(LatLng(46.2044, 6.1432)).zoom(13.2).build()
            m.setStyle(Style.Builder().fromJson(styleJson())) { s ->
                s.addSource(GeoJsonSource("fences")); s.addSource(GeoJsonSource("people"))
                s.addLayer(FillLayer("fence-fill", "fences").withProperties(PropertyFactory.fillColor(Expression.toColor(Expression.get("c"))), PropertyFactory.fillOpacity(0.13f)))
                s.addLayer(LineLayer("fence-line", "fences").withProperties(PropertyFactory.lineColor(Expression.toColor(Expression.get("c"))), PropertyFactory.lineWidth(1.4f), PropertyFactory.lineOpacity(0.8f)))
                s.addLayer(SymbolLayer("people", "people").withProperties(PropertyFactory.iconImage(Expression.get("icon")), PropertyFactory.iconAllowOverlap(true), PropertyFactory.iconIgnorePlacement(true)))
                known.clear(); style = s
            }
        }
    }
    LaunchedEffect(style, team, fences, t) {
        val s = style ?: return@LaunchedEffect
        render(s, team, fences, density, known)
        if (!fitted && team.isNotEmpty()) {
            fitted = true
            runCatching {
                if (team.size == 1) map?.animateCamera(CameraUpdateFactory.newLatLngZoom(LatLng(team[0].optDouble("lat"), team[0].optDouble("lon")), 14.5))
                else map?.animateCamera(CameraUpdateFactory.newLatLngBounds(LatLngBounds.Builder().apply { team.forEach { include(LatLng(it.optDouble("lat"), it.optDouble("lon"))) } }.build(), (70 * density).toInt(), (70 * density).toInt(), (70 * density).toInt(), (230 * density).toInt()))
            }
        }
    }
    Box(Modifier.fillMaxSize()) {
        AndroidView({ mapView }, Modifier.fillMaxSize())
        Text("© OpenStreetMap contributors", color = Dim, fontSize = 9.sp, modifier = Modifier.align(Alignment.TopEnd).padding(8.dp))
        Row(Modifier.align(Alignment.TopStart).padding(10.dp).clip(RoundedCornerShape(8.dp)).background(Surface1.copy(alpha = 0.92f)).border(1.dp, Line, RoundedCornerShape(8.dp)).padding(horizontal = 10.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("${team.count { it.optBoolean("live") }} live", color = Ink, fontSize = 12.sp, fontWeight = FontWeight.Medium)
            if (team.any { it.optBoolean("simulated") }) { Spacer(Modifier.width(8.dp)); Tag("SIM = simulated", Amber) }
        }
        ShareCard(Modifier.align(Alignment.BottomCenter).padding(12.dp))
    }
}

@Composable
private fun ShareCard(modifier: Modifier) {
    val ctx = LocalContext.current
    val me by Engine.me
    val running by Loc.running
    val demoOn by Loc.demo
    val queued by Loc.queued
    val share = me?.optJSONObject("share")
    val active = share != null
    var duration by remember { mutableIntStateOf(3600) }
    var demo by remember { mutableStateOf(false) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { r -> if (r.values.any { it }) Engine.startShare(duration, 10, false) }
    Column(modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Surface1.copy(alpha = 0.96f)).border(1.dp, if (active) Accent.copy(alpha = 0.5f) else Line, RoundedCornerShape(16.dp)).padding(16.dp)) {
        if (active) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(if (share!!.optString("reason") == "sos") "Sharing position: SOS active" else "Sharing position with command", color = Ink, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                if (demoOn && running) Tag("SIMULATED", Amber)
            }
            Spacer(Modifier.height(4.dp))
            Text("Visible to command and your unit until " + SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(share.optLong("expires_at"))) +
                (if (queued > 1) ". $queued points waiting for the relay." else ".") + (if (!running) " Position source is not running on this phone." else ""), color = Dim, fontSize = 13.sp, lineHeight = 18.sp)
            if (share.optString("reason") != "sos") { Spacer(Modifier.height(12.dp))
                OutlinedButton({ Engine.stopShare() }, Modifier.fillMaxWidth().height(46.dp), shape = RoundedCornerShape(10.dp)) { Text("Stop sharing", color = Ink) } }
        } else {
            Text("Position sharing is off", color = Ink, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.height(4.dp))
            Text("Your position leaves this phone only while you share, for the time you choose, and only to command and your unit.", color = Dim, fontSize = 13.sp, lineHeight = 18.sp)
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                listOf(900 to "15 min", 3600 to "1 hour", 14400 to "4 hours").forEach { (s, label) ->
                    Text(label, color = if (duration == s) Bg else Dim, fontSize = 13.sp, modifier = Modifier.clip(RoundedCornerShape(8.dp)).background(if (duration == s) Accent else Surface2).clickable { duration = s }.padding(horizontal = 12.dp, vertical = 7.dp))
                }
            }
            if (org.sentinel.app.BuildConfig.DEBUG) {
                Spacer(Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) { Text("Demonstration position", color = Ink, fontSize = 14.sp); Text("Replays a synthetic route, marked SIMULATED", color = Dim, fontSize = 12.sp) }
                    Switch(demo, { demo = it }, colors = SwitchDefaults.colors(checkedTrackColor = Amber, checkedThumbColor = Bg, uncheckedTrackColor = Surface2, uncheckedBorderColor = Line))
                }
            }
            Spacer(Modifier.height(10.dp))
            Button({
                if (org.sentinel.app.BuildConfig.DEBUG && demo) Engine.startShare(duration, 5, true)
                else if (Loc.hasPermission(ctx)) Engine.startShare(duration, 10, false)
                else ask.launch(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION))
            }, Modifier.fillMaxWidth().height(46.dp), shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = Bg)) { Text("Start sharing", fontWeight = FontWeight.SemiBold) }
        }
    }
}
