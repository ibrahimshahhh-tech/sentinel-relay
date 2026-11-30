package org.sentinel.app.core

import android.annotation.SuppressLint
import android.app.KeyguardManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.os.Build
import android.os.Debug
import android.provider.Settings
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONArray
import org.json.JSONObject
import org.signal.libsignal.protocol.IdentityKey
import org.signal.libsignal.protocol.IdentityKeyPair
import org.signal.libsignal.protocol.SessionBuilder
import org.signal.libsignal.protocol.SessionCipher
import org.signal.libsignal.protocol.SignalProtocolAddress
import org.signal.libsignal.protocol.ecc.ECKeyPair
import org.signal.libsignal.protocol.ecc.ECPublicKey
import org.signal.libsignal.protocol.fingerprint.NumericFingerprintGenerator
import org.signal.libsignal.protocol.groups.GroupCipher
import org.signal.libsignal.protocol.groups.GroupSessionBuilder
import org.signal.libsignal.protocol.kem.KEMKeyPair
import org.signal.libsignal.protocol.kem.KEMKeyType
import org.signal.libsignal.protocol.kem.KEMPublicKey
import org.signal.libsignal.protocol.message.PreKeySignalMessage
import org.signal.libsignal.protocol.message.SenderKeyDistributionMessage
import org.signal.libsignal.protocol.message.SignalMessage
import org.signal.libsignal.protocol.state.KyberPreKeyRecord
import org.signal.libsignal.protocol.state.PreKeyBundle
import org.signal.libsignal.protocol.state.PreKeyRecord
import org.signal.libsignal.protocol.state.SignedPreKeyRecord
import org.signal.libsignal.protocol.util.KeyHelper
import java.io.ByteArrayInputStream
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

class ApiException(val code: String, val status: Int) : Exception(code)

/**
 * Messaging engine. One worker thread owns every ratchet operation and every network
 * call, so libsignal state is never advanced concurrently. Message bodies never go to
 * logcat: this file contains no logging of payloads, tokens or keys.
 */
object Engine {
    const val DEFAULT_RELAY_URL = "https://sentinel-relay-cww2.onrender.com"
    private const val LAST_RESORT_KYBER = 0xffffff
    private val JSON = "application/json".toMediaType()
    lateinit var app: Context
    private val io = Executors.newSingleThreadScheduledExecutor()

    val tick = mutableIntStateOf(0)
    val enrolled = mutableStateOf(false)
    val connected = mutableStateOf(false)
    val status = mutableStateOf("")
    val busy = mutableStateOf(false)
    val sos = mutableStateOf<JSONObject?>(null)
    val verdict = mutableStateOf<JSONObject?>(null)
    val me = mutableStateOf<JSONObject?>(null)
    val directory = mutableStateOf<List<JSONObject>>(emptyList())
    val groups = mutableStateOf<List<JSONObject>>(emptyList())
    val team = mutableStateOf<List<JSONObject>>(emptyList())
    val fences = mutableStateOf<List<JSONObject>>(emptyList())
    val pendingAddQuery = mutableStateOf<String?>(null)

    var db: Db? = null
    private var store: Store? = null
    private var http: OkHttpClient? = null
    private var ws: WebSocket? = null
    private var token: String? = null
    private var tokenExp = 0L
    private var wiped = false
    var openConv: String? = null

    private val prefs get() = app.getSharedPreferences("sentinel_cfg", Context.MODE_PRIVATE)
    val pid: String get() = prefs.getString("pid", "") ?: ""
    private val deviceId get() = prefs.getString("deviceId", "") ?: ""
    private val baseUrl get() = prefs.getString("baseUrl", "") ?: ""
    val tileUrl: String get() = "$baseUrl/tiles/{z}/{x}/{y}.png"

    /** HTTP client for map tiles: same pinned authority, session token attached per request. */
    fun tileClient(): OkHttpClient? = http?.newBuilder()?.addInterceptor { chain ->
        chain.proceed(chain.request().newBuilder().header("Authorization", "Bearer ${token ?: ""}").build())
    }?.build()
    private fun bump() { tick.intValue++ }
    private fun addr(p: String) = SignalProtocolAddress(p, 1)
    private val self get() = addr(pid)

    fun init(ctx: Context) {
        app = ctx.applicationContext
        if (prefs.getString("pid", null) != null) {
            enrolled.value = true
            io.execute { runCatching { open(); start() }.onFailure { status.value = "Could not open secure storage" } }
        }
    }

    // ---- Storage and transport -----------------------------------------------------------
    private fun open() {
        if (db != null) return
        val d = Db(app)
        db = d
        val ik = IdentityKeyPair(d.get("meta", "identity")!!)
        store = Store(d, ik, d.getS("reg")!!.toInt()).also { s ->
            s.onIdentityChanged = { p -> sys(p, "Security code changed. Verify this contact again before sharing sensitive information.") }
        }
        val ca = prefs.getString("caPem", "") ?: ""
        http = if (ca.isNotEmpty()) pinnedClient(ca) else systemClient()
    }

    /** Standard system-TLS OkHttp client for public HTTPS relays (generous timeout for free-tier cold starts). */
    private fun systemClient(): OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(60, TimeUnit.SECONDS)
        .readTimeout(75, TimeUnit.SECONDS)
        .writeTimeout(60, TimeUnit.SECONDS)
        .pingInterval(25, TimeUnit.SECONDS)
        .build()

    /** OkHttp client that trusts exactly one authority: the relay CA delivered at enrolment. */
    private fun pinnedClient(caPem: String): OkHttpClient {
        val ca = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(caPem.toByteArray()))
        val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null); setCertificateEntry("relay", ca) }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ks) }
        val tm = tmf.trustManagers.first { it is X509TrustManager } as X509TrustManager
        val ssl = SSLContext.getInstance("TLSv1.3").apply { init(null, arrayOf(tm), SecureRandom()) }
        return OkHttpClient.Builder().sslSocketFactory(ssl.socketFactory, tm)
            .connectTimeout(8, TimeUnit.SECONDS).readTimeout(30, TimeUnit.SECONDS).pingInterval(25, TimeUnit.SECONDS).build()
    }

    /**
     * Fetches the relay CA. The connection itself is not trusted: the certificate is
     * accepted only if its SHA-256 equals the value carried out of band in the enrolment
     * code issued by command. Nothing but the certificate is read over this client.
     */
    @SuppressLint("CustomX509TrustManager", "TrustAllX509TrustManager")
    private fun fetchCa(base: String, wantSha256: String): String {
        val open = object : X509TrustManager {
            override fun checkClientTrusted(c: Array<X509Certificate>, a: String) {}
            override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        val ssl = SSLContext.getInstance("TLS").apply { init(null, arrayOf(open), SecureRandom()) }
        val c = OkHttpClient.Builder().sslSocketFactory(ssl.socketFactory, open).hostnameVerifier { _, _ -> true }
            .connectTimeout(8, TimeUnit.SECONDS).build()
        val pem = c.newCall(Request.Builder().url("$base/ca.pem").build()).execute().use { it.body!!.string() }
        val der = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(pem.toByteArray())).encoded
        if (!sha256(der).hex().equals(wantSha256, ignoreCase = true)) throw ApiException("relay_certificate_mismatch", 0)
        return pem
    }

    private fun call(method: String, path: String, body: JSONObject? = null, auth: Boolean = true, client: OkHttpClient? = null, base: String? = null): JSONObject {
        if (auth) ensureToken()
        val rb = Request.Builder().url((base ?: baseUrl) + path)
        if (auth) rb.header("Authorization", "Bearer $token")
        rb.method(method, if (method == "GET") null else (body ?: JSONObject()).toString().toRequestBody(JSON))
        (client ?: http!!).newCall(rb.build()).execute().use { r: Response ->
            val text = r.body?.string() ?: ""
            val j = runCatching { JSONObject(text) }.getOrDefault(JSONObject())
            if (!r.isSuccessful) {
                val code = j.optString("error", "http_${r.code}")
                if (code == "device_revoked") wipe("This device was signed out by command.")
                throw ApiException(code, r.code)
            }
            return j
        }
    }

    private fun ensureToken() {
        if (token != null && tokenExp - System.currentTimeMillis() > 30_000) return
        val nonce = call("POST", "/v1/auth/challenge", JSONObject().put("deviceId", deviceId), auth = false).getString("nonce")
        val sig = Keys.sign("sentinel-auth-v1|$deviceId|$nonce")
        val r = call("POST", "/v1/auth/verify", JSONObject().put("deviceId", deviceId).put("nonce", nonce).put("sig", B64.e(sig)), auth = false)
        token = r.getString("token"); tokenExp = r.getLong("expiresAt")
    }

    // ---- Enrolment -----------------------------------------------------------------------
    fun enrol(link: String) {
        if (busy.value) return
        busy.value = true; status.value = "Contacting relay"
        io.execute {
            try {
                val u = Uri.parse(link.trim())
                val base = u.getQueryParameter("u") ?: throw ApiException("invalid_link", 0)
                val caSha = u.getQueryParameter("ca") ?: throw ApiException("invalid_link", 0)
                val tok = u.getQueryParameter("t") ?: throw ApiException("invalid_link", 0)
                if (!base.startsWith("https://")) throw ApiException("invalid_link", 0)
                val caPem = fetchCa(base, caSha)
                val client = pinnedClient(caPem)
                status.value = "Generating keys in secure hardware"
                val th = sha256(tok.toByteArray())
                Keys.createAuthKey(th)
                Keys.wipeDb(app)
                val d = Db(app)
                val ik = IdentityKeyPair.generate()
                val reg = KeyHelper.generateRegistrationId(false)
                d.put("meta", "identity", ik.serialize()); d.putS("reg", reg.toString())
                val s = Store(d, ik, reg)
                val spk = ECKeyPair.generate()
                val spkSig = ik.privateKey.calculateSignature(spk.publicKey.serialize())
                s.storeSignedPreKey(1, SignedPreKeyRecord(1, System.currentTimeMillis(), spk, spkSig))
                val identityB64 = B64.e(ik.publicKey.serialize())
                val body = JSONObject()
                    .put("token", tok).put("authPub", B64.e(Keys.authPub())).put("identityKey", identityB64).put("registrationId", reg)
                    .put("signedPreKey", JSONObject().put("id", 1).put("pub", B64.e(spk.publicKey.serialize())).put("sig", B64.e(spkSig)))
                    .put("lastResortKyber", genKyber(s, ik, 1, LAST_RESORT_KYBER).getJSONObject(0))
                    .put("preKeys", genPreKeys(s, d, 100)).put("kyberPreKeys", genKyber(s, ik, 50, null, d))
                    .put("pop", B64.e(Keys.sign("sentinel-enrol-v1|${th.hex()}|$identityB64")))
                    .put("attestation", JSONArray(Keys.attestation()))
                    .put("device", JSONObject().put("model", "${Build.MANUFACTURER} ${Build.MODEL}").put("os", "Android ${Build.VERSION.RELEASE}")
                        .put("sdk", Build.VERSION.SDK_INT).put("patch", Build.VERSION.SECURITY_PATCH).put("platform", "android"))
                status.value = "Enrolling with command"
                val r = call("POST", "/v1/enrol", body, auth = false, client = client, base = base)
                prefs.edit().putString("baseUrl", base).putString("caPem", caPem).putString("pid", r.getString("pid"))
                    .putString("deviceId", r.getString("deviceId")).putString("attestation", r.optString("attestation")).apply()
                db = d; store = s; http = client; wiped = false
                s.onIdentityChanged = { p -> sys(p, "Security code changed. Verify this contact again before sharing sensitive information.") }
                enrolled.value = true; status.value = ""
                start()
            } catch (e: Exception) {
                status.value = "Enrolment failed: " + ((e as? ApiException)?.code ?: e.javaClass.simpleName)
            } finally { busy.value = false }
        }
    }

    // ---- Public Self-Signup (WhatsApp-style) ---------------------------------------------
    fun signup(serverUrl: String, name: String, username: String) {
        if (busy.value) return
        val base = serverUrl.trim().trimEnd('/')
        val cleanName = name.trim()
        val cleanUser = username.trim().removePrefix("@").lowercase()
        if (!base.startsWith("https://")) {
            status.value = "Sign-up failed: server URL must start with https://"
            return
        }
        if (cleanName.isEmpty() || cleanName.length > 60) {
            status.value = "Sign-up failed: enter your display name"
            return
        }
        if (!Regex("^[a-z0-9_]{3,24}$").matches(cleanUser)) {
            status.value = "Sign-up failed: username must be 3–24 letters, numbers, or _"
            return
        }
        busy.value = true; status.value = "Generating keys in secure hardware"
        io.execute {
            try {
                val client = systemClient()
                val challenge = sha256(cleanUser.toByteArray())
                Keys.createAuthKey(challenge)
                Keys.wipeDb(app)
                val d = Db(app)
                val ik = IdentityKeyPair.generate()
                val reg = KeyHelper.generateRegistrationId(false)
                d.put("meta", "identity", ik.serialize()); d.putS("reg", reg.toString())
                val s = Store(d, ik, reg)
                val spk = ECKeyPair.generate()
                val spkSig = ik.privateKey.calculateSignature(spk.publicKey.serialize())
                s.storeSignedPreKey(1, SignedPreKeyRecord(1, System.currentTimeMillis(), spk, spkSig))
                val identityB64 = B64.e(ik.publicKey.serialize())
                val body = JSONObject()
                    .put("username", cleanUser).put("name", cleanName)
                    .put("authPub", B64.e(Keys.authPub())).put("identityKey", identityB64).put("registrationId", reg)
                    .put("signedPreKey", JSONObject().put("id", 1).put("pub", B64.e(spk.publicKey.serialize())).put("sig", B64.e(spkSig)))
                    .put("lastResortKyber", genKyber(s, ik, 1, LAST_RESORT_KYBER).getJSONObject(0))
                    .put("preKeys", genPreKeys(s, d, 100)).put("kyberPreKeys", genKyber(s, ik, 50, null, d))
                    .put("pop", B64.e(Keys.sign("sentinel-signup-v1|$cleanUser|$identityB64")))
                    .put("attestation", JSONArray(Keys.attestation()))
                    .put("device", JSONObject().put("model", "${Build.MANUFACTURER} ${Build.MODEL}").put("os", "Android ${Build.VERSION.RELEASE}")
                        .put("sdk", Build.VERSION.SDK_INT).put("patch", Build.VERSION.SECURITY_PATCH).put("platform", "android"))
                status.value = "Creating account on relay"
                val r = call("POST", "/v1/signup", body, auth = false, client = client, base = base)
                prefs.edit().putString("baseUrl", base).putString("caPem", "").putString("pid", r.getString("pid"))
                    .putString("deviceId", r.getString("deviceId")).putString("username", cleanUser).apply()
                db = d; store = s; http = client; wiped = false
                s.onIdentityChanged = { p -> sys(p, "Security code changed. Verify this contact again before sharing sensitive information.") }
                enrolled.value = true; status.value = ""
                start()
            } catch (e: Exception) {
                val msg = when ((e as? ApiException)?.code) {
                    "username_taken" -> "That @username is already taken"
                    "signup_disabled" -> "Open sign-up is disabled on this server"
                    else -> (e as? ApiException)?.code ?: e.javaClass.simpleName
                }
                status.value = "Sign-up failed: $msg"
            } finally { busy.value = false }
        }
    }

    fun lookupUser(query: String, onResult: (JSONObject?, String?) -> Unit) = io.execute {
        try {
            val r = call("GET", "/v1/users/lookup?q=${Uri.encode(query.trim())}")
            onResult(r, null)
        } catch (e: Exception) {
            val code = (e as? ApiException)?.code ?: e.javaClass.simpleName
            onResult(null, if (code == "user_not_found") "No user found" else code)
        }
    }

    fun respondContact(pid: String, action: String) = io.execute {
        runCatching {
            call("POST", "/v1/contacts/respond", JSONObject().put("pid", pid).put("action", action))
            refresh()
        }
    }

    fun createGroup(name: String, memberPids: List<String>, onResult: (String?, String?) -> Unit) = io.execute {
        try {
            val arr = JSONArray()
            memberPids.forEach { arr.put(it) }
            val r = call("POST", "/v1/groups", JSONObject().put("name", name.trim()).put("members", arr))
            refresh()
            onResult("g:" + r.getString("id"), null)
        } catch (e: Exception) {
            onResult(null, (e as? ApiException)?.code ?: e.javaClass.simpleName)
        }
    }

    private fun genPreKeys(s: Store, d: Db, n: Int): JSONArray {
        var next = d.getS("nextPk")?.toInt() ?: 1
        val out = JSONArray()
        repeat(n) {
            val kp = ECKeyPair.generate()
            s.storePreKey(next, PreKeyRecord(next, kp))
            out.put(JSONObject().put("id", next).put("pub", B64.e(kp.publicKey.serialize()))); next++
        }
        d.putS("nextPk", next.toString())
        return out
    }

    private fun genKyber(s: Store, ik: IdentityKeyPair, n: Int, fixedId: Int?, d: Db? = null): JSONArray {
        var next = d?.getS("nextKpk")?.toInt() ?: 1
        val out = JSONArray()
        repeat(n) {
            val id = fixedId ?: next++
            val kp = KEMKeyPair.generate(KEMKeyType.KYBER_1024)
            val sig = ik.privateKey.calculateSignature(kp.publicKey.serialize())
            s.storeKyberPreKey(id, KyberPreKeyRecord(id, System.currentTimeMillis(), kp, sig))
            out.put(JSONObject().put("id", id).put("pub", B64.e(kp.publicKey.serialize())).put("sig", B64.e(sig)))
        }
        if (fixedId == null) d?.putS("nextKpk", next.toString())
        return out
    }

    // ---- Session lifecycle -----------------------------------------------------------------
    private fun start() {
        if (prefs.getBoolean("duressPending", false)) sendDuress()
        try {
            refresh()
            reportPosture()
            connect()
            status.value = ""
        } catch (e: Exception) {
            if (!wiped) { status.value = "Offline. Messages will send when the relay is reachable."; retryLater() }
        }
    }
    private fun retryLater() { io.schedule({ if (!connected.value && !wiped && enrolled.value) start() }, 4, TimeUnit.SECONDS) }

    fun refresh() = runOn {
        val m = call("GET", "/v1/me")
        // An open duress alert is never shown on this phone: the person may be watched.
        // Command sees it; the screen shows no banner, no SOS state and no SOS share.
        duressOpen = m.optJSONObject("sos")?.optString("kind") == "duress"
        if (duressOpen) {
            m.remove("sos")
            if (m.optJSONObject("share")?.optString("reason") == "sos") m.remove("share")
        }
        me.value = m
        sos.value = m.optJSONObject("sos")
        directory.value = call("GET", "/v1/directory").getJSONArray("personnel").let { a -> List(a.length()) { a.getJSONObject(it) } }
        groups.value = call("GET", "/v1/groups").getJSONArray("groups").let { a -> List(a.length()) { a.getJSONObject(it) } }
        runCatching { loadTeamNow() }
        // A share that is still active at the relay (app restarted) resumes with its indicator.
        val share = m.optJSONObject("share")
        if (share != null && share.optString("reason") != "sos" && !Loc.running.value) Loc.start(app, share.optInt("interval_sec", 30), prefs.getBoolean("demoLoc", false))
        if (share == null && Loc.running.value) Loc.stop(app)
        bump()
    }
    private fun loadTeamNow() {
        val r = call("GET", "/v1/team/locations")
        team.value = r.getJSONArray("locations").let { a -> List(a.length()) { a.getJSONObject(it) } }
            .onEach { if (duressOpen && it.optString("pid") == pid) { it.put("sos", false); it.put("live", false) } }
        fences.value = r.getJSONArray("geofences").let { a -> List(a.length()) { a.getJSONObject(it) } }
    }
    fun loadTeam() = runOn { loadTeamNow() }

    fun startShare(durationSec: Int, intervalSec: Int, demo: Boolean) = io.execute {
        onWorker.set(true)
        try {
            call("POST", "/v1/location/share", JSONObject().put("durationSec", durationSec).put("intervalSec", intervalSec).put("reason", "manual"))
            prefs.edit().putBoolean("demoLoc", demo).apply()
            Loc.start(app, intervalSec, demo)
            refresh()
        } catch (e: Exception) { status.value = "Could not start sharing: " + ((e as? ApiException)?.code ?: "offline") }
    }
    fun stopShare() = io.execute { onWorker.set(true); Loc.stop(app); runCatching { call("POST", "/v1/location/stop") }; refresh() }

    fun postPoints(points: JSONArray, done: (ok: Boolean, shareGone: Boolean) -> Unit) = io.execute {
        onWorker.set(true)
        try { call("POST", "/v1/location/batch", JSONObject().put("points", points)); done(true, false) }
        catch (e: Exception) { done(false, (e as? ApiException)?.code == "no_active_share") }
    }
    private var onWorker = ThreadLocal<Boolean>()
    private fun runOn(f: () -> Unit) {
        if (onWorker.get() == true) f() else io.execute { onWorker.set(true); runCatching(f) }
    }

    private fun connect() {
        ensureToken()
        ws?.cancel()
        val req = Request.Builder().url(baseUrl.replaceFirst("https", "wss") + "/v1/stream").build()
        ws = http!!.newWebSocket(req, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) { webSocket.send(JSONObject().put("t", "auth").put("token", token).toString()) }
            override fun onMessage(webSocket: WebSocket, text: String) { io.execute { onWorker.set(true); runCatching { onFrame(JSONObject(text)) } } }
            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) { dropped(webSocket, code) }
            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) { webSocket.close(1000, null); dropped(webSocket, code) }
            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) { dropped(webSocket, 0) }
        })
    }
    private fun dropped(w: WebSocket, code: Int) = io.execute {
        if (w !== ws) return@execute
        connected.value = false
        if (code == 4003) { wipe("This device was signed out by command."); return@execute }
        if (code == 4001) token = null
        retryLater()
    }

    private fun onFrame(m: JSONObject) {
        when (m.optString("t")) {
            "ready" -> { connected.value = true; status.value = ""; flushOutbox() }
            "env" -> onEnvelope(m)
            "event" -> onEvent(m)
        }
    }

    private fun onEvent(m: JSONObject) {
        when (m.optString("kind")) {
            "revoked" -> wipe("This device was signed out by command.")
            "group_changed", "contact", "policy" -> refresh()
            "identity_reset" -> { store?.deleteSession(addr(m.getString("pid"))); clearGroupTargets(m.getString("pid")) }
            "prekeys_low" -> runCatching {
                val s = store!!; val d = db!!
                call("POST", "/v1/keys/replenish", JSONObject().put("preKeys", genPreKeys(s, d, 100)).put("kyberPreKeys", genKyber(s, s.identityKeyPair, 50, null, d)))
            }
            "announcement" -> { db?.addMsg(Msg(m.getString("id"), "sys:command", "Command", "[${m.optString("priority").uppercase()}] ${m.optString("title")}\n${m.optString("body")}", m.optLong("ts"), false, 2, m.optString("priority", "routine")), openConv != "sys:command"); bump(); Notify.incoming(app, m.optString("priority") == "flash") }
            "security_alert" -> { db?.addMsg(Msg(UUID.randomUUID().toString(), "sys:security", "Security", when (m.optString("alert")) {
                "new_network" -> "Sign-in from a new network address (${m.optString("ip")}). If this was not you, tell command."
                "failed_logins" -> "${m.optInt("count")} failed sign-in attempts were made against this device identity."
                else -> "Security notice: ${m.optString("alert")}" }, m.optLong("ts", System.currentTimeMillis()), false, 2, "priority"), openConv != "sys:security"); bump() }
            "sos" -> { val who = m.optString("callsign"); db?.addMsg(Msg("sos-${m.optString("id")}-${m.optString("status")}-${m.optInt("level")}", "sys:security", "Emergency",
                (if (m.optBoolean("simulated")) "[SIMULATED] " else "") + "$who: ${if (m.optString("sosKind") == "duress") "DURESS" else "SOS"} ${m.optString("status")}", System.currentTimeMillis(), false, 2, "flash"), true); bump(); if (m.optString("status") == "active") Notify.incoming(app, true, emergency = true) }
            "location" -> { val p = m.optString("pid"); val cur = team.value.firstOrNull { it.optString("pid") == p }
                if (cur == null) loadTeam() else { for (k in listOf("lat", "lon", "ts", "simulated", "sos", "hdg", "spd")) cur.put(k, m.opt(k)); cur.put("live", true); team.value = team.value.toList(); bump() } }
            "geofence" -> { db?.addMsg(Msg(UUID.randomUUID().toString(), "sys:security", "Geofence", (if (m.optBoolean("simulated")) "[SIMULATED] " else "") + "You ${m.optString("transition")} ${m.optString("name")}.", System.currentTimeMillis(), false, 2, "priority"), true); bump() }
            "sos_ack" -> { status.value = "Command acknowledged your SOS"; refresh() }
            "sos_resolved" -> { status.value = ""; refresh() }
        }
    }

    // ---- Receiving ---------------------------------------------------------------------------
    private fun onEnvelope(env: JSONObject) {
        val s = store ?: return
        val from = env.getString("from")
        val type = env.getInt("type")
        val group = if (env.isNull("group")) null else env.getString("group")
        val body = B64.d(env.getString("body"))
        val id = env.getString("id")
        val plain = try {
            when (type) {
                3 -> SessionCipher(s, addr(from), self).decrypt(PreKeySignalMessage(body))
                2 -> SessionCipher(s, addr(from), self).decrypt(SignalMessage(body))
                7 -> GroupCipher(s, addr(from)).decrypt(body)
                else -> throw IllegalArgumentException()
            }
        } catch (e: Exception) {
            // Replayed, corrupted or undecryptable ciphertext is dropped, never displayed.
            ack(id)
            if (type == 7 && group != null) runCatching { send1(from, payload("skreq").put("g", group), UUID.randomUUID().toString()) }
            return
        }
        ack(id)
        val p = runCatching { JSONObject(String(unpad(plain))) }.getOrNull() ?: return
        if (p.optInt("v") != 1) return
        if (type == 7 && p.optString("g") != group) return // group binding check
        when (p.optString("k")) {
            "skdm" -> GroupSessionBuilder(s).process(addr(from), SenderKeyDistributionMessage(B64.d(p.getString("skdm"))))
            "skreq" -> clearGroupTargets(from, p.optString("g"))
            "receipt" -> { val r = p.getJSONObject("rcpt"); val st = if (r.optString("type") == "read") 3 else 2
                val ids = r.getJSONArray("ids"); for (i in 0 until ids.length()) db?.setStatus(ids.getString(i), st); bump() }
            "text" -> {
                val conv = if (type == 7) "g:$group" else from
                if (db?.addMsg(Msg(p.getString("id"), conv, from, p.optString("body"), p.optLong("ts"), false, 2, p.optString("pri", "routine")), openConv != conv) == true) {
                    bump()
                    Notify.incoming(app, p.optString("pri") == "flash" || p.optString("pri") == "immediate")
                    runCatching { send1(from, payload("receipt").put("rcpt", JSONObject().put("ids", JSONArray().put(p.getString("id"))).put("type", if (openConv == conv && type != 7) "read" else "delivered")), UUID.randomUUID().toString()) }
                }
            }
        }
    }
    private fun ack(id: String) { ws?.send(JSONObject().put("t", "ack").put("ids", JSONArray().put(id)).toString()) }

    // ---- Sending -----------------------------------------------------------------------------
    private fun payload(kind: String, id: String = UUID.randomUUID().toString()) =
        JSONObject().put("v", 1).put("id", id).put("ts", System.currentTimeMillis()).put("k", kind)

    private fun ensureSession(p: String) {
        val s = store!!
        if (s.containsSession(addr(p))) return
        val b = call("GET", "/v1/keys/bundle/$p")
        val pk = b.optJSONObject("preKey")
        val spk = b.getJSONObject("signedPreKey"); val kpk = b.getJSONObject("kyberPreKey")
        val bundle = PreKeyBundle(
            b.getInt("registrationId"), 1, pk?.getInt("id") ?: -1, pk?.let { ECPublicKey(B64.d(it.getString("pub"))) },
            spk.getInt("id"), ECPublicKey(B64.d(spk.getString("pub"))), B64.d(spk.getString("sig")), IdentityKey(B64.d(b.getString("identityKey"))),
            kpk.getInt("id"), KEMPublicKey(B64.d(kpk.getString("pub"))), B64.d(kpk.getString("sig")),
        )
        SessionBuilder(s, addr(p), self).process(bundle)
    }

    private fun send1(to: String, p: JSONObject, envId: String) {
        ensureSession(to)
        val ct = SessionCipher(store!!, addr(to), self).encrypt(pad(p.toString().toByteArray()))
        call("POST", "/v1/messages", JSONObject().put("id", envId).put("to", to).put("type", ct.type).put("body", B64.e(ct.serialize())))
    }

    private fun clearGroupTargets(p: String, gid: String? = null) {
        val d = db ?: return
        for ((k, v) in d.all("gs")) {
            if (gid != null && k != gid) continue
            val j = JSONObject(String(v)); val to = j.getJSONArray("to"); val keep = JSONArray()
            for (i in 0 until to.length()) if (to.getString(i) != p) keep.put(to.getString(i))
            d.put("gs", k, j.put("to", keep).toString().toByteArray())
        }
    }

    private fun sendGroup(gid: String, p: JSONObject) {
        val s = store!!; val d = db!!
        val g = call("GET", "/v1/groups").getJSONArray("groups").let { a -> (0 until a.length()).map { a.getJSONObject(it) }.firstOrNull { it.getString("id") == gid } } ?: throw ApiException("not_a_member", 403)
        var gs = d.get("gs", gid)?.let { JSONObject(String(it)) }
        // Membership changed: start a fresh sender key so removed members cannot read on.
        if (gs == null || gs.getInt("epoch") != g.getInt("epoch")) gs = JSONObject().put("epoch", g.getInt("epoch")).put("dist", UUID.randomUUID().toString()).put("to", JSONArray())
        val dist = UUID.fromString(gs.getString("dist"))
        val to = gs.getJSONArray("to"); val have = (0 until to.length()).map { to.getString(it) }.toSet()
        val members = g.getJSONArray("members")
        var skdm: SenderKeyDistributionMessage? = null
        for (i in 0 until members.length()) {
            val mp = members.getJSONObject(i).getString("pid")
            if (mp == pid || mp in have) continue
            if (skdm == null) skdm = GroupSessionBuilder(s).create(self, dist)
            try {
                send1(mp, payload("skdm").put("g", gid).put("dist", dist.toString()).put("epoch", gs.getInt("epoch")).put("skdm", B64.e(skdm.serialize())), UUID.randomUUID().toString())
                to.put(mp)
            } catch (e: ApiException) { if (e.code != "recipient_has_no_device") throw e }
        }
        d.put("gs", gid, gs.toString().toByteArray())
        val ct = GroupCipher(s, self).encrypt(dist, pad(p.put("g", gid).toString().toByteArray()))
        call("POST", "/v1/messages", JSONObject().put("id", p.getString("id")).put("group", gid).put("type", 7).put("body", B64.e(ct.serialize())))
    }

    fun sendText(conv: String, text: String, pri: String) {
        val id = UUID.randomUUID().toString()
        val m = Msg(id, conv, pid, text, System.currentTimeMillis(), true, 0, pri)
        io.execute { onWorker.set(true); db?.addMsg(m, false); bump(); transmit(m) }
    }
    private fun transmit(m: Msg) {
        try {
            val p = payload("text", m.id).put("body", m.body).put("pri", m.pri)
            if (m.conv.startsWith("g:")) sendGroup(m.conv.substring(2), p) else send1(m.conv, p, m.id)
            db?.setStatus(m.id, 1)
        } catch (e: Exception) {
            // Stays queued (status 0) and is retried when the relay is reachable again.
            if (e is ApiException && e.status in 400..499 && e.status != 401 && e.status != 429) db?.db?.execSQL("UPDATE msgs SET status=-1 WHERE id=?", arrayOf<Any>(m.id))
        }
        bump()
    }
    private fun flushOutbox() {
        val d = db ?: return
        val pending = d.db.rawQuery("SELECT id,conv,sender,body,ts,mine,status,pri FROM msgs WHERE mine=1 AND status=0 ORDER BY ts ASC", arrayOf<String>()).use { c ->
            buildList { while (c.moveToNext()) add(Msg(c.getString(0), c.getString(1), c.getString(2), c.getString(3), c.getLong(4), true, 0, c.getString(7))) }
        }
        for (m in pending) transmit(m)
    }

    fun opened(conv: String?) {
        openConv = conv
        if (conv == null) return
        io.execute {
            onWorker.set(true)
            val d = db ?: return@execute
            if (!conv.startsWith("g:") && !conv.startsWith("sys:")) {
                val ids = d.db.rawQuery("SELECT id FROM msgs WHERE conv=? AND unread=1 AND mine=0", arrayOf(conv)).use { c -> buildList { while (c.moveToNext()) add(c.getString(0)) } }
                if (ids.isNotEmpty()) runCatching { send1(conv, payload("receipt").put("rcpt", JSONObject().put("ids", JSONArray(ids)).put("type", "read")), UUID.randomUUID().toString()) }
            }
            d.markRead(conv); bump()
        }
    }

    private fun sys(conv: String, text: String) { db?.addMsg(Msg(UUID.randomUUID().toString(), conv, "system", text, System.currentTimeMillis(), false, 2, "system"), false); bump() }

    /** 60-digit safety number, identical on both phones when no one is in the middle. */
    fun safetyNumber(peer: String): String? = runCatching {
        val theirs = store!!.getIdentity(addr(peer)) ?: return null
        NumericFingerprintGenerator(5200).createFor(2, pid.toByteArray(), store!!.identityKeyPair.publicKey, peer.toByteArray(), theirs).displayableFingerprint.displayText
    }.getOrNull()

    // ---- Simple actions ------------------------------------------------------------------------
    fun action(path: String, body: JSONObject = JSONObject(), then: () -> Unit = {}) = io.execute {
        onWorker.set(true)
        try { call("POST", path, body); refresh(); then() } catch (e: Exception) { status.value = "Action failed: " + ((e as? ApiException)?.code ?: "offline") }
    }
    fun raiseSos(kind: String) {
        val b = JSONObject().put("kind", kind)
        // Position is attached only if the user has already granted location access.
        Loc.lastKnown(app)?.let { b.put("lat", it.latitude).put("lon", it.longitude); if (Loc.demo.value) b.put("sim", true) }
        action("/v1/sos", b)
    }
    @Volatile private var duressOpen = false

    /**
     * Duress PIN entered. Sends the alert with no visible trace: no status line, no error,
     * no banner. If the relay cannot be reached it keeps trying every 10 seconds, also after
     * the app restarts, until the relay confirms it.
     */
    fun raiseDuress() {
        prefs.edit().putBoolean("duressPending", true).commit()
        sendDuress()
    }
    private fun sendDuress() {
        io.execute {
            onWorker.set(true)
            if (wiped || !prefs.getBoolean("duressPending", false)) return@execute
            val b = JSONObject().put("kind", "duress")
            Loc.lastKnown(app)?.let { b.put("lat", it.latitude).put("lon", it.longitude); if (Loc.demo.value) b.put("sim", true) }
            try {
                call("POST", "/v1/sos", b)
                prefs.edit().remove("duressPending").apply()
                runCatching { refresh() }
            } catch (e: Exception) {
                io.schedule({ sendDuress() }, 10, TimeUnit.SECONDS)
            }
        }
    }

    fun cancelSos() { val id = sos.value?.optString("id") ?: return; action("/v1/sos/$id/cancel") }

    // ---- Device posture ------------------------------------------------------------------------
    fun posture(): JSONObject {
        val km = app.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val rootPaths = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/data/adb/magisk", "/system/app/Superuser.apk", "/data/local/xbin/su")
        val rooted = rootPaths.any { runCatching { File(it).exists() }.getOrDefault(false) } || (Build.TAGS?.contains("test-keys") == true)
        val level = Keys.authKeyLevel()
        val adb = Settings.Global.getInt(app.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        val dev = Settings.Global.getInt(app.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        val emulator = Build.FINGERPRINT.contains("generic") || Build.HARDWARE.contains("ranchu") || Build.MODEL.contains("sdk_gphone")
        return JSONObject().put("rooted", rooted).put("debuggable", (app.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0)
            .put("debuggerAttached", Debug.isDebuggerConnected()).put("adbEnabled", adb).put("devOptions", dev).put("emulator", emulator)
            .put("deviceSecure", km.isDeviceSecure).put("hardwareBackedKeys", level != "software" && level != "unknown").put("strongBox", level == "strongbox")
            .put("keyLevel", level).put("appLock", Lock.configured.value).put("sdk", Build.VERSION.SDK_INT).put("patch", Build.VERSION.SECURITY_PATCH)
            .put("model", "${Build.MANUFACTURER} ${Build.MODEL}").put("appVersion", "0.1.0")
    }
    private fun reportPosture() { runCatching { verdict.value = call("POST", "/v1/device/posture", posture()).getJSONObject("verdict") } }
    val attestation: String get() = prefs.getString("attestation", "") ?: ""

    // ---- Sign out and wipe ---------------------------------------------------------------------
    fun signOut() = io.execute { onWorker.set(true); runCatching { call("POST", "/v1/device/self-revoke") }; wipe("") }

    private fun wipe(reason: String) {
        if (wiped) return
        wiped = true
        runCatching { ws?.cancel() }
        ws = null; token = null; connected.value = false
        Loc.stop(app)
        LinkService.stop(app)
        runCatching { db?.destroy() }
        db = null; store = null
        Keys.wipeDb(app); Keys.wipe(app); Lock.reset(app)
        prefs.edit().clear().apply()
        me.value = null; team.value = emptyList(); fences.value = emptyList(); directory.value = emptyList(); groups.value = emptyList(); sos.value = null; verdict.value = null
        enrolled.value = false; status.value = reason; bump()
    }
}
