package org.sentinel.app.core

import android.content.Context
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

/**
 * App lock: PIN, optional fingerprint, optional duress PIN.
 *
 * What it protects: someone holding the unlocked phone, or a phone picked up from a table.
 * What it does not: the data at rest is protected by the SQLCipher database whose key is
 * wrapped by the Android Keystore, with or without this lock. The lock is a gate in front
 * of the interface, not an extra layer of encryption.
 *
 * The PIN is never stored. The app keeps HMAC-SHA256(salt, purpose, PIN) computed with a
 * Keystore key that cannot leave the secure hardware, so a copy of the app's files is not
 * enough to test PINs offline: every guess has to run on this phone, through this lockout.
 *
 * The duress PIN unlocks normally and silently raises a duress alert to command.
 */
object Lock {
    private const val HMAC_ALIAS = "sentinel_lock_hmac_v1"
    private const val BIO_ALIAS = "sentinel_lock_bio_v1"
    const val PIN_LEN = 6
    private const val FREE_TRIES = 5
    private const val BASE_LOCKOUT_MS = 30_000L
    private const val MAX_LOCKOUT_MS = 15 * 60_000L
    val TIMEOUTS = listOf(0, 30, 60, 300)

    enum class Result { OK, DURESS, WRONG, LOCKED_OUT }

    val configured = mutableStateOf(false)
    val locked = mutableStateOf(false)
    val bioEnabled = mutableStateOf(false)
    val hasDuress = mutableStateOf(false)
    val timeoutSec = mutableIntStateOf(30)
    val failures = mutableIntStateOf(0)
    /** Lockout end, on the elapsedRealtime clock of the current boot. 0 when not locked out. */
    val lockedUntil = mutableLongStateOf(0L)

    private lateinit var app: Context
    private val prefs get() = app.getSharedPreferences("sentinel_lock", Context.MODE_PRIVATE)
    private var backgroundAt = 0L

    private fun ks(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private fun bootCount(): Int = Settings.Global.getInt(app.contentResolver, Settings.Global.BOOT_COUNT, -1)

    fun init(ctx: Context) {
        app = ctx.applicationContext
        val p = prefs
        configured.value = p.getString("unlock", null) != null
        hasDuress.value = p.getString("duress", null) != null
        bioEnabled.value = p.getBoolean("bio", false) && runCatching { ks().containsAlias(BIO_ALIAS) }.getOrDefault(false)
        timeoutSec.intValue = p.getInt("timeout", 30)
        failures.intValue = p.getInt("failures", 0)
        // A lockout survives restarts and reboots. elapsedRealtime cannot be moved by changing
        // the clock; after a reboot it restarts from zero, so the full lockout is applied again.
        val until = p.getLong("lockedUntil", 0L)
        lockedUntil.longValue = when {
            until == 0L -> 0L
            p.getInt("lockBoot", -2) == bootCount() -> until
            else -> SystemClock.elapsedRealtime() + lockoutFor(failures.intValue)
        }
        locked.value = configured.value
    }

    // ---- Lifecycle -------------------------------------------------------------------------
    fun onBackground() { backgroundAt = SystemClock.elapsedRealtime() }
    fun onForeground() {
        if (!configured.value || backgroundAt == 0L) return
        if (SystemClock.elapsedRealtime() - backgroundAt >= timeoutSec.intValue * 1000L) locked.value = true
        backgroundAt = 0L
    }
    fun lockNow() { if (configured.value) locked.value = true }

    // ---- PIN -------------------------------------------------------------------------------
    private fun hmacKey(): SecretKey {
        val s = ks()
        if (!s.containsAlias(HMAC_ALIAS)) {
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore").apply {
                init(KeyGenParameterSpec.Builder(HMAC_ALIAS, KeyProperties.PURPOSE_SIGN).build())
            }.generateKey()
        }
        return s.getKey(HMAC_ALIAS, null) as SecretKey
    }

    private fun tag(purpose: String, pin: String): ByteArray {
        val salt = B64.d(prefs.getString("salt", null) ?: error("no salt"))
        return Mac.getInstance("HmacSHA256").run { init(hmacKey()); update(salt); update("sentinel-lock-v1|$purpose|$pin".toByteArray()); doFinal() }
    }

    fun validPin(pin: String) = pin.length == PIN_LEN && pin.all { it.isDigit() }
    fun pinProblem(pin: String): String? = when {
        !validPin(pin) -> "The PIN must be $PIN_LEN digits."
        pin.toSet().size == 1 || "0123456789012".contains(pin) || "9876543210987".contains(pin) -> "Choose a PIN that is not a run or a repeated digit."
        else -> null
    }

    /** Sets the unlock PIN (and optionally a duress PIN). Returns an error text, or null on success. */
    fun setPins(unlock: String, duress: String?): String? {
        pinProblem(unlock)?.let { return it }
        if (duress != null && !validPin(duress)) return "The duress PIN must be $PIN_LEN digits."
        if (duress != null && duress == unlock) return "The duress PIN must be different from your PIN."
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        prefs.edit().putString("salt", B64.e(salt)).commit()
        val e = prefs.edit().putString("unlock", B64.e(tag("unlock", unlock)))
        if (duress != null) e.putString("duress", B64.e(tag("duress", duress))) else e.remove("duress")
        e.putInt("failures", 0).putLong("lockedUntil", 0L).commit()
        configured.value = true; hasDuress.value = duress != null; failures.intValue = 0; lockedUntil.longValue = 0L
        locked.value = false
        return null
    }

    fun disable() {
        prefs.edit().clear().commit()
        runCatching { ks().deleteEntry(BIO_ALIAS) }
        configured.value = false; hasDuress.value = false; bioEnabled.value = false; locked.value = false
        failures.intValue = 0; lockedUntil.longValue = 0L
    }

    fun setTimeout(sec: Int) { timeoutSec.intValue = sec; prefs.edit().putInt("timeout", sec).apply() }

    fun lockoutRemainingMs(): Long = (lockedUntil.longValue - SystemClock.elapsedRealtime()).coerceAtLeast(0L)

    private fun lockoutFor(fails: Int): Long =
        if (fails < FREE_TRIES) 0L else (BASE_LOCKOUT_MS shl (fails - FREE_TRIES).coerceAtMost(5)).coerceAtMost(MAX_LOCKOUT_MS)

    /** Checks a PIN. Also used to confirm the current PIN before changing settings (unlocks = false). */
    fun check(pin: String, unlocks: Boolean = true): Result {
        if (!configured.value) return Result.OK
        if (lockoutRemainingMs() > 0) return Result.LOCKED_OUT
        val p = prefs
        val got = runCatching { tag("unlock", pin) }.getOrNull()
        val unlockOk = got != null && MessageDigest.isEqual(got, B64.d(p.getString("unlock", "")!!))
        val duressSaved = p.getString("duress", null)
        val duressOk = !unlockOk && duressSaved != null && runCatching { MessageDigest.isEqual(tag("duress", pin), B64.d(duressSaved)) }.getOrDefault(false)
        if (unlockOk || duressOk) {
            failures.intValue = 0; lockedUntil.longValue = 0L
            p.edit().putInt("failures", 0).putLong("lockedUntil", 0L).apply()
            if (unlocks) locked.value = false
            return if (duressOk) Result.DURESS else Result.OK
        }
        val f = failures.intValue + 1
        failures.intValue = f
        val wait = lockoutFor(f)
        lockedUntil.longValue = if (wait > 0) SystemClock.elapsedRealtime() + wait else 0L
        p.edit().putInt("failures", f).putLong("lockedUntil", lockedUntil.longValue).putInt("lockBoot", bootCount()).apply()
        return Result.WRONG
    }

    // ---- Fingerprint -------------------------------------------------------------------------
    // Unlocking with a fingerprint requires the Keystore to release a key that only becomes
    // usable after a strong biometric match, and that is destroyed if a new fingerprint is
    // added to the phone. A changed fingerprint set therefore turns this off until the PIN
    // is used to turn it back on.
    fun enableBio(): Boolean {
        if (Build.VERSION.SDK_INT < 30) return false
        runCatching { ks().deleteEntry(BIO_ALIAS) }
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(BIO_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
                .build())
        }.generateKey()
        prefs.edit().putBoolean("bio", true).apply()
        bioEnabled.value = true
        return true
    }

    fun disableBio() {
        runCatching { ks().deleteEntry(BIO_ALIAS) }
        prefs.edit().putBoolean("bio", false).apply()
        bioEnabled.value = false
    }

    /** A cipher bound to the fingerprint key, or null if the key was invalidated (fingerprints changed). */
    fun bioCipher(): Cipher? = try {
        Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, ks().getKey(BIO_ALIAS, null) as SecretKey) }
    } catch (e: KeyPermanentlyInvalidatedException) {
        disableBio(); null
    } catch (e: Exception) {
        null
    }

    /** Called with the cipher the biometric prompt unlocked. Using it proves the match. */
    fun bioUnlock(c: Cipher?): Boolean {
        val ok = c != null && runCatching { c.doFinal(byteArrayOf(1)); true }.getOrDefault(false)
        if (ok) {
            locked.value = false
            failures.intValue = 0; lockedUntil.longValue = 0L
            prefs.edit().putInt("failures", 0).putLong("lockedUntil", 0L).apply()
        }
        return ok
    }

    /** Wipe: forget every lock secret. Called from the device wipe. */
    fun reset(ctx: Context) {
        if (!::app.isInitialized) app = ctx.applicationContext
        prefs.edit().clear().commit()
        for (a in listOf(HMAC_ALIAS, BIO_ALIAS)) runCatching { ks().deleteEntry(a) }
        configured.value = false; hasDuress.value = false; bioEnabled.value = false; locked.value = false
        failures.intValue = 0; lockedUntil.longValue = 0L
    }
}
