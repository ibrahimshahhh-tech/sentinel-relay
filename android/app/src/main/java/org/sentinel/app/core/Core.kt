package org.sentinel.app.core

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import net.zetetic.database.sqlcipher.SQLiteDatabase
import org.signal.libsignal.protocol.IdentityKey
import org.signal.libsignal.protocol.IdentityKeyPair
import org.signal.libsignal.protocol.SignalProtocolAddress
import org.signal.libsignal.protocol.ecc.ECPublicKey
import org.signal.libsignal.protocol.groups.state.SenderKeyRecord
import org.signal.libsignal.protocol.state.IdentityKeyStore
import org.signal.libsignal.protocol.state.KyberPreKeyRecord
import org.signal.libsignal.protocol.state.PreKeyRecord
import org.signal.libsignal.protocol.state.SessionRecord
import org.signal.libsignal.protocol.state.SignedPreKeyRecord
import org.signal.libsignal.protocol.state.impl.InMemorySignalProtocolStore
import java.io.File
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object B64 {
    fun e(b: ByteArray): String = Base64.encodeToString(b, Base64.NO_WRAP)
    fun d(s: String): ByteArray = Base64.decode(s, Base64.DEFAULT)
}

fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)
fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

/** Signal-style padding: 0x80 then zeros to a 160-byte boundary, so length leaks only a size bucket. */
fun pad(plain: ByteArray): ByteArray {
    val len = ((plain.size + 1 + 159) / 160) * 160
    return plain.copyOf(len).also { it[plain.size] = 0x80.toByte() }
}

fun unpad(p: ByteArray): ByteArray {
    var i = p.size - 1
    while (i >= 0 && p[i] == 0.toByte()) i--
    require(i >= 0 && p[i] == 0x80.toByte()) { "bad padding" }
    return p.copyOf(i)
}

/**
 * Hardware-backed keys. The login key is an ECDSA P-256 key generated inside the Android
 * Keystore (StrongBox when the device has one, otherwise the TEE). It cannot be exported,
 * and it is created with an attestation challenge so the relay can verify where it lives.
 */
object Keys {
    private const val AUTH = "sentinel_auth_v1"
    private const val WRAP = "sentinel_db_wrap_v1"
    private fun ks(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun createAuthKey(challenge: ByteArray) {
        fun gen(strongBox: Boolean) {
            val b = KeyGenParameterSpec.Builder(AUTH, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge)
            if (strongBox && Build.VERSION.SDK_INT >= 28) b.setIsStrongBoxBacked(true)
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply { initialize(b.build()) }.generateKeyPair()
        }
        ks().deleteEntry(AUTH)
        try {
            if (Build.VERSION.SDK_INT >= 28) gen(true) else gen(false)
        } catch (e: Exception) {
            // No StrongBox (or it refused): fall back to the TEE-backed keystore.
            if (Build.VERSION.SDK_INT >= 28 && e is StrongBoxUnavailableException || true) gen(false)
        }
    }

    fun authPub(): ByteArray = ks().getCertificate(AUTH).publicKey.encoded
    fun attestation(): List<String> = (ks().getCertificateChain(AUTH) ?: emptyArray()).map { B64.e(it.encoded) }
    fun sign(msg: String): ByteArray = Signature.getInstance("SHA256withECDSA").run {
        initSign(ks().getKey(AUTH, null) as PrivateKey); update(msg.toByteArray()); sign()
    }

    /** "strongbox", "tee", "software" or "unknown": where the login key actually lives. */
    fun authKeyLevel(): String = try {
        val k = ks().getKey(AUTH, null) as PrivateKey
        val info = KeyFactory.getInstance(k.algorithm, "AndroidKeyStore").getKeySpec(k, KeyInfo::class.java)
        if (Build.VERSION.SDK_INT >= 31) when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "tee"
            KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
            else -> "unknown"
        } else @Suppress("DEPRECATION") if (info.isInsideSecureHardware) "tee" else "software"
    } catch (e: Exception) { "unknown" }

    /** Random 32-byte database passphrase, stored only as ciphertext under a Keystore AES key. */
    fun dbPassphrase(ctx: Context): ByteArray {
        val prefs = ctx.getSharedPreferences("sentinel_boot", Context.MODE_PRIVATE)
        val store = ks()
        if (!store.containsAlias(WRAP)) {
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
                init(KeyGenParameterSpec.Builder(WRAP, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build())
            }.generateKey()
        }
        val key = store.getKey(WRAP, null) as SecretKey
        val saved = prefs.getString("dbk", null)
        if (saved != null) {
            val raw = B64.d(saved)
            val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, raw, 0, 12)) }
            return c.doFinal(raw, 12, raw.size - 12)
        }
        val pass = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        prefs.edit().putString("dbk", B64.e(c.iv + c.doFinal(pass))).apply()
        return pass
    }

    /** Removes the encrypted database and its wrapped passphrase. */
    fun wipeDb(ctx: Context) {
        val f = ctx.getDatabasePath("sentinel.db")
        for (x in listOf("", "-wal", "-shm", "-journal")) File(f.path + x).delete()
        ctx.getSharedPreferences("sentinel_boot", Context.MODE_PRIVATE).edit().remove("dbk").apply()
    }

    fun wipe(ctx: Context) {
        val store = ks()
        for (a in listOf(AUTH, WRAP)) runCatching { store.deleteEntry(a) }
        ctx.getSharedPreferences("sentinel_boot", Context.MODE_PRIVATE).edit().clear().apply()
    }
}

data class Msg(val id: String, val conv: String, val sender: String, val body: String, val ts: Long, val mine: Boolean, val status: Int, val pri: String)

/** Local database, encrypted at rest with SQLCipher (AES-256). Holds keys, sessions and messages. */
class Db(ctx: Context) {
    private val file: File = ctx.getDatabasePath("sentinel.db")
    val db: SQLiteDatabase

    init {
        System.loadLibrary("sqlcipher")
        file.parentFile?.mkdirs()
        db = SQLiteDatabase.openOrCreateDatabase(file, Keys.dbPassphrase(ctx), null, null, null)
        db.execSQL("CREATE TABLE IF NOT EXISTS kv (kind TEXT NOT NULL, k TEXT NOT NULL, v BLOB NOT NULL, PRIMARY KEY (kind, k))")
        db.execSQL("CREATE TABLE IF NOT EXISTS msgs (id TEXT PRIMARY KEY, conv TEXT NOT NULL, sender TEXT NOT NULL, body TEXT NOT NULL, ts INTEGER NOT NULL, mine INTEGER NOT NULL, status INTEGER NOT NULL, pri TEXT NOT NULL, unread INTEGER NOT NULL DEFAULT 0)")
        db.execSQL("CREATE INDEX IF NOT EXISTS msgs_conv ON msgs(conv, ts)")
    }

    @Synchronized fun put(kind: String, k: String, v: ByteArray) = db.execSQL("INSERT OR REPLACE INTO kv (kind,k,v) VALUES (?,?,?)", arrayOf<Any>(kind, k, v))
    @Synchronized fun del(kind: String, k: String) = db.execSQL("DELETE FROM kv WHERE kind=? AND k=?", arrayOf<Any>(kind, k))
    @Synchronized fun get(kind: String, k: String): ByteArray? =
        db.rawQuery("SELECT v FROM kv WHERE kind=? AND k=?", arrayOf(kind, k)).use { if (it.moveToFirst()) it.getBlob(0) else null }
    @Synchronized fun all(kind: String): List<Pair<String, ByteArray>> =
        db.rawQuery("SELECT k, v FROM kv WHERE kind=?", arrayOf(kind)).use { c -> buildList { while (c.moveToNext()) add(c.getString(0) to c.getBlob(1)) } }
    fun putS(k: String, v: String) = put("meta", k, v.toByteArray())
    fun getS(k: String): String? = get("meta", k)?.let { String(it) }

    @Synchronized fun addMsg(m: Msg, unread: Boolean): Boolean {
        if (db.rawQuery("SELECT 1 FROM msgs WHERE id=?", arrayOf(m.id)).use { it.moveToFirst() }) return false
        db.execSQL("INSERT INTO msgs (id,conv,sender,body,ts,mine,status,pri,unread) VALUES (?,?,?,?,?,?,?,?,?)",
            arrayOf<Any>(m.id, m.conv, m.sender, m.body, m.ts, if (m.mine) 1 else 0, m.status, m.pri, if (unread) 1 else 0))
        return true
    }
    @Synchronized fun setStatus(id: String, status: Int) = db.execSQL("UPDATE msgs SET status=? WHERE id=? AND status<?", arrayOf<Any>(status, id, status))
    @Synchronized fun markRead(conv: String) = db.execSQL("UPDATE msgs SET unread=0 WHERE conv=?", arrayOf<Any>(conv))
    @Synchronized fun unread(conv: String): Int = db.rawQuery("SELECT COUNT(*) FROM msgs WHERE conv=? AND unread=1", arrayOf(conv)).use { it.moveToFirst(); it.getInt(0) }
    @Synchronized fun messages(conv: String): List<Msg> =
        db.rawQuery("SELECT id,conv,sender,body,ts,mine,status,pri FROM msgs WHERE conv=? ORDER BY ts ASC", arrayOf(conv)).use { c ->
            buildList { while (c.moveToNext()) add(Msg(c.getString(0), c.getString(1), c.getString(2), c.getString(3), c.getLong(4), c.getInt(5) == 1, c.getInt(6), c.getString(7))) }
        }
    @Synchronized fun last(conv: String): Msg? =
        db.rawQuery("SELECT id,conv,sender,body,ts,mine,status,pri FROM msgs WHERE conv=? ORDER BY ts DESC LIMIT 1", arrayOf(conv)).use { c ->
            if (c.moveToFirst()) Msg(c.getString(0), c.getString(1), c.getString(2), c.getString(3), c.getLong(4), c.getInt(5) == 1, c.getInt(6), c.getString(7)) else null
        }

    fun destroy() { runCatching { db.close() }; file.delete(); File(file.path + "-wal").delete(); File(file.path + "-shm").delete() }
}

/**
 * libsignal protocol store. The reference in-memory store does the bookkeeping; every
 * write is mirrored into the encrypted database and replayed from it on start.
 */
class Store(private val d: Db, ik: IdentityKeyPair, reg: Int) : InMemorySignalProtocolStore(ik, reg) {
    var onIdentityChanged: (String) -> Unit = {}

    init {
        for ((k, v) in d.all("ident")) super.saveIdentity(SignalProtocolAddress(k, 1), IdentityKey(v))
        for ((k, v) in d.all("sess")) super.storeSession(SignalProtocolAddress(k, 1), SessionRecord(v))
        for ((k, v) in d.all("pk")) super.storePreKey(k.toInt(), PreKeyRecord(v))
        for ((k, v) in d.all("spk")) super.storeSignedPreKey(k.toInt(), SignedPreKeyRecord(v))
        for ((k, v) in d.all("kpk")) super.storeKyberPreKey(k.toInt(), KyberPreKeyRecord(v))
        for ((k, v) in d.all("sk")) { val p = k.split("|"); super.storeSenderKey(SignalProtocolAddress(p[0], 1), UUID.fromString(p[1]), SenderKeyRecord(v)) }
    }

    override fun saveIdentity(address: SignalProtocolAddress, identityKey: IdentityKey): IdentityKeyStore.IdentityChange {
        val prev = d.get("ident", address.name)
        val r = super.saveIdentity(address, identityKey)
        d.put("ident", address.name, identityKey.serialize())
        if (prev != null && !prev.contentEquals(identityKey.serialize())) onIdentityChanged(address.name)
        return r
    }
    override fun storeSession(address: SignalProtocolAddress, record: SessionRecord) { super.storeSession(address, record); d.put("sess", address.name, record.serialize()) }
    override fun deleteSession(address: SignalProtocolAddress) { super.deleteSession(address); d.del("sess", address.name) }
    override fun storePreKey(preKeyId: Int, record: PreKeyRecord) { super.storePreKey(preKeyId, record); d.put("pk", preKeyId.toString(), record.serialize()) }
    override fun removePreKey(preKeyId: Int) { super.removePreKey(preKeyId); d.del("pk", preKeyId.toString()) }
    override fun storeSignedPreKey(signedPreKeyId: Int, record: SignedPreKeyRecord) { super.storeSignedPreKey(signedPreKeyId, record); d.put("spk", signedPreKeyId.toString(), record.serialize()) }
    override fun storeKyberPreKey(kyberPreKeyId: Int, record: KyberPreKeyRecord) { super.storeKyberPreKey(kyberPreKeyId, record); d.put("kpk", kyberPreKeyId.toString(), record.serialize()) }
    override fun markKyberPreKeyUsed(kyberPreKeyId: Int, signedPreKeyId: Int, baseKey: ECPublicKey) { super.markKyberPreKeyUsed(kyberPreKeyId, signedPreKeyId, baseKey) }
    override fun storeSenderKey(sender: SignalProtocolAddress, distributionId: UUID, record: SenderKeyRecord) {
        super.storeSenderKey(sender, distributionId, record); d.put("sk", "${sender.name}|$distributionId", record.serialize())
    }
}
