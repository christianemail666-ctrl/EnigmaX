package com.enigmax.core

import android.content.Context
import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey
import kotlin.math.abs

class EnxKeyStore(context: Context) {
    private val prefs = context.getSharedPreferences("enigmax_v2_store", Context.MODE_PRIVATE)

    fun ensureOwnIdentities(): OwnIdentities {
        var dhPub = prefs.getString("own_dh_pub", null)
        var dhPriv = prefs.getString("own_dh_priv", null)
        var signPub = prefs.getString("own_sign_pub", null)
        var signPriv = prefs.getString("own_sign_priv", null)

        if (dhPub == null || dhPriv == null) {
            val kp: KeyPair = EnxV2Codec.generateEcKeyPair()
            dhPub = EnxV2Codec.encodePublicKey(kp.public)
            dhPriv = EnxV2Codec.encodePrivateKey(kp.private)
            prefs.edit()
                .putString("own_dh_pub", dhPub)
                .putString("own_dh_priv", dhPriv)
                .apply()
        }

        if (signPub == null || signPriv == null) {
            val kp: KeyPair = EnxV2Codec.generateEcKeyPair()
            signPub = EnxV2Codec.encodePublicKey(kp.public)
            signPriv = EnxV2Codec.encodePrivateKey(kp.private)
            prefs.edit()
                .putString("own_sign_pub", signPub)
                .putString("own_sign_priv", signPriv)
                .apply()
        }

        return OwnIdentities(
            dhPublicKey = EnxV2Codec.decodePublicKey(dhPub),
            dhPrivateKey = EnxV2Codec.decodePrivateKey(dhPriv),
            signPublicKey = EnxV2Codec.decodePublicKey(signPub),
            signPrivateKey = EnxV2Codec.decodePrivateKey(signPriv),
            dhPublicB64 = dhPub,
            signPublicB64 = signPub
        )
    }

    fun savePeerKeys(peerId: String, dhPublicB64: String, signPublicB64: String) {
        val cleanId = peerId.trim()
        require(cleanId.isNotEmpty()) { "Chybi ID protistrany" }
        EnxV2Codec.decodePublicKey(dhPublicB64)
        EnxV2Codec.decodePublicKey(signPublicB64)
        prefs.edit()
            .putString("peer_${cleanId}_dh", dhPublicB64.trim())
            .putString("peer_${cleanId}_sign", signPublicB64.trim())
            .apply()
    }

    fun getPeerDhPublicKey(peerId: String): PublicKey {
        val b64 = prefs.getString("peer_${peerId.trim()}_dh", null)
            ?: error("Chybi ECDH verejny klic pro $peerId")
        return EnxV2Codec.decodePublicKey(b64)
    }

    fun getPeerSignPublicKey(peerId: String): PublicKey {
        val b64 = prefs.getString("peer_${peerId.trim()}_sign", null)
            ?: error("Chybi podpisovy verejny klic pro $peerId")
        return EnxV2Codec.decodePublicKey(b64)
    }

    fun nextOutgoingSeq(peerId: String): Long {
        val key = "out_seq_${peerId.trim()}"
        val next = prefs.getLong(key, 0L) + 1L
        prefs.edit().putLong(key, next).apply()
        return next
    }

    fun verifyAndCommitIncomingSeq(peerId: String, seq: Long, maxClockSkewMs: Long = 86_400_000L, ts: Long) {
        val now = System.currentTimeMillis()
        require(abs(now - ts) <= maxClockSkewMs) {
            "Casove razitko balicku je mimo povolene okno"
        }
        val key = "in_seq_${peerId.trim()}"
        val lastSeq = prefs.getLong(key, 0L)
        require(seq > lastSeq) {
            "Podezrely replay balicek: seq=$seq <= posledni prijate seq=$lastSeq"
        }
        prefs.edit().putLong(key, seq).apply()
    }

    data class OwnIdentities(
        val dhPublicKey: PublicKey,
        val dhPrivateKey: PrivateKey,
        val signPublicKey: PublicKey,
        val signPrivateKey: PrivateKey,
        val dhPublicB64: String,
        val signPublicB64: String
    )
}
