package com.enigmax.core

import android.util.Base64
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object EnxV2Codec {
    private const val PREFIX = "ENX1:v2:"
    private const val EC_CURVE = "secp256r1"
    private const val GCM_TAG_BITS = 128

    data class Envelope(
        val from: String,
        val to: String,
        val seq: Long,
        val ts: Long,
        val ephemeralPublicKeyB64: String,
        val ivB64: String,
        val ciphertextB64: String,
        val signatureB64: String
    )

    fun generateEcKeyPair(): java.security.KeyPair {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec(EC_CURVE))
        return kpg.generateKeyPair()
    }

    fun encodePublicKey(key: PublicKey): String =
        Base64.encodeToString(key.encoded, Base64.NO_WRAP)

    fun decodePublicKey(b64: String): PublicKey {
        val spec = X509EncodedKeySpec(Base64.decode(b64, Base64.DEFAULT))
        return KeyFactory.getInstance("EC").generatePublic(spec)
    }

    fun encodePrivateKey(key: PrivateKey): String =
        Base64.encodeToString(key.encoded, Base64.NO_WRAP)

    fun decodePrivateKey(b64: String): PrivateKey {
        val spec = PKCS8EncodedKeySpec(Base64.decode(b64, Base64.DEFAULT))
        return KeyFactory.getInstance("EC").generatePrivate(spec)
    }

    fun encryptEnvelope(
        plaintext: String,
        from: String,
        to: String,
        seq: Long,
        ts: Long,
        recipientDhPublicKey: PublicKey,
        senderSigningPrivateKey: PrivateKey
    ): String {
        val ephPair = generateEcKeyPair()
        val sharedSecret = deriveSharedSecret(ephPair.private, recipientDhPublicKey)
        val aad = buildAad(from, to, seq, ts)
        val aesKey = hkdfSha256(
            ikm = sharedSecret,
            salt = aad,
            info = "EnigmaX-v2-AES-GCM".toByteArray(StandardCharsets.UTF_8),
            length = 32
        )

        val iv = ByteArray(12).also { java.security.SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(aad)
        val ct = cipher.doFinal(plaintext.toByteArray(StandardCharsets.UTF_8))

        val ephemeralPublicKeyB64 = encodePublicKey(ephPair.public)
        val ivB64 = Base64.encodeToString(iv, Base64.NO_WRAP)
        val ctB64 = Base64.encodeToString(ct, Base64.NO_WRAP)

        val sigPayload = buildSigningPayload(from, to, seq, ts, ephemeralPublicKeyB64, ivB64, ctB64)
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(senderSigningPrivateKey)
        signer.update(sigPayload)
        val sigB64 = Base64.encodeToString(signer.sign(), Base64.NO_WRAP)

        val json = JSONObject().apply {
            put("v", 2)
            put("from", from)
            put("to", to)
            put("seq", seq)
            put("ts", ts)
            put("epk", ephemeralPublicKeyB64)
            put("iv", ivB64)
            put("ct", ctB64)
            put("sig", sigB64)
        }
        return PREFIX + Base64.encodeToString(
            json.toString().toByteArray(StandardCharsets.UTF_8),
            Base64.NO_WRAP
        )
    }

    fun decryptEnvelope(
        packet: String,
        recipientDhPrivateKey: PrivateKey,
        senderSigningPublicKey: PublicKey
    ): Pair<Envelope, String> {
        require(packet.startsWith(PREFIX)) { "Neplatny prefix balicku (ocekavan $PREFIX)" }
        val rawJson = String(
            Base64.decode(packet.removePrefix(PREFIX), Base64.DEFAULT),
            StandardCharsets.UTF_8
        )
        val json = JSONObject(rawJson)
        require(json.optInt("v", -1) == 2) { "Nepodporovana verze balicku" }

        val env = Envelope(
            from = json.getString("from"),
            to = json.getString("to"),
            seq = json.getLong("seq"),
            ts = json.getLong("ts"),
            ephemeralPublicKeyB64 = json.getString("epk"),
            ivB64 = json.getString("iv"),
            ciphertextB64 = json.getString("ct"),
            signatureB64 = json.getString("sig")
        )

        val sigPayload = buildSigningPayload(
            env.from, env.to, env.seq, env.ts,
            env.ephemeralPublicKeyB64, env.ivB64, env.ciphertextB64
        )
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(senderSigningPublicKey)
        verifier.update(sigPayload)
        require(verifier.verify(Base64.decode(env.signatureB64, Base64.DEFAULT))) {
            "Selhalo overeni podpisu odesilatele"
        }

        val ephPub = decodePublicKey(env.ephemeralPublicKeyB64)
        val sharedSecret = deriveSharedSecret(recipientDhPrivateKey, ephPub)
        val aad = buildAad(env.from, env.to, env.seq, env.ts)
        val aesKey = hkdfSha256(
            ikm = sharedSecret,
            salt = aad,
            info = "EnigmaX-v2-AES-GCM".toByteArray(StandardCharsets.UTF_8),
            length = 32
        )

        val iv = Base64.decode(env.ivB64, Base64.DEFAULT)
        val ct = Base64.decode(env.ciphertextB64, Base64.DEFAULT)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(aad)
        val plain = cipher.doFinal(ct)

        return env to String(plain, StandardCharsets.UTF_8)
    }

    fun fingerprint(publicKey: PublicKey): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(publicKey.encoded)
        return digest.take(8).joinToString(":") { "%02X".format(it) }
    }

    private fun deriveSharedSecret(privateKey: PrivateKey, publicKey: PublicKey): ByteArray {
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(privateKey)
        ka.doPhase(publicKey, true)
        return ka.generateSecret()
    }

    private fun buildAad(from: String, to: String, seq: Long, ts: Long): ByteArray =
        "ENX1|v2|from=$from|to=$to|seq=$seq|ts=$ts".toByteArray(StandardCharsets.UTF_8)

    private fun buildSigningPayload(
        from: String,
        to: String,
        seq: Long,
        ts: Long,
        ephemeralPublicKeyB64: String,
        ivB64: String,
        ctB64: String
    ): ByteArray =
        "${buildAad(from, to, seq, ts).toString(StandardCharsets.UTF_8)}|$ephemeralPublicKeyB64|$ivB64|$ctB64"
            .toByteArray(StandardCharsets.UTF_8)

    private fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val mac = javax.crypto.Mac.getInstance("HmacSHA256")
        val actualSalt = if (salt.isEmpty()) ByteArray(32) else salt
        mac.init(SecretKeySpec(actualSalt, "HmacSHA256"))
        val prk = mac.doFinal(ikm)

        val okm = ByteArray(length)
        var t = ByteArray(0)
        var pos = 0
        var counter = 1
        while (pos < length) {
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(t)
            mac.update(info)
            mac.update(counter.toByte())
            t = mac.doFinal()
            val copyLen = minOf(t.size, length - pos)
            System.arraycopy(t, 0, okm, pos, copyLen)
            pos += copyLen
            counter++
        }
        return okm
    }
}
