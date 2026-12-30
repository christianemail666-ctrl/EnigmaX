package com.enigmax.core

import android.util.Base64
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

object EnigmaCrypto {
    private const val PBKDF2_ITERATIONS = 210_000
    private const val KEY_LENGTH_BITS = 256
    private const val GCM_TAG_BITS = 128

    private fun deriveKey(password: String, salt: ByteArray): SecretKeySpec {
        require(password.length >= 6) { "Heslo musí mít alespoň 6 znaků." }
        val spec = PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, KEY_LENGTH_BITS)
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        val keyBytes = factory.generateSecret(spec).encoded
        return SecretKeySpec(keyBytes, "AES")
    }

    fun encryptPacket(
        plaintext: String,
        senderId: String,
        recipientId: String,
        passphrase: String,
        ttlMinutes: Long = 0,
        role: String = "read_only"
    ): String {
        require(plaintext.isNotEmpty()) { "Zpráva nesmí být prázdná." }
        val rng = SecureRandom()
        val salt = ByteArray(16).also { rng.nextBytes(it) }
        val iv = ByteArray(12).also { rng.nextBytes(it) }
        val key = deriveKey(passphrase, salt)

        val nowSec = System.currentTimeMillis() / 1000
        val expSec = if (ttlMinutes > 0) nowSec + (ttlMinutes * 60) else 0L

        val header = JSONObject().apply {
            put("v", 1)
            put("from", senderId.trim())
            put("to", recipientId.trim())
            put("ts", nowSec)
            put("exp", expSec)
            put("role", role)
            put("salt", Base64.encodeToString(salt, Base64.NO_WRAP))
            put("iv", Base64.encodeToString(iv, Base64.NO_WRAP))
        }

        val aad = header.toString().toByteArray(StandardCharsets.UTF_8)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(aad)
        val ciphertext = cipher.doFinal(plaintext.toByteArray(StandardCharsets.UTF_8))

        val envelope = JSONObject().apply {
            put("h", Base64.encodeToString(aad, Base64.NO_WRAP))
            put("c", Base64.encodeToString(ciphertext, Base64.NO_WRAP))
        }

        val packed = Base64.encodeToString(envelope.toString().toByteArray(StandardCharsets.UTF_8), Base64.NO_WRAP)
        return "ENX1:$packed"
    }

    fun decryptPacket(
        packet: String,
        expectedRecipientId: String,
        passphrase: String
    ): Pair<String, JSONObject> {
        val trimmed = packet.trim()
        require(trimmed.startsWith("ENX1:")) { "Neplatný formát balíčku EnigmaX." }

        val envJson = JSONObject(String(Base64.decode(trimmed.removePrefix("ENX1:"), Base64.DEFAULT), StandardCharsets.UTF_8))
        val headerBytes = Base64.decode(envJson.getString("h"), Base64.DEFAULT)
        val ciphertext = Base64.decode(envJson.getString("c"), Base64.DEFAULT)
        val header = JSONObject(String(headerBytes, StandardCharsets.UTF_8))

        val target = header.optString("to", "")
        if (expectedRecipientId.isNotBlank() && target != expectedRecipientId.trim()) {
            throw SecurityException("Zpráva není určena pro toto ID příjemce ($target).")
        }

        val exp = header.optLong("exp", 0L)
        val nowSec = System.currentTimeMillis() / 1000
        if (exp > 0L && nowSec > exp) {
            throw SecurityException("Platnost balíčku vypršela.")
        }

        val salt = Base64.decode(header.getString("salt"), Base64.DEFAULT)
        val iv = Base64.decode(header.getString("iv"), Base64.DEFAULT)
        val key = deriveKey(passphrase, salt)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(headerBytes)
        val plaintextBytes = cipher.doFinal(ciphertext)

        return Pair(String(plaintextBytes, StandardCharsets.UTF_8), header)
    }
}
