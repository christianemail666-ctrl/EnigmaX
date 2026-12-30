package com.enigmax.core

import android.content.Context
import org.json.JSONObject

class EnxBridge(context: Context) {
    private val store = EnxKeyStore(context)

    fun exportMyBundle(myId: String): String {
        val own = store.ensureOwnIdentities()
        return JSONObject().apply {
            put("id", myId.trim())
            put("dhPub", own.dhPublicB64)
            put("signPub", own.signPublicB64)
            put("dhFp", EnxV2Codec.fingerprint(own.dhPublicKey))
            put("signFp", EnxV2Codec.fingerprint(own.signPublicKey))
        }.toString()
    }

    fun importPeerBundle(bundleJson: String): String {
        val json = JSONObject(bundleJson.trim())
        val peerId = json.getString("id")
        val dhPub = json.getString("dhPub")
        val signPub = json.getString("signPub")
        store.savePeerKeys(peerId, dhPub, signPub)
        val fp = EnxV2Codec.fingerprint(EnxV2Codec.decodePublicKey(signPub))
        return "Ulozeno: $peerId (SIGN FP: $fp)"
    }

    fun encryptForPeer(fromId: String, toPeerId: String, plaintext: String): String {
        val own = store.ensureOwnIdentities()
        val peerDhPub = store.getPeerDhPublicKey(toPeerId)
        val seq = store.nextOutgoingSeq(toPeerId)
        val ts = System.currentTimeMillis()
        return EnxV2Codec.encryptEnvelope(
            plaintext = plaintext,
            from = fromId.trim(),
            to = toPeerId.trim(),
            seq = seq,
            ts = ts,
            recipientDhPublicKey = peerDhPub,
            senderSigningPrivateKey = own.signPrivateKey
        )
    }

    fun decryptFromPeer(expectedMyId: String, packet: String): String {
        val own = store.ensureOwnIdentities()
        // Rychle vytahne 'from' a 'to' pred plnym overenim podpisu jen pro lookup klicu
        val raw = String(
            android.util.Base64.decode(packet.removePrefix("ENX1:v2:"), android.util.Base64.DEFAULT),
            Charsets.UTF_8
        )
        val header = JSONObject(raw)
        val fromId = header.getString("from")
        val toId = header.getString("to")
        require(toId == expectedMyId.trim()) { "Balicek neni urcen pro $expectedMyId (to=$toId)" }

        val peerSignPub = store.getPeerSignPublicKey(fromId)
        val (env, plaintext) = EnxV2Codec.decryptEnvelope(
            packet = packet,
            recipientDhPrivateKey = own.dhPrivateKey,
            senderSigningPublicKey = peerSignPub
        )
        store.verifyAndCommitIncomingSeq(
            peerId = env.from,
            seq = env.seq,
            ts = env.ts
        )
        return "[${env.from} #${env.seq}] $plaintext"
    }
}
