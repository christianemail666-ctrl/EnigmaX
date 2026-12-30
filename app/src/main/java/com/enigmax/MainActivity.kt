package com.enigmax

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import com.enigmax.core.EnigmaCrypto

class MainActivity : AppCompatActivity() {

    private var isUnlocked = false
    private lateinit var rootLayout: LinearLayout
    private lateinit var outputBox: EditText

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val scroll = ScrollView(this)
        rootLayout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(40, 48, 40, 64)
            visibility = View.INVISIBLE
        }

        val title = TextView(this).apply {
            text = "EnigmaX — E2EE"
            textSize = 24f
        }
        val myIdInput = EditText(this).apply {
            hint = "Tvoje ID / otisk (např. chris_01)"
        }
        val toIdInput = EditText(this).apply {
            hint = "ID příjemce (např. sarka_01)"
        }
        val passInput = EditText(this).apply {
            hint = "Sdílené heslo (min. 6 znaků)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        val ttlInput = EditText(this).apply {
            hint = "Expirace v minutách (0 = bez limitu)"
            inputType = InputType.TYPE_CLASS_NUMBER
            setText("0")
        }
        val msgInput = EditText(this).apply {
            hint = "Zpráva k zašifrování NEBO přijatý ENX1:... balíček"
            minLines = 4
        }
        outputBox = EditText(this).apply {
            hint = "Výsledek (ENX1:... nebo rozšifrovaný text)"
            minLines = 5
        }

        val btnEncrypt = Button(this).apply { text = "Zašifrovat balíček" }
        val btnDecrypt = Button(this).apply { text = "Rozšifrovat balíček" }
        val btnShare = Button(this).apply { text = "Odeslat (SMS / E-mail / Sdílet)" }
        val btnCopy = Button(this).apply { text = "Kopírovat výsledek" }
        val btnLock = Button(this).apply { text = "Zamknout hned" }

        btnEncrypt.setOnClickListener {
            try {
                val ttl = ttlInput.text.toString().toLongOrNull() ?: 0L
                val pkt = EnigmaCrypto.encryptPacket(
                    plaintext = msgInput.text.toString(),
                    senderId = myIdInput.text.toString().ifBlank { "anon" },
                    recipientId = toIdInput.text.toString().ifBlank { "any" },
                    passphrase = passInput.text.toString(),
                    ttlMinutes = ttl
                )
                outputBox.setText(pkt)
            } catch (e: Exception) {
                Toast.makeText(this, "Chyba: ${e.message}", Toast.LENGTH_LONG).show()
            }
        }

        btnDecrypt.setOnClickListener {
            try {
                val (plain, header) = EnigmaCrypto.decryptPacket(
                    packet = msgInput.text.toString(),
                    expectedRecipientId = myIdInput.text.toString(),
                    passphrase = passInput.text.toString()
                )
                val meta = "Od: ${header.optString("from")} | Role: ${header.optString("role")}\n\n"
                outputBox.setText(meta + plain)
            } catch (e: Exception) {
                Toast.makeText(this, "Zamítnuto: ${e.message}", Toast.LENGTH_LONG).show()
            }
        }

        btnShare.setOnClickListener {
            val text = outputBox.text.toString()
            if (text.isBlank()) {
                Toast.makeText(this, "Nejdřív něco zašifruj nebo rozšifruj.", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_SUBJECT, "EnigmaX zpráva")
                putExtra(Intent.EXTRA_TEXT, text)
            }
            startActivity(Intent.createChooser(intent, "Odeslat přes SMS / E-mail"))
        }

        btnCopy.setOnClickListener {
            val cm = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("EnigmaX", outputBox.text.toString()))
            Toast.makeText(this, "Zkopírováno", Toast.LENGTH_SHORT).show()
        }

        btnLock.setOnClickListener {
            lockApp()
            promptBiometric()
        }

        listOf(title, myIdInput, toIdInput, passInput, ttlInput, msgInput, btnEncrypt, btnDecrypt, btnShare, btnCopy, btnLock, outputBox)
            .forEach { rootLayout.addView(it) }

        scroll.addView(rootLayout)
        setContentView(scroll)
    }

    override fun onResume() {
        super.onResume()
        if (!isUnlocked) {
            promptBiometric()
        }
    }

    override fun onStop() {
        super.onStop()
        lockApp()
    }

    private fun lockApp() {
        isUnlocked = false
        rootLayout.visibility = View.INVISIBLE
        if (::outputBox.isInitialized) {
            outputBox.setText("")
        }
    }

    private fun promptBiometric() {
        val manager = BiometricManager.from(this)
        val authenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL

        val canAuth = manager.canAuthenticate(authenticators)
        if (canAuth != BiometricManager.BIOMETRIC_SUCCESS) {
            isUnlocked = true
            rootLayout.visibility = View.VISIBLE
            return
        }

        val executor = ContextCompat.getMainExecutor(this)
        val prompt = BiometricPrompt(this, executor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                isUnlocked = true
                rootLayout.visibility = View.VISIBLE
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                Toast.makeText(this@MainActivity, "Odemykání zrušeno: $errString", Toast.LENGTH_SHORT).show()
                finish()
            }
        })

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("EnigmaX")
            .setSubtitle("Ověř identitu pro přístup k šifrování")
            .setAllowedAuthenticators(authenticators)
            .build()

        prompt.authenticate(info)
    }
}
