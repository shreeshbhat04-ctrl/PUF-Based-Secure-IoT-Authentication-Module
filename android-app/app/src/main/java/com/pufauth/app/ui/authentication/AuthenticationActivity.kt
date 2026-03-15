package com.pufauth.app.ui.authentication

import android.content.Intent
import android.os.Bundle
import android.view.View
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.pufauth.app.data.local.SecureStorage
import com.pufauth.app.data.repository.PufAuthRepository
import com.pufauth.app.databinding.ActivityAuthenticationBinding
import com.pufauth.app.puf.PufSimulator
import com.pufauth.app.ui.dashboard.DashboardActivity
import com.pufauth.app.utils.AuditLogger
import com.pufauth.app.utils.BiometricHelper
import kotlinx.coroutines.launch

class AuthenticationActivity : AppCompatActivity() {

    private lateinit var binding: ActivityAuthenticationBinding
    private lateinit var pufSimulator: PufSimulator
    private lateinit var secureStorage: SecureStorage
    private lateinit var repository: PufAuthRepository
    private lateinit var auditLogger: AuditLogger
    private lateinit var biometricHelper: BiometricHelper

    private val logBuilder = StringBuilder()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityAuthenticationBinding.inflate(layoutInflater)
        setContentView(binding.root)

        pufSimulator = PufSimulator(this)
        secureStorage = SecureStorage(this)
        repository = PufAuthRepository()
        auditLogger = AuditLogger(this)
        biometricHelper = BiometricHelper(this)

        supportActionBar?.title = "Authentication"
        supportActionBar?.setDisplayHomeAsUpEnabled(true)

        setupUI()
    }

    private fun setupUI() {
        // Pre-fill device ID if enrolled
        secureStorage.deviceId?.let {
            binding.etDeviceId.setText(it.take(8))
        }

        // Show/hide biometric switch based on availability
        binding.switchBiometric.isEnabled = biometricHelper.isBiometricAvailable()
        if (!biometricHelper.isBiometricAvailable()) {
            binding.switchBiometric.text = "Biometric not available on this device"
        }

        binding.btnAuthenticate.setOnClickListener {
            if (binding.switchBiometric.isChecked) {
                // Require biometric before PUF auth
                biometricHelper.authenticate(
                    title = "Verify Identity",
                    subtitle = "Biometric verification required before PUF authentication",
                    callback = object : BiometricHelper.BiometricCallback {
                        override fun onSuccess() {
                            auditLogger.log(
                                AuditLogger.EventType.BIOMETRIC_SUCCESS,
                                binding.etDeviceId.text.toString().trim()
                            )
                            startAuthentication()
                        }

                        override fun onFailure(errorMessage: String) {
                            appendLog("Biometric verification failed: $errorMessage")
                            auditLogger.log(
                                AuditLogger.EventType.BIOMETRIC_FAILURE,
                                binding.etDeviceId.text.toString().trim(),
                                "error=$errorMessage"
                            )
                        }

                        override fun onNotAvailable() {
                            appendLog("Biometric not available, proceeding with PUF auth only")
                            startAuthentication()
                        }
                    }
                )
            } else {
                startAuthentication()
            }
        }
    }

    private fun startAuthentication() {
        val inputId = binding.etDeviceId.text.toString().trim().lowercase()

        // Validate
        if (!inputId.matches(Regex("^[0-9a-f]{8}$"))) {
            appendLog("ERROR: Device ID must be exactly 8 hex characters")
            return
        }

        // Pad to 32 characters for backend compatibility
        val deviceId = inputId.padEnd(32, '0')

        binding.btnAuthenticate.isEnabled = false
        binding.progressBar.visibility = View.VISIBLE
        binding.cardResult.visibility = View.GONE
        logBuilder.clear()

        appendLog("Starting authentication for: $inputId")
        appendLog("Internal ID (32 chars): $deviceId")
        auditLogger.log(AuditLogger.EventType.AUTH_START, deviceId)

        lifecycleScope.launch {
            try {
                // Step 1: Request challenge from server
                appendLog("Requesting challenge from server...")
                val challengeResult = repository.requestChallenge(deviceId)

                challengeResult.onFailure { error ->
                    appendLog("Failed to get challenge: ${error.message}")
                    showResult(false, "Challenge request failed", error.message ?: "")
                    auditLogger.log(AuditLogger.EventType.AUTH_FAILURE, deviceId, "challenge_failed")
                    return@launch
                }

                val challengeResponse = challengeResult.getOrThrow()
                val challenge = challengeResponse.challenge
                val serverNonce = challengeResponse.serverNonce

                appendLog("Challenge received: ${challenge.take(16)}...")
                appendLog("Server nonce: ${serverNonce.take(8)}...")
                auditLogger.log(AuditLogger.EventType.AUTH_CHALLENGE_RECEIVED, deviceId)

                // Step 2: Compute PUF response
                val fingerprint = secureStorage.deviceFingerprint ?: pufSimulator.extractFingerprint()
                val response = pufSimulator.computeResponseWithFingerprint(fingerprint, challenge)
                appendLog("PUF response computed: ${response.take(16)}...")

                // Step 3: Compute mutual auth token
                val deviceNonce = pufSimulator.generateDeviceNonce()
                val authToken = pufSimulator.computeAuthToken(response, serverNonce, deviceNonce)
                appendLog("Auth token computed: ${authToken.take(16)}...")
                appendLog("Device nonce: ${deviceNonce.take(8)}...")
                auditLogger.log(AuditLogger.EventType.AUTH_RESPONSE_COMPUTED, deviceId)

                // Step 4: Send auth token to server
                appendLog("Sending authentication request...")
                val authResult = repository.authenticateMutual(deviceId, authToken, deviceNonce)

                authResult.onSuccess { authResponse ->
                    if (authResponse.success) {
                        appendLog("AUTHENTICATION SUCCESSFUL!")

                        // Verify server ACK (mutual authentication)
                        val serverAck = authResponse.serverAck
                        if (serverAck != null) {
                            val ackValid = pufSimulator.verifyServerAck(authToken, serverAck)
                            appendLog("Server ACK verification: ${if (ackValid) "VALID" else "INVALID"}")

                            if (!ackValid) {
                                appendLog("WARNING: Server ACK verification failed - possible MITM!")
                                showResult(false, "Server verification failed", "Mutual authentication failed")
                                return@launch
                            }
                        }

                        // Save JWT token
                        val token = authResponse.token
                        if (token != null) {
                            secureStorage.jwtToken = token
                            secureStorage.lastAuthTime = System.currentTimeMillis()
                            secureStorage.authCount += 1
                            appendLog("JWT token received and stored securely")
                            auditLogger.log(AuditLogger.EventType.TOKEN_RECEIVED, deviceId)
                        }

                        val stats = authResponse.crpStats
                        appendLog("CRP Stats: ${stats?.available ?: "?"} pairs remaining")

                        auditLogger.log(AuditLogger.EventType.AUTH_SUCCESS, deviceId)

                        showResult(
                            true,
                            "Authentication Successful",
                            "Token: ${token?.take(20)}...\nCRP remaining: ${stats?.available ?: "?"}"
                        )

                        // Navigate to dashboard
                        val intent = Intent(this@AuthenticationActivity, DashboardActivity::class.java)
                        intent.putExtra("device_id", deviceId)
                        startActivity(intent)
                        finish()
                    } else {
                        appendLog("AUTHENTICATION FAILED: ${authResponse.error}")
                        showResult(false, "Authentication Failed", authResponse.error ?: "Unknown error")
                        auditLogger.log(AuditLogger.EventType.AUTH_FAILURE, deviceId, "response_mismatch")
                    }
                }

                authResult.onFailure { error ->
                    appendLog("AUTHENTICATION ERROR: ${error.message}")
                    showResult(false, "Authentication Error", error.message ?: "")
                    auditLogger.log(AuditLogger.EventType.AUTH_FAILURE, deviceId, "error=${error.message}")
                }
            } catch (e: Exception) {
                appendLog("ERROR: ${e.message}")
                showResult(false, "Error", e.message ?: "Unknown error")
                auditLogger.log(AuditLogger.EventType.NETWORK_ERROR, deviceId, "error=${e.message}")
            } finally {
                runOnUiThread {
                    binding.btnAuthenticate.isEnabled = true
                    binding.progressBar.visibility = View.GONE
                }
            }
        }
    }

    private fun showResult(success: Boolean, title: String, details: String) {
        runOnUiThread {
            binding.cardResult.visibility = View.VISIBLE
            binding.tvResultTitle.text = title
            binding.tvResultTitle.setTextColor(
                getColor(if (success) com.pufauth.app.R.color.success else com.pufauth.app.R.color.error)
            )
            binding.tvResultMessage.text = if (success) "Device verified successfully" else "Verification failed"
            binding.tvResultDetails.text = details
        }
    }

    private fun appendLog(message: String) {
        logBuilder.appendLine(message)
        runOnUiThread {
            binding.tvLog.text = logBuilder.toString()
        }
    }

    override fun onSupportNavigateUp(): Boolean {
        finish()
        return true
    }
}
