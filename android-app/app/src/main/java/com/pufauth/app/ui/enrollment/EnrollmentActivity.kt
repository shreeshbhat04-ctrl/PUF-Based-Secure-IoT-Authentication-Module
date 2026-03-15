package com.pufauth.app.ui.enrollment

import android.os.Bundle
import android.view.View
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.pufauth.app.data.local.SecureStorage
import com.pufauth.app.data.model.CrpPair
import com.pufauth.app.data.repository.PufAuthRepository
import com.pufauth.app.databinding.ActivityEnrollmentBinding
import com.pufauth.app.puf.PufSimulator
import com.pufauth.app.utils.AuditLogger
import kotlinx.coroutines.launch
import java.security.SecureRandom

class EnrollmentActivity : AppCompatActivity() {

    private lateinit var binding: ActivityEnrollmentBinding
    private lateinit var pufSimulator: PufSimulator
    private lateinit var secureStorage: SecureStorage
    private lateinit var repository: PufAuthRepository
    private lateinit var auditLogger: AuditLogger

    private val logBuilder = StringBuilder()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityEnrollmentBinding.inflate(layoutInflater)
        setContentView(binding.root)

        pufSimulator = PufSimulator(this)
        secureStorage = SecureStorage(this)
        repository = PufAuthRepository()
        auditLogger = AuditLogger(this)

        supportActionBar?.title = "Device Enrollment"
        supportActionBar?.setDisplayHomeAsUpEnabled(true)

        setupUI()
    }

    private fun setupUI() {
        val fingerprint = pufSimulator.extractFingerprint()
        binding.tvFingerprint.text = fingerprint
        secureStorage.deviceFingerprint = fingerprint

        secureStorage.deviceId?.let {
            // Display only the first 8 chars to the user if it was padded
            binding.etDeviceId.setText(it.take(8))
        }

        binding.btnEnroll.setOnClickListener {
            startEnrollment()
        }
    }

    private fun startEnrollment() {
        val inputId = binding.etDeviceId.text.toString().trim().lowercase()
        val numPairsStr = binding.etNumPairs.text.toString().trim()

        if (!inputId.matches(Regex("^[0-9a-f]{8}$"))) {
            appendLog("ERROR: Device ID must be exactly 8 hex characters")
            return
        }

        // Pad to 32 characters for backend compatibility
        val deviceId = inputId.padEnd(32, '0')

        val numPairs = numPairsStr.toIntOrNull() ?: 16
        if (numPairs < 4 || numPairs > 32) {
            appendLog("ERROR: Number of pairs must be between 4 and 32")
            return
        }

        binding.btnEnroll.isEnabled = false
        binding.progressBar.visibility = View.VISIBLE
        logBuilder.clear()
        appendLog("Starting enrollment for: $inputId")
        appendLog("Internal ID (32 chars): $deviceId")

        lifecycleScope.launch {
            try {
                val fingerprint = secureStorage.deviceFingerprint ?: pufSimulator.extractFingerprint()
                val crpPairs = mutableListOf<CrpPair>()
                val secureRandom = SecureRandom()

                for (i in 0 until numPairs) {
                    val challengeBytes = ByteArray(32)
                    secureRandom.nextBytes(challengeBytes)
                    val challenge = challengeBytes.joinToString("") { "%02x".format(it) }
                    val response = pufSimulator.computeResponseWithFingerprint(fingerprint, challenge)
                    crpPairs.add(CrpPair(challenge = challenge, response = response))
                }

                val result = repository.enrollDevice(deviceId, crpPairs)

                result.onSuccess { enrollResponse ->
                    appendLog("ENROLLMENT SUCCESSFUL!")
                    secureStorage.deviceId = deviceId
                    secureStorage.isEnrolled = true
                    secureStorage.enrollmentTime = System.currentTimeMillis()
                    secureStorage.saveCrpPairs(crpPairs)
                }

                result.onFailure { error ->
                    appendLog("ENROLLMENT FAILED: ${error.message}")
                }
            } catch (e: Exception) {
                appendLog("ERROR: ${e.message}")
            } finally {
                binding.btnEnroll.isEnabled = true
                binding.progressBar.visibility = View.GONE
            }
        }
    }

    private fun appendLog(message: String) {
        logBuilder.appendLine(message)
        runOnUiThread {
            binding.tvStatus.text = logBuilder.toString()
        }
    }

    override fun onSupportNavigateUp(): Boolean {
        finish()
        return true
    }
}
