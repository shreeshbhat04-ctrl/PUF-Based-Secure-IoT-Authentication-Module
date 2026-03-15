package com.pufauth.app.ui.common

import android.content.Intent
import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import com.pufauth.app.data.local.SecureStorage
import com.pufauth.app.data.network.RetrofitClient
import com.pufauth.app.databinding.ActivityMainBinding
import com.pufauth.app.puf.PufSimulator
import com.pufauth.app.ui.authentication.AuthenticationActivity
import com.pufauth.app.ui.enrollment.EnrollmentActivity

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var secureStorage: SecureStorage
    private lateinit var pufSimulator: PufSimulator

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        secureStorage = SecureStorage(this)
        pufSimulator = PufSimulator(this)

        setupUI()
        updateStatus()
    }

    override fun onResume() {
        super.onResume()
        updateStatus()
    }

    private fun setupUI() {
        binding.btnEnroll.setOnClickListener {
            saveServerUrl()
            startActivity(Intent(this, EnrollmentActivity::class.java))
        }

        binding.btnAuthenticate.setOnClickListener {
            saveServerUrl()
            startActivity(Intent(this, AuthenticationActivity::class.java))
        }
    }

    private fun saveServerUrl() {
        val url = binding.etServerUrl.text.toString().trim()
        if (url.isNotEmpty()) {
            RetrofitClient.setBaseUrl(url)
        }
    }

    private fun updateStatus() {
        val deviceId = secureStorage.deviceId
        val isEnrolled = secureStorage.isEnrolled
        val fingerprint = pufSimulator.extractFingerprint()

        // Cache fingerprint on first extraction
        if (secureStorage.deviceFingerprint == null) {
            secureStorage.deviceFingerprint = fingerprint
        }

        binding.tvDeviceId.text = "Device ID: ${deviceId ?: "Not set"}"
        binding.tvEnrollmentStatus.text = "Enrollment: ${if (isEnrolled) "Enrolled" else "Not enrolled"}"
        binding.tvFingerprint.text = "Fingerprint: ${fingerprint.take(16)}...${fingerprint.takeLast(8)}"
    }
}
