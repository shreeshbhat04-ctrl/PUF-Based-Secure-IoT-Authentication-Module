package com.pufauth.app.ui.dashboard

import android.os.Bundle
import android.view.View
import androidx.appcompat.app.AppCompatActivity
import com.pufauth.app.data.local.SecureStorage
import com.pufauth.app.databinding.ActivityDashboardBinding
import com.pufauth.app.utils.AuditLogger
import java.text.SimpleDateFormat
import java.util.*

class DashboardActivity : AppCompatActivity() {

    private lateinit var binding: ActivityDashboardBinding
    private lateinit var secureStorage: SecureStorage
    private lateinit var auditLogger: AuditLogger

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityDashboardBinding.inflate(layoutInflater)
        setContentView(binding.root)

        secureStorage = SecureStorage(this)
        auditLogger = AuditLogger(this)

        supportActionBar?.title = "Dashboard"

        setupUI()
    }

    private fun setupUI() {
        val deviceId = intent.getStringExtra("device_id") ?: secureStorage.deviceId ?: "Unknown"
        val dateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)

        binding.tvDeviceId.text = "Device ID: $deviceId"
        binding.tvAuthTime.text = "Authenticated at: ${dateFormat.format(Date(secureStorage.lastAuthTime))}"

        val token = secureStorage.jwtToken
        binding.tvJwtToken.text = "JWT Token: ${token ?: "N/A"}"

        binding.tvCrpStats.text = "Auth count: ${secureStorage.authCount}"

        binding.btnViewLogs.setOnClickListener {
            if (binding.cardLogs.visibility == View.GONE) {
                val logs = auditLogger.getRecentLogs(30)
                binding.tvAuditLogs.text = if (logs.isEmpty()) "No logs available"
                    else logs.joinToString("\n")
                binding.cardLogs.visibility = View.VISIBLE
                binding.btnViewLogs.text = "Hide Logs"
            } else {
                binding.cardLogs.visibility = View.GONE
                binding.btnViewLogs.text = "View Audit Logs"
            }
        }

        binding.btnLogout.setOnClickListener {
            secureStorage.clearToken()
            finish()
        }
    }
}
