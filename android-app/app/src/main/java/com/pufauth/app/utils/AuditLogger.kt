package com.pufauth.app.utils

import android.content.Context
import android.util.Log
import java.io.File
import java.text.SimpleDateFormat
import java.util.*

/**
 * Audit logger for tracking all authentication events locally.
 */
class AuditLogger(private val context: Context) {

    companion object {
        private const val TAG = "PUFAuth"
        private const val LOG_FILE = "puf_audit.log"
        private const val MAX_LOG_SIZE = 1024 * 1024 // 1MB
    }

    private val dateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US)

    enum class EventType {
        ENROLLMENT_START,
        ENROLLMENT_SUCCESS,
        ENROLLMENT_FAILURE,
        AUTH_START,
        AUTH_CHALLENGE_RECEIVED,
        AUTH_RESPONSE_COMPUTED,
        AUTH_SUCCESS,
        AUTH_FAILURE,
        AUTH_TIMEOUT,
        BIOMETRIC_SUCCESS,
        BIOMETRIC_FAILURE,
        NETWORK_ERROR,
        RATE_LIMITED,
        TOKEN_RECEIVED,
        TOKEN_EXPIRED
    }

    fun log(event: EventType, deviceId: String, details: String = "") {
        val timestamp = dateFormat.format(Date())
        val logEntry = "[$timestamp] ${event.name} | device=$deviceId | $details"

        // Console log
        when (event) {
            EventType.ENROLLMENT_FAILURE,
            EventType.AUTH_FAILURE,
            EventType.NETWORK_ERROR,
            EventType.RATE_LIMITED ->
                Log.w(TAG, logEntry)
            else ->
                Log.i(TAG, logEntry)
        }

        // File log
        appendToFile(logEntry)
    }

    fun getRecentLogs(count: Int = 50): List<String> {
        val file = File(context.filesDir, LOG_FILE)
        if (!file.exists()) return emptyList()

        return file.readLines().takeLast(count)
    }

    private fun appendToFile(entry: String) {
        try {
            val file = File(context.filesDir, LOG_FILE)

            // Rotate if too large
            if (file.exists() && file.length() > MAX_LOG_SIZE) {
                val lines = file.readLines()
                val trimmed = lines.takeLast(lines.size / 2)
                file.writeText(trimmed.joinToString("\n") + "\n")
            }

            file.appendText(entry + "\n")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to write audit log", e)
        }
    }
}
