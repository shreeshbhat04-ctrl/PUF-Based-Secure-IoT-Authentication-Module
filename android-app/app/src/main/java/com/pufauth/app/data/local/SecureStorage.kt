package com.pufauth.app.data.local

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import com.pufauth.app.data.model.CrpPair

/**
 * Encrypted local storage for cached CRPs, JWT tokens, and device info.
 * Uses EncryptedSharedPreferences backed by Android Keystore.
 */
class SecureStorage(context: Context) {

    private val masterKey = MasterKey.Builder(context)
        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
        .build()

    private val prefs: SharedPreferences = EncryptedSharedPreferences.create(
        context,
        "puf_auth_secure_prefs",
        masterKey,
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
    )

    private val gson = Gson()

    companion object {
        private const val KEY_DEVICE_ID = "device_id"
        private const val KEY_JWT_TOKEN = "jwt_token"
        private const val KEY_ENROLLED = "is_enrolled"
        private const val KEY_CACHED_CRPS = "cached_crps"
        private const val KEY_FINGERPRINT = "device_fingerprint"
        private const val KEY_ENROLLMENT_TIME = "enrollment_time"
        private const val KEY_LAST_AUTH_TIME = "last_auth_time"
        private const val KEY_AUTH_COUNT = "auth_count"
    }

    // Device ID
    var deviceId: String?
        get() = prefs.getString(KEY_DEVICE_ID, null)
        set(value) = prefs.edit().putString(KEY_DEVICE_ID, value).apply()

    // JWT Token
    var jwtToken: String?
        get() = prefs.getString(KEY_JWT_TOKEN, null)
        set(value) = prefs.edit().putString(KEY_JWT_TOKEN, value).apply()

    // Enrollment status
    var isEnrolled: Boolean
        get() = prefs.getBoolean(KEY_ENROLLED, false)
        set(value) = prefs.edit().putBoolean(KEY_ENROLLED, value).apply()

    // Device fingerprint (hex string)
    var deviceFingerprint: String?
        get() = prefs.getString(KEY_FINGERPRINT, null)
        set(value) = prefs.edit().putString(KEY_FINGERPRINT, value).apply()

    // Enrollment timestamp
    var enrollmentTime: Long
        get() = prefs.getLong(KEY_ENROLLMENT_TIME, 0)
        set(value) = prefs.edit().putLong(KEY_ENROLLMENT_TIME, value).apply()

    // Last auth timestamp
    var lastAuthTime: Long
        get() = prefs.getLong(KEY_LAST_AUTH_TIME, 0)
        set(value) = prefs.edit().putLong(KEY_LAST_AUTH_TIME, value).apply()

    // Auth count
    var authCount: Int
        get() = prefs.getInt(KEY_AUTH_COUNT, 0)
        set(value) = prefs.edit().putInt(KEY_AUTH_COUNT, value).apply()

    // Cached CRP pairs
    fun saveCrpPairs(pairs: List<CrpPair>) {
        val json = gson.toJson(pairs)
        prefs.edit().putString(KEY_CACHED_CRPS, json).apply()
    }

    fun getCrpPairs(): List<CrpPair> {
        val json = prefs.getString(KEY_CACHED_CRPS, null) ?: return emptyList()
        val type = object : TypeToken<List<CrpPair>>() {}.type
        return gson.fromJson(json, type)
    }

    fun clearAll() {
        prefs.edit().clear().apply()
    }

    fun clearToken() {
        prefs.edit().remove(KEY_JWT_TOKEN).apply()
    }
}
