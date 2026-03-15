package com.pufauth.app.data.model

import com.google.gson.annotations.SerializedName

/**
 * Challenge-Response Pair data model.
 */
data class CrpPair(
    val challenge: String,
    val response: String,
    val used: Boolean = false
)

/**
 * Enrollment request sent to the backend.
 */
data class EnrollmentRequest(
    @SerializedName("device_id") val deviceId: String,
    @SerializedName("crp_pairs") val crpPairs: List<CrpPair>
)

/**
 * Single CRP enrollment request.
 */
data class SingleEnrollmentRequest(
    @SerializedName("device_id") val deviceId: String,
    val challenge: String,
    val response: String
)

/**
 * Enrollment response from the backend.
 */
data class EnrollmentResponse(
    val success: Boolean,
    @SerializedName("device_id") val deviceId: String,
    @SerializedName("pairs_enrolled") val pairsEnrolled: Int,
    @SerializedName("total_pairs") val totalPairs: Int,
    val message: String
)

/**
 * Challenge generation request.
 */
data class ChallengeRequest(
    @SerializedName("device_id") val deviceId: String
)

/**
 * Challenge response from the backend.
 */
data class ChallengeResponse(
    val success: Boolean,
    @SerializedName("device_id") val deviceId: String,
    val challenge: String,
    @SerializedName("server_nonce") val serverNonce: String
)

/**
 * Authentication request (simple mode).
 */
data class AuthRequest(
    @SerializedName("device_id") val deviceId: String,
    val response: String
)

/**
 * Authentication request (mutual auth mode, mirrors ESP32 protocol).
 */
data class MutualAuthRequest(
    @SerializedName("device_id") val deviceId: String,
    @SerializedName("auth_token") val authToken: String,
    @SerializedName("device_nonce") val deviceNonce: String
)

/**
 * Authentication response from the backend.
 */
data class AuthResponse(
    val success: Boolean,
    @SerializedName("device_id") val deviceId: String?,
    val token: String?,
    @SerializedName("server_ack") val serverAck: String?,
    @SerializedName("crp_stats") val crpStats: CrpStats?,
    val message: String?,
    val error: String?,
    val attempts: Int?
)

/**
 * CRP statistics.
 */
data class CrpStats(
    val total: Int,
    val used: Int,
    val available: Int
)

/**
 * Device status response.
 */
data class DeviceStatus(
    @SerializedName("device_id") val deviceId: String,
    @SerializedName("enrolled_at") val enrolledAt: String,
    @SerializedName("last_auth_at") val lastAuthAt: String?,
    @SerializedName("auth_attempts") val authAttempts: Int,
    @SerializedName("is_active") val isActive: Boolean,
    @SerializedName("crp_stats") val crpStats: CrpStats
)

/**
 * Generic error response.
 */
data class ErrorResponse(
    val error: String,
    @SerializedName("retryAfterMs") val retryAfterMs: Long?
)
