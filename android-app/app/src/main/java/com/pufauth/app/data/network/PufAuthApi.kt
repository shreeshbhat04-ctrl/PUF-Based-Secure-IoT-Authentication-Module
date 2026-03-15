package com.pufauth.app.data.network

import com.pufauth.app.data.model.*
import retrofit2.Response
import retrofit2.http.*

/**
 * Retrofit API interface for PUF Authentication backend.
 */
interface PufAuthApi {

    /**
     * Enroll a device with batch CRP pairs.
     */
    @POST("enrollment")
    suspend fun enrollDevice(
        @Body request: EnrollmentRequest
    ): Response<EnrollmentResponse>

    /**
     * Enroll a single CRP pair.
     */
    @POST("enrollment")
    suspend fun enrollSingleCrp(
        @Body request: SingleEnrollmentRequest
    ): Response<EnrollmentResponse>

    /**
     * Generate a challenge for authentication.
     */
    @POST("generateChallenge")
    suspend fun generateChallenge(
        @Body request: ChallengeRequest
    ): Response<ChallengeResponse>

    /**
     * Authenticate with simple response mode.
     */
    @POST("authenticate")
    suspend fun authenticate(
        @Body request: AuthRequest
    ): Response<AuthResponse>

    /**
     * Authenticate with mutual auth mode (mirrors ESP32 protocol).
     */
    @POST("authenticate")
    suspend fun authenticateMutual(
        @Body request: MutualAuthRequest
    ): Response<AuthResponse>

    /**
     * Get device enrollment status (requires JWT).
     */
    @GET("device/{deviceId}/status")
    suspend fun getDeviceStatus(
        @Path("deviceId") deviceId: String,
        @Header("Authorization") authHeader: String
    ): Response<DeviceStatus>

    /**
     * Get audit logs for a device (requires JWT).
     */
    @GET("audit/{deviceId}")
    suspend fun getAuditLogs(
        @Path("deviceId") deviceId: String,
        @Header("Authorization") authHeader: String,
        @Query("limit") limit: Int = 50
    ): Response<Map<String, Any>>
}
