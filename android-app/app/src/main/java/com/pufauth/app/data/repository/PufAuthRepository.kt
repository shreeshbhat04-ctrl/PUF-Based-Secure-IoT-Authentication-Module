package com.pufauth.app.data.repository

import com.pufauth.app.data.model.*
import com.pufauth.app.data.network.RetrofitClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Repository for PUF authentication operations.
 * Handles communication between the app and backend server.
 */
class PufAuthRepository {

    private val api = RetrofitClient.getApi()

    /**
     * Enroll a device with batch CRP pairs.
     */
    suspend fun enrollDevice(
        deviceId: String,
        crpPairs: List<CrpPair>
    ): Result<EnrollmentResponse> = withContext(Dispatchers.IO) {
        try {
            val request = EnrollmentRequest(deviceId, crpPairs)
            val response = api.enrollDevice(request)

            if (response.isSuccessful && response.body() != null) {
                Result.success(response.body()!!)
            } else {
                val errorBody = response.errorBody()?.string() ?: "Unknown error"
                Result.failure(Exception("Enrollment failed: $errorBody"))
            }
        } catch (e: Exception) {
            Result.failure(Exception("Network error: ${e.message}"))
        }
    }

    /**
     * Request a challenge from the server for authentication.
     */
    suspend fun requestChallenge(deviceId: String): Result<ChallengeResponse> =
        withContext(Dispatchers.IO) {
            try {
                val request = ChallengeRequest(deviceId)
                val response = api.generateChallenge(request)

                if (response.isSuccessful && response.body() != null) {
                    Result.success(response.body()!!)
                } else {
                    val errorBody = response.errorBody()?.string() ?: "Unknown error"
                    Result.failure(Exception("Challenge request failed: $errorBody"))
                }
            } catch (e: Exception) {
                Result.failure(Exception("Network error: ${e.message}"))
            }
        }

    /**
     * Authenticate using simple response mode.
     */
    suspend fun authenticate(
        deviceId: String,
        response: String
    ): Result<AuthResponse> = withContext(Dispatchers.IO) {
        try {
            val request = AuthRequest(deviceId, response)
            val authResponse = api.authenticate(request)

            if (authResponse.isSuccessful && authResponse.body() != null) {
                Result.success(authResponse.body()!!)
            } else {
                val errorBody = authResponse.errorBody()?.string() ?: "Unknown error"
                Result.failure(Exception("Authentication failed: $errorBody"))
            }
        } catch (e: Exception) {
            Result.failure(Exception("Network error: ${e.message}"))
        }
    }

    /**
     * Authenticate using mutual auth mode (mirrors ESP32 protocol).
     */
    suspend fun authenticateMutual(
        deviceId: String,
        authToken: String,
        deviceNonce: String
    ): Result<AuthResponse> = withContext(Dispatchers.IO) {
        try {
            val request = MutualAuthRequest(deviceId, authToken, deviceNonce)
            val authResponse = api.authenticateMutual(request)

            if (authResponse.isSuccessful && authResponse.body() != null) {
                Result.success(authResponse.body()!!)
            } else {
                val errorBody = authResponse.errorBody()?.string() ?: "Unknown error"
                Result.failure(Exception("Mutual auth failed: $errorBody"))
            }
        } catch (e: Exception) {
            Result.failure(Exception("Network error: ${e.message}"))
        }
    }

    /**
     * Get device status (requires JWT token).
     */
    suspend fun getDeviceStatus(
        deviceId: String,
        jwtToken: String
    ): Result<DeviceStatus> = withContext(Dispatchers.IO) {
        try {
            val response = api.getDeviceStatus(deviceId, "Bearer $jwtToken")

            if (response.isSuccessful && response.body() != null) {
                Result.success(response.body()!!)
            } else {
                val errorBody = response.errorBody()?.string() ?: "Unknown error"
                Result.failure(Exception("Status request failed: $errorBody"))
            }
        } catch (e: Exception) {
            Result.failure(Exception("Network error: ${e.message}"))
        }
    }
}
