package com.pufauth.app.utils

import android.content.Context
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity

/**
 * Biometric authentication helper for additional security layer.
 */
class BiometricHelper(private val activity: FragmentActivity) {

    interface BiometricCallback {
        fun onSuccess()
        fun onFailure(errorMessage: String)
        fun onNotAvailable()
    }

    /**
     * Check if biometric authentication is available on this device.
     */
    fun isBiometricAvailable(): Boolean {
        val biometricManager = BiometricManager.from(activity)
        return biometricManager.canAuthenticate(
            BiometricManager.Authenticators.BIOMETRIC_STRONG
        ) == BiometricManager.BIOMETRIC_SUCCESS
    }

    /**
     * Show biometric authentication prompt.
     */
    fun authenticate(
        title: String = "Biometric Authentication",
        subtitle: String = "Verify your identity to proceed",
        description: String = "Use your fingerprint or face to authenticate",
        callback: BiometricCallback
    ) {
        if (!isBiometricAvailable()) {
            callback.onNotAvailable()
            return
        }

        val executor = ContextCompat.getMainExecutor(activity)

        val biometricPrompt = BiometricPrompt(activity, executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    callback.onSuccess()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    callback.onFailure(errString.toString())
                }

                override fun onAuthenticationFailed() {
                    callback.onFailure("Biometric authentication failed")
                }
            })

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setDescription(description)
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        biometricPrompt.authenticate(promptInfo)
    }
}
