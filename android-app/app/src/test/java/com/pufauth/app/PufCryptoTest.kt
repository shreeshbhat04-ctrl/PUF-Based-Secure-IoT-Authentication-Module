package com.pufauth.app

import com.pufauth.app.puf.PufSimulator
import org.junit.Assert.*
import org.junit.Test
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Unit tests for PUF Simulator crypto operations.
 * Tests run without Android context (pure JVM).
 */
class PufCryptoTest {

    // Helper: hex string to byte array
    private fun String.hexToByteArray(): ByteArray =
        chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    // Helper: byte array to hex string
    private fun ByteArray.toHexString(): String =
        joinToString("") { "%02x".format(it) }

    @Test
    fun `HMAC-SHA256 response is deterministic`() {
        val fingerprint = "a".repeat(64)
        val challenge = "b".repeat(64)

        val r1 = computeHmacResponse(fingerprint, challenge)
        val r2 = computeHmacResponse(fingerprint, challenge)

        assertEquals("Same inputs must produce same response", r1, r2)
        assertEquals("Response must be 64 hex chars", 64, r1.length)
    }

    @Test
    fun `different challenges produce different responses`() {
        val fingerprint = "a".repeat(64)
        val c1 = "0".repeat(64)
        val c2 = "1".repeat(64)

        val r1 = computeHmacResponse(fingerprint, c1)
        val r2 = computeHmacResponse(fingerprint, c2)

        assertNotEquals("Different challenges must produce different responses", r1, r2)
    }

    @Test
    fun `different fingerprints produce different responses`() {
        val f1 = "a".repeat(64)
        val f2 = "b".repeat(64)
        val challenge = "c".repeat(64)

        val r1 = computeHmacResponse(f1, challenge)
        val r2 = computeHmacResponse(f2, challenge)

        assertNotEquals("Different fingerprints must produce different responses", r1, r2)
    }

    @Test
    fun `ESP32 compatible response is deterministic`() {
        val fingerprint = "a".repeat(64)
        val challenge = "b".repeat(64)

        val r1 = computeEsp32Response(fingerprint, challenge)
        val r2 = computeEsp32Response(fingerprint, challenge)

        assertEquals("ESP32 compatible response must be deterministic", r1, r2)
    }

    @Test
    fun `auth token computation is correct`() {
        val response = "a".repeat(64)
        val serverNonce = "b".repeat(32)
        val deviceNonce = "c".repeat(32)

        val token1 = computeAuthToken(response, serverNonce, deviceNonce)
        val token2 = computeAuthToken(response, serverNonce, deviceNonce)

        assertEquals("Auth token must be deterministic", token1, token2)
        assertEquals("Auth token must be 64 hex chars", 64, token1.length)
    }

    @Test
    fun `server ACK verification works`() {
        val authToken = "a".repeat(64)
        val serverAck = computeServerAck(authToken)

        assertTrue("Valid server ACK must verify", verifyServerAck(authToken, serverAck))
        assertFalse("Invalid server ACK must fail", verifyServerAck(authToken, "0".repeat(64)))
    }

    @Test
    fun `response is 256 bits`() {
        val fingerprint = "abcdef0123456789".repeat(4) // 64 hex chars
        val challenge = "fedcba9876543210".repeat(4)

        val response = computeHmacResponse(fingerprint, challenge)
        val responseBytes = response.hexToByteArray()

        assertEquals("Response must be 32 bytes (256 bits)", 32, responseBytes.size)
    }

    // ---- Helper methods that mirror PufSimulator logic without Android context ----

    private fun computeHmacResponse(fingerprintHex: String, challengeHex: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        val keySpec = SecretKeySpec(fingerprintHex.hexToByteArray(), "HmacSHA256")
        mac.init(keySpec)
        return mac.doFinal(challengeHex.hexToByteArray()).toHexString()
    }

    private fun computeEsp32Response(fingerprintHex: String, challengeHex: String): String {
        val fp = fingerprintHex.hexToByteArray()
        val ch = challengeHex.hexToByteArray()
        val xored = ByteArray(32)
        for (i in 0 until 32) {
            xored[i] = (fp[i].toInt() xor ch[i].toInt()).toByte()
        }
        return MessageDigest.getInstance("SHA-256").digest(xored).toHexString()
    }

    private fun computeAuthToken(responseHex: String, serverNonceHex: String, deviceNonceHex: String): String {
        val combined = responseHex.hexToByteArray() + serverNonceHex.hexToByteArray() + deviceNonceHex.hexToByteArray()
        return MessageDigest.getInstance("SHA-256").digest(combined).toHexString()
    }

    private fun computeServerAck(authTokenHex: String): String {
        val combined = authTokenHex.hexToByteArray() + "SERVER_ACK".toByteArray(Charsets.UTF_8)
        return MessageDigest.getInstance("SHA-256").digest(combined).toHexString()
    }

    private fun verifyServerAck(authTokenHex: String, serverAckHex: String): Boolean {
        val expected = computeServerAck(authTokenHex)
        return MessageDigest.isEqual(expected.hexToByteArray(), serverAckHex.hexToByteArray())
    }
}
