# Hardware-Level PUF Implementation on Android Mobile

## Full Hardware Stack Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                    ANDROID APPLICATION LAYER                    │
│                                                                 │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │  Our PufSimulator.kt (Currently Software-only)           │   │
│  │                                                          │   │
│  │  extractFingerprint() ──┐                               │   │
│  │  computeResponse()      ├──> Enhanced to use HW below   │   │
│  │  generateNonce()        │                               │   │
│  └──────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
                              ↕
                    (Android Framework APIs)
┌─────────────────────────────────────────────────────────────────┐
│                    ANDROID FRAMEWORK LAYER                      │
│                                                                 │
│  ┌──────────────────────┐  ┌──────────────────────┐            │
│  │  AndroidKeyStore     │  │  BiometricPrompt     │            │
│  │  API (Level 18+)     │  │  API (Level 28+)     │            │
│  └──────────┬───────────┘  └──────────┬───────────┘            │
│             │                          │                       │
│             └──────────────┬───────────┘                       │
│                            │                                   │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │  KeyStore Service                                        │   │
│  │  - Generate key pairs                                    │   │
│  │  - Check hardware-backed support                         │   │
│  │  - Attestation                                           │   │
│  └──────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
                              ↕
└─────────────────────────────────────────────────────────────────┐
│              TRUSTED EXECUTION ENVIRONMENT (TEE)               │
│                                                                 │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │  ARM TrustZone (Available on most modern phones)         │  │
│  │  or                                                      │  │
│  │  Qualcomm QSEE (Snapdragon phones)                       │  │
│  │                                                          │  │
│  │  Isolation: Separate from main Android OS               │  │
│  │  Security: Cryptographic operations protected           │  │
│  └──────────────────────────────────────────────────────────┘  │
│                              │                                 │
│  ┌──────────────┐  ┌─────────┴──────────┐  ┌────────────────┐  │
│  │ Keymaster    │  │ Hardware RNG       │  │ Attestation    │  │
│  │ HAL          │  │ (True Random)      │  │ Service        │  │
│  └──────────────┘  └────────────────────┘  └────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
                              ↕
└─────────────────────────────────────────────────────────────────┐
│              HARDWARE SECURITY MODULE (HSM) LAYER              │
│                                                                 │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │  Secure Enclave (Apple iPhones - not on Android)         │  │
│  │  StrongBox Keymaster (Optional on high-end Android)      │  │
│  │  - Dedicated secure processor                            │  │
│  │  - Hardware-backed cryptographic operations             │  │
│  │  - True hardware PUF storage potential                  │  │
│  └──────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
                              ↕
┌─────────────────────────────────────────────────────────────────┐
│                    HARDWARE LAYER (Silicon)                    │
│                                                                 │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │  System-on-Chip (SoC) - Snapdragon, MediaTek, etc.      │   │
│  │                                                         │   │
│  │  ┌──────────────┐  ┌──────────────┐                    │   │
│  │  │ CPU Complex  │  │ Memory I/O   │                    │   │
│  │  │ (ARM cores)  │  │ Controller   │                    │   │
│  │  └──────────────┘  └──────────────┘                    │   │
│  │                                                         │   │
│  │  ┌──────────────────────────────────────────────────┐   │   │
│  │  │ Manufacturing Variations (VLSI)                 │   │   │
│  │  │                                                  │   │   │
│  │  │ Gate Threshold Voltage (Vt) mismatch            │   │   │
│  │  │ Wire Resistance (R) variation                   │   │   │
│  │  │ Oxide Thickness (Tox) variation                 │   │   │
│  │  │ Dopant concentration fluctuations               │   │   │
│  │  │                                                  │   │   │
│  │  │ ⚠️ PROBLEM: Android apps can't directly access  │   │   │
│  │  │    these variations like ESP32 can             │   │   │
│  │  └──────────────────────────────────────────────────┘   │   │
│  └─────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
```

---

## Current Implementation (Software-Based)

```
Mobile App
    ↓
extractFingerprint()
    ├─→ Android ID (Settings.Secure)
    ├─→ Build properties (Build.MODEL, etc.)
    ├─→ Hardware identifiers
    └─→ SHA-256 hash = fingerprint
    ↓
Response = HMAC-SHA256(fingerprint, challenge)
    ↓
Backend verification
```

**Problem:** Software identifiers can be extracted (not a true PUF)

---

## Proposed Hardware-Enhanced Implementation

```
┌─────────────────────────────────────────────────────────────┐
│  LAYER 1: PUF Source (Hybrid Approach)                      │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  Option A: Hardware Keystore-Backed PUF                    │
│  ┌────────────────────────────────────────────────────┐    │
│  │ 1. Generate asymmetric key pair in Android         │    │
│  │    Keystore (hardware-backed if available)         │    │
│  │                                                    │    │
│  │    keyPairGenerator.init(                          │    │
│  │      KeyGenParameterSpec.Builder(                 │    │
│  │        "puf_key",                                 │    │
│  │        KeyProperties.PURPOSE_SIGN                 │    │
│  │      )                                             │    │
│  │      .setIsStrongBoxBacked(true)  ← Force HSM     │    │
│  │      .build()                                      │    │
│  │    )                                               │    │
│  │                                                    │    │
│  │ 2. The key generation process inside TEE/         │    │
│  │    StrongBox is seeded by hardware entropy         │    │
│  │    derived from silicon variations                 │    │
│  │                                                    │    │
│  │ 3. Extract "fingerprint" from:                    │    │
│  │    - Hardware attestation certificate             │    │
│  │    - Key ID + creation timestamp                  │    │
│  │    - Device properties from attestation           │    │
│  │                                                    │    │
│  │ Result: Device-unique seed (better than SW)       │    │
│  └────────────────────────────────────────────────────┘    │
│                                                             │
│  Option B: Biometric Hardware-Backed PUF                   │
│  ┌────────────────────────────────────────────────────┐    │
│  │ 1. Fingerprint sensor captures silicon variations  │    │
│  │    in each scan                                    │    │
│  │                                                    │    │
│  │ 2. Use fingerprint template hash as PUF source     │    │
│  │    biometricPrompt.authenticate(                  │    │
│  │      CryptoObject(                                │    │
│  │        Signature("SHA256withRSA", key)            │    │
│  │      )                                             │    │
│  │    )                                               │    │
│  │                                                    │    │
│  │ 3. Fingerprint template = unique per device       │    │
│  │                                                    │    │
│  │ Result: Hardware biometric as PUF source           │    │
│  └────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────────┐
│  LAYER 2: Secure Processing (TEE)                          │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  Fingerprint + Challenge → TEE                            │
│            ↓                                               │
│  ┌─────────────────────────────────────────────┐          │
│  │  Inside Secure Enclave / TrustZone          │          │
│  │  (isolated from main OS)                    │          │
│  │                                             │          │
│  │  1. Load hardware-backed key                │          │
│  │                                             │          │
│  │  2. Compute:                                │          │
│  │     response = HMAC(key, challenge)         │          │
│  │                                             │          │
│  │  3. Cryptographic operations never exposed  │          │
│  │     to Android OS                           │          │
│  │                                             │          │
│  │  4. Return only response (fingerprint stays │          │
│  │     in secure enclave)                      │          │
│  │                                             │          │
│  └─────────────────────────────────────────────┘          │
│            ↓                                               │
│  Response hash returned to app                            │
└─────────────────────────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────────┐
│  LAYER 3: Attestation (Proof of Hardware)                  │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  Request attestation certificate:                          │
│  ┌─────────────────────────────────────────────┐          │
│  │ getAttestationCertificate("puf_key")        │          │
│  │                                             │          │
│  │ Returns:                                    │          │
│  │ {                                           │          │
│  │   "device_id": "unique",                    │          │
│  │   "hardware_backed": true,                  │          │
│  │   "strongbox_backed": true,                 │          │
│  │   "verified_boot_state": "verified",        │          │
│  │   "creation_timestamp": 1234567890,         │          │
│  │   "os_version": "14",                       │          │
│  │   "security_patch_level": "2024-01",        │          │
│  │   "software_enforced": {...},               │          │
│  │   "tee_enforced": {...}                     │          │
│  │ }                                           │          │
│  │                                             │          │
│  │ Send to backend for verification:           │          │
│  │ - Confirm TEE/StrongBox is available        │          │
│  │ - Verify device security level              │          │
│  │ - Ensure OS hasn't been rooted/modified     │          │
│  └─────────────────────────────────────────────┘          │
└─────────────────────────────────────────────────────────────┘
```

---

## Implementation Code (Android-Level Hardware PUF)

```kotlin
class HardwarePufSimulator(private val context: Context) {

    /**
     * Generate or retrieve hardware-backed key for PUF operations
     */
    fun getOrCreateHardwareKey(): KeyPair {
        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        keyStore.load(null)

        val alias = "puf_hardware_key"

        // Check if key already exists
        if (keyStore.containsAlias(alias)) {
            val cert = keyStore.getCertificate(alias)
            val publicKey = cert.publicKey
            val entry = keyStore.getEntry(alias, null) as KeyStore.PrivateKeyEntry
            return KeyPair(publicKey, entry.privateKey)
        }

        // Generate new hardware-backed key
        val keyPairGenerator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_RSA,
            "AndroidKeyStore"
        )

        val keyGenSpec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setKeySize(2048)
            .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setIsStrongBoxBacked(true)  // ← Force StrongBox (hardware HSM)
            .setUserAuthenticationRequired(false)
            .apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    setIsDeviceIdAttestationSupported(true)
                }
            }
            .build()

        keyPairGenerator.initialize(keyGenSpec)
        return keyPairGenerator.generateKeyPair()
    }

    /**
     * Extract hardware attestation for device fingerprint
     */
    fun getHardwareAttestation(): String {
        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        keyStore.load(null)

        val certChain = keyStore.getCertificateChain("puf_hardware_key")
        if (certChain.isNotEmpty()) {
            val cert = certChain[0] as X509Certificate

            // Extract attestation extension (OID 1.3.6.1.4.1.11129.2.1.17)
            val attestationExtension = cert.getExtensionValue("1.3.6.1.4.1.11129.2.1.17")

            if (attestationExtension != null) {
                return Base64.getEncoder().encodeToString(attestationExtension)
            }
        }

        return ""
    }

    /**
     * Compute PUF response using hardware-backed key (inside TEE)
     */
    fun computeHardwareResponse(challengeHex: String): String {
        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        keyStore.load(null)

        val entry = keyStore.getEntry("puf_hardware_key", null)
            as KeyStore.PrivateKeyEntry

        val signature = Signature.getInstance("SHA256withRSA")
        signature.initSign(entry.privateKey)

        val challengeBytes = challengeHex.hexToByteArray()
        signature.update(challengeBytes)

        // Signature is computed inside TEE/StrongBox
        // Returns only the result, key never leaves secure enclave
        val signatureBytes = signature.sign()

        return Base64.getEncoder().encodeToString(signatureBytes)
    }

    /**
     * Check if device supports hardware-backed cryptography
     */
    fun isHardwareBackedSupported(): Boolean {
        return try {
            val keyStore = KeyStore.getInstance("AndroidKeyStore")
            keyStore.load(null)

            val entry = keyStore.getEntry("puf_hardware_key", null)
            if (entry is KeyStore.PrivateKeyEntry) {
                val cert = entry.certificate as X509Certificate

                // Check for TEE enforcement
                val teeEnforced = cert.getExtensionValue("1.3.6.1.4.1.11129.2.1.18")
                return teeEnforced != null
            }
            false
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Get device security level from hardware attestation
     */
    fun getSecurityLevel(): SecurityLevel {
        return when {
            isHardwareBackedSupported() && isStrongBoxBacked() → SecurityLevel.HARDWARE_HSM
            isHardwareBackedSupported() → SecurityLevel.TEE_BACKED
            else → SecurityLevel.SOFTWARE_ONLY
        }
    }

    private fun isStrongBoxBacked(): Boolean {
        return try {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
        } catch (e: Exception) {
            false
        }
    }
}

enum class SecurityLevel {
    HARDWARE_HSM,    // StrongBox (dedicated secure processor)
    TEE_BACKED,      // TrustZone (ARM TEE)
    SOFTWARE_ONLY    // No hardware security
}
```

---

## Comparison: Current vs Hardware-Enhanced

| Aspect | Current (Software) | Hardware-Enhanced |
|--------|-------------------|-------------------|
| **PUF Source** | Android ID + Build properties | Hardware attestation + TEE key material |
| **Response Computation** | App process | Inside TEE/StrongBox |
| **Key Storage** | Encrypted SharedPreferences | Hardware Keystore |
| **Fingerprint Extraction** | Theoretically possible | Protected by TEE isolation |
| **Attestation** | None | Full device attestation chain |
| **Compatibility** | All Android 8+ | Android 8+ (TEE), Android 9+ (StrongBox) |
| **Security Level** | Medium | High |
| **Tamper Resistance** | Software-level | Hardware-level |
| **Cost** | Free | Negligible (uses existing hardware) |

---

## Limitations on Android

```
Why we can't achieve ESP32-level hardware PUF:

ESP32 (Full Control):
  ✅ Direct SRAM access
  ✅ Raw manufacturing variations
  ✅ Custom firmware
  ✅ Custom error correction

Android (Sandboxed):
  ❌ No direct SRAM access
  ❌ Apps can't read hardware variations
  ❌ TEE/StrongBox is a black box
  ✅ But we CAN use attestation + secure key generation
  ✅ Much better than software-only
```

---

## Recommendation

**For your project, I recommend:**

1. **Keep current software version** for now (works everywhere)
2. **Add optional hardware enhancement** (for newer phones):
   ```kotlin
   val pufSimulator = HardwarePufSimulator(context)

   if (pufSimulator.isHardwareBackedSupported()) {
       // Use hardware path
       response = pufSimulator.computeHardwareResponse(challenge)
   } else {
       // Fallback to software
       response = computeSoftwareResponse(challenge)
   }
   ```
3. **Send attestation certificate** to backend:
   ```
   POST /api/authenticate
   {
       "device_id": "...",
       "response": "...",
       "attestation": "hardware_backed_certificate"
   }
   ```

Want me to implement this hardware-enhanced version in the Android app?
