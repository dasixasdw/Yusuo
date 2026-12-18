package online.yusuo.client

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.annotation.Keep
import androidx.annotation.RequiresApi
import java.security.KeyStore
import java.security.ProviderException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Yusuo Android Keystore bridge.
 *
 * SECURITY:
 * - Keys are AES-256-GCM keys generated inside AndroidKeyStore and are never exported to app memory.
 * - Each logical secret gets its own alias ("yusuo_v1_<name>"); StrongBox is preferred on API 28+,
 *   with automatic fallback to TEE/regular AndroidKeyStore when StrongBox is unavailable.
 * - No user authentication is required and randomized encryption is mandatory, so callers never
 *   supply an IV and the platform generates a fresh 12-byte IV for every encryption.
 * - No plaintext, key material or exception detail is logged. Exception messages are fixed literals.
 * - Blob format (version 1): [version=1 (1 byte)][IV (12 bytes)][ciphertext || GCM tag (16 bytes)].
 */
@Keep
object YusuoKeystore {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS_PREFIX = "yusuo_v1_"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val KEY_SIZE_BITS = 256
    private const val GCM_TAG_BITS = 128
    private const val GCM_TAG_BYTES = GCM_TAG_BITS / 8
    private const val GCM_IV_BYTES = 12
    private const val BLOB_VERSION: Byte = 1
    private const val BLOB_OVERHEAD_BYTES = 1 + GCM_IV_BYTES + GCM_TAG_BYTES
    private const val MAX_NAME_LENGTH = 96

    /**
     * Encrypts [plaintext] with the per-name Android Keystore AES-256-GCM key.
     *
     * Returns the versioned blob `[version=1][12B IV][ciphertext+tag]`. The key is created on first
     * use, preferring StrongBox on API 28+ and falling back to TEE/regular AndroidKeyStore.
     */
    @JvmStatic
    @Synchronized
    fun encrypt(name: String, plaintext: ByteArray): ByteArray {
        validateName(name)
        require(plaintext.isNotEmpty()) { "keystore plaintext must not be empty" }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey(name))
        val iv = cipher.iv
        require(iv.size == GCM_IV_BYTES) { "unexpected GCM IV length" }
        val ciphertext = cipher.doFinal(plaintext)
        val blob = ByteArray(1 + GCM_IV_BYTES + ciphertext.size)
        blob[0] = BLOB_VERSION
        iv.copyInto(blob, destinationOffset = 1)
        ciphertext.copyInto(blob, destinationOffset = 1 + GCM_IV_BYTES)
        return blob
    }

    /**
     * Decrypts a blob produced by [encrypt] with the same [name].
     *
     * Validates the version/length and relies on GCM authentication; throws on any malformed,
     * truncated, tampered or wrong-key blob. Never creates a missing key.
     */
    @JvmStatic
    @Synchronized
    fun decrypt(name: String, ciphertext: ByteArray): ByteArray {
        validateName(name)
        require(ciphertext.size >= BLOB_OVERHEAD_BYTES) { "keystore blob too short" }
        require(ciphertext[0] == BLOB_VERSION) { "unsupported keystore blob version" }
        val iv = ciphertext.copyOfRange(1, 1 + GCM_IV_BYTES)
        val body = ciphertext.copyOfRange(1 + GCM_IV_BYTES, ciphertext.size)
        val key = loadKey(name) ?: throw IllegalStateException("keystore key unavailable")
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        return cipher.doFinal(body)
    }

    private fun validateName(name: String) {
        require(
            name.isNotEmpty() &&
                name.length <= MAX_NAME_LENGTH &&
                name.all { it in 'a'..'z' || it in '0'..'9' || it == '_' }
        ) { "invalid keystore secret name" }
    }

    private fun aliasFor(name: String): String = KEY_ALIAS_PREFIX + name

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).also { it.load(null) }

    private fun loadKey(name: String): SecretKey? {
        val key = keyStore().getKey(aliasFor(name), null)
        return key as? SecretKey
    }

    @Synchronized
    private fun getOrCreateKey(name: String): SecretKey {
        val alias = aliasFor(name)
        val existing = keyStore().getKey(alias, null)
        if (existing is SecretKey) return existing
        if (existing != null) throw IllegalStateException("keystore entry is not a secret key")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val strongBoxKey = tryGenerateStrongBoxKey(alias)
            if (strongBoxKey != null) return strongBoxKey
        }
        // StrongBox unavailable (or API < 28): TEE-backed or regular AndroidKeyStore key.
        return generateKey(alias, useStrongBox = false)
    }

    /**
     * Attempts StrongBox-backed key generation on API 28+.
     *
     * Returns null when StrongBox is unavailable so the caller can retry on TEE/regular
     * AndroidKeyStore. Some OEM providers wrap StrongBoxUnavailableException in a ProviderException
     * or report other StrongBox-specific provider failures; any ProviderException from the
     * StrongBox-preferred attempt falls back once to TEE/regular AndroidKeyStore. If that retry
     * also fails, its exception propagates and the caller fails closed.
     */
    @RequiresApi(Build.VERSION_CODES.P)
    private fun tryGenerateStrongBoxKey(alias: String): SecretKey? {
        return try {
            generateKey(alias, useStrongBox = true)
        } catch (_: StrongBoxUnavailableException) {
            deleteAliasQuietly(alias)
            null
        } catch (_: ProviderException) {
            deleteAliasQuietly(alias)
            null
        }
    }

    /** Best-effort cleanup of a partially created alias after a failed StrongBox attempt. */
    private fun deleteAliasQuietly(alias: String) {
        try {
            keyStore().deleteEntry(alias)
        } catch (_: Exception) {
            // Ignore cleanup failure; the following TEE key generation remains authoritative.
        }
    }

    private fun generateKey(alias: String, useStrongBox: Boolean): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(KEY_SIZE_BITS)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(false)
        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        generator.init(builder.build())
        return generator.generateKey()
    }
}
