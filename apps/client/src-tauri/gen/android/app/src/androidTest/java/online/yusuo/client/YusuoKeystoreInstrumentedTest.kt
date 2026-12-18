package online.yusuo.client

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyStore
import java.util.UUID

/**
 * On-device instrumentation tests for [YusuoKeystore] (real Android Keystore / StrongBox).
 *
 * No emulator/device is available in the local build environment, so these are compiled locally
 * where possible but must be executed on a real device or emulator:
 * `cd apps/client/src-tauri/gen/android && .\gradlew.bat :app:connectedDebugAndroidTest`.
 *
 * StrongBox fallback itself cannot be forced from a test; both StrongBox and TEE devices satisfy
 * the round-trip/tamper assertions, and the alias/format assertions are independent of the backend.
 */
@RunWith(AndroidJUnit4::class)
class YusuoKeystoreInstrumentedTest {
    private fun uniqueName(prefix: String = "it"): String =
        prefix + "_" + UUID.randomUUID().toString().replace("-", "")

    @Test
    fun encryptDecryptRoundTripsWithVersionedBlobAndFreshIv() {
        val name = uniqueName()
        val plaintext = "Yusuo Android Keystore instrumentation test secret".toByteArray(Charsets.UTF_8)
        val first = YusuoKeystore.encrypt(name, plaintext)
        val second = YusuoKeystore.encrypt(name, plaintext)

        assertEquals("blob version", 1, first[0].toInt())
        assertEquals("version + IV + GCM tag + plaintext", 1 + 12 + 16 + plaintext.size, first.size)
        assertFalse("each encryption must use a fresh IV", first.contentEquals(second))
        assertFalse(
            "IV/ciphertext must differ between encryptions",
            first.copyOfRange(1, 13).contentEquals(second.copyOfRange(1, 13)),
        )
        assertArrayEquals(plaintext, YusuoKeystore.decrypt(name, first))
        assertArrayEquals(plaintext, YusuoKeystore.decrypt(name, second))

        // Alias convention: yusuo_v1_<name>; key must exist in AndroidKeyStore.
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        assertTrue(store.containsAlias("yusuo_v1_$name"))
    }

    @Test
    fun decryptRejectsTamperingWrongNameAndMalformedBlobs() {
        val name = uniqueName()
        val plaintext = "authenticated plaintext".toByteArray(Charsets.UTF_8)
        val blob = YusuoKeystore.encrypt(name, plaintext)

        // Tamper with the GCM tag: authentication must fail.
        val tamperedTag = blob.copyOf()
        tamperedTag[tamperedTag.lastIndex] =
            (tamperedTag[tamperedTag.lastIndex].toInt() xor 0x01).toByte()
        assertThrows(Exception::class.java) { YusuoKeystore.decrypt(name, tamperedTag) }

        // Tamper with the ciphertext body.
        val tamperedBody = blob.copyOf()
        tamperedBody[13] = (tamperedBody[13].toInt() xor 0x01).toByte()
        assertThrows(Exception::class.java) { YusuoKeystore.decrypt(name, tamperedBody) }

        // Tamper with the IV.
        val tamperedIv = blob.copyOf()
        tamperedIv[1] = (tamperedIv[1].toInt() xor 0x01).toByte()
        assertThrows(Exception::class.java) { YusuoKeystore.decrypt(name, tamperedIv) }

        // Wrong logical name uses a different key and must fail; decrypt must not create the missing key.
        val otherName = uniqueName()
        assertThrows(Exception::class.java) { YusuoKeystore.decrypt(otherName, blob) }
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        assertFalse(store.containsAlias("yusuo_v1_$otherName"))

        // Version/length validation.
        val badVersion = blob.copyOf()
        badVersion[0] = 2
        assertThrows(IllegalArgumentException::class.java) { YusuoKeystore.decrypt(name, badVersion) }
        assertThrows(IllegalArgumentException::class.java) { YusuoKeystore.decrypt(name, ByteArray(0)) }
        assertThrows(IllegalArgumentException::class.java) {
            YusuoKeystore.decrypt(name, ByteArray(1 + 12 + 15))
        }
    }

    @Test
    fun decryptRejectsMissingKeyAndInvalidInputs() {
        val name = uniqueName()
        // Well-formed version/length but no key: must throw rather than create a key.
        val wellFormedBlob = ByteArray(1 + 12 + 16).also { it[0] = 1 }
        assertThrows(Exception::class.java) { YusuoKeystore.decrypt(name, wellFormedBlob) }
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        assertFalse(store.containsAlias("yusuo_v1_$name"))

        assertThrows(IllegalArgumentException::class.java) {
            YusuoKeystore.encrypt("Bad-Name", byteArrayOf(1))
        }
        assertThrows(IllegalArgumentException::class.java) { YusuoKeystore.encrypt("", byteArrayOf(1)) }
        assertThrows(IllegalArgumentException::class.java) { YusuoKeystore.encrypt(name, ByteArray(0)) }
    }

    @Test
    fun keyPersistsAcrossKeyStoreInstances() {
        val name = uniqueName("persist")
        val plaintext = byteArrayOf(0, 1, 2, 127, -128, -1)
        val blob = YusuoKeystore.encrypt(name, plaintext)
        // Fresh KeyStore instance simulates a later process/access; alias lookup must find the same key.
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        assertTrue(store.getKey("yusuo_v1_$name", null) is javax.crypto.SecretKey)
        assertArrayEquals(plaintext, YusuoKeystore.decrypt(name, blob))
    }
}
