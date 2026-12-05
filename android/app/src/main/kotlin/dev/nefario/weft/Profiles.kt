package dev.nefario.weft

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** A stored profile: its file's name, and the certificate's name. */
data class Profile(val id: String, val name: String)

/**
 * Profiles, in the app's private storage, encrypted (AES-GCM) with a key in
 * the Android Keystore, which never leaves it: a copy of the files is
 * useless elsewhere. Used by the app and by the VPN service, in separate
 * processes, so everything is read from the files every time.
 */
class Profiles(context: Context) {
    private val dir = File(context.filesDir, "profiles").apply { mkdirs() }
    /** The profile to connect to: the last one chosen (also for always-on VPN). */
    private val selectedFile = File(context.filesDir, "selected")

    fun list(): List<Profile> =
        dir.listFiles { f -> f.name.endsWith(".name") }.orEmpty()
            .map { Profile(it.name.removeSuffix(".name"), it.readText()) }
            .sortedBy { it.name.lowercase() }

    /** Checks the profile ([Weft.inspect] throws if it's invalid) and stores it. */
    fun add(text: String): Profile {
        val name = Weft.inspect(text).name
        val id = UUID.randomUUID().toString()
        File(dir, "$id.bin").writeBytes(encrypt(text.toByteArray()))
        File(dir, "$id.name").writeText(name)
        if (selected() == null) select(id)
        return Profile(id, name)
    }

    fun read(id: String): String = String(decrypt(File(dir, "$id.bin").readBytes()))

    fun delete(id: String) {
        File(dir, "$id.bin").delete()
        File(dir, "$id.name").delete()
        if (selected() == id) selectedFile.delete()
    }

    fun selected(): String? =
        selectedFile.takeIf { it.exists() }?.readText()?.takeIf { File(dir, "$it.bin").exists() }

    fun select(id: String) = selectedFile.writeText(id)

    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(KEY_ALIAS, null) as SecretKey?)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return generator.generateKey()
    }

    /** The 12-byte IV, then the ciphertext and tag. */
    private fun encrypt(plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key())
        return cipher.iv + cipher.doFinal(plain)
    }

    private fun decrypt(stored: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, stored, 0, 12))
        return cipher.doFinal(stored, 12, stored.size - 12)
    }

    private companion object {
        const val KEY_ALIAS = "profiles"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
