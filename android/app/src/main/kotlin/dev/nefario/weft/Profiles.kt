package dev.nefario.weft

import android.content.Context
import android.content.Intent
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * A stored profile: its file's name, its name (the network's for an
 * enrolled one, else the certificate's, until the user renames it), and
 * whether it's enrolled.
 */
data class Profile(val id: String, val name: String, val enrolled: Boolean)

/** A notice from an enrollment server. [time]: Unix seconds. */
data class Notice(val id: Long, val time: Long, val text: String)

/**
 * Profiles, in the app's private storage, encrypted (AES-GCM) with a key in
 * the Android Keystore, which never leaves it: a copy of the files is
 * useless elsewhere. Used by the app and by the VPN service, in separate
 * processes, so everything is read from the files every time.
 *
 * An enrolled profile has the local part of its configuration (`$id.bin`)
 * and the enrollment's state (`$id.state`, holding the key), which only
 * the VPN service changes (its enrollment threads). Its notices, whether
 * the user has to sign in again, and the user's decisions on its network's
 * routes, DNS zones and segments, and whether it's a machine (`$id.routes`), are kept beside them.
 */
class Profiles(private val context: Context) {
    private val dir = File(context.filesDir, "profiles").apply { mkdirs() }
    /** The profile to connect to: the last one chosen (also for always-on VPN). */
    private val selectedFile = File(context.filesDir, "selected")

    fun list(): List<Profile> =
        dir.listFiles { f -> f.name.endsWith(".name") }.orEmpty()
            .map {
                val id = it.name.removeSuffix(".name")
                Profile(id, it.readText(), File(dir, "$id.state").exists())
            }
            .sortedBy { it.name.lowercase() }

    /** Checks the profile ([Weft.inspect] throws if it's invalid) and stores it. */
    fun add(text: String): Profile {
        val name = Weft.inspect(text, null, null).name
        return store(name, text, null, null)
    }

    /**
     * Stores a new enrollment's profile, with its [state]: named after the
     * network. [machine]: the user enrolled it as one.
     */
    fun addEnrolled(state: String, machine: Boolean): Profile {
        val profile = Weft.defaultProfile()
        val name = Weft.summary(state).network.ifBlank { Weft.inspect(profile, state, null).name }
        return store(name, profile, state, if (machine) Weft.machineDecisions() else null)
    }

    /** Gives the profile [id] another name, only here (the server never sees it). */
    fun rename(id: String, name: String) {
        File(dir, "$id.name").writeText(name)
        changed()
    }

    private fun store(name: String, profile: String, state: String?, routes: String?): Profile {
        val id = UUID.randomUUID().toString()
        File(dir, "$id.bin").writeBytes(encrypt(profile.toByteArray()))
        routes?.let { setRoutes(id, it) }
        state?.let { writeState(id, it) }
        File(dir, "$id.name").writeText(name)
        if (selected() == null) select(id)
        return Profile(id, name, state != null)
    }

    fun read(id: String): String = String(decrypt(File(dir, "$id.bin").readBytes()))

    /** An enrolled profile's state; null if it isn't enrolled. */
    fun state(id: String): String? =
        File(dir, "$id.state").takeIf { it.exists() }?.let { String(decrypt(it.readBytes())) }

    fun writeState(id: String, state: String) = replace(id, "state", state)

    /** Replaces the file atomically (a new file, renamed over the old one). */
    private fun replace(id: String, suffix: String, text: String) {
        val temporary = File(dir, "$id.$suffix.tmp")
        temporary.outputStream().use {
            it.write(encrypt(text.toByteArray()))
            it.fd.sync()
        }
        if (!temporary.renameTo(File(dir, "$id.$suffix"))) {
            throw java.io.IOException("can't replace the profile's $suffix file")
        }
        changed()
    }

    /** The profile's own inbound firewall rules. */
    fun rules(id: String): List<InboundRule> = InboundRule.parse(Weft.inboundRules(read(id)))

    /** Adds an inbound rule (see [Weft.addInboundRule]); throws if it isn't one. */
    fun addRule(id: String, proto: String, port: String?, groups: String?) =
        replace(id, "bin", Weft.addInboundRule(read(id), proto, port, groups))

    /** Removes the rule at [index] in [rules]. */
    fun removeRule(id: String, index: Int) = replace(id, "bin", Weft.removeInboundRule(read(id), index))

    /** Tells the app (in the other process, too) that a profile's files changed. */
    private fun changed() {
        context.sendBroadcast(Intent(State.ACTION_CHANGED).setPackage(context.packageName))
    }

    /**
     * The user's decisions on what an enrolled profile's network offers
     * (see [Weft.decide]); null before the first.
     */
    fun routes(id: String): String? =
        File(dir, "$id.routes").takeIf { it.exists() }?.let { String(decrypt(it.readBytes())) }

    fun setRoutes(id: String, routes: String) {
        File(dir, "$id.routes").writeBytes(encrypt(routes.toByteArray()))
        changed()
    }

    /**
     * The routes, DNS zones and segments an enrolled profile's network
     * offers, and what became of them; empty for one that isn't enrolled (or can't be
     * read).
     */
    fun offers(id: String): List<Offer> = runCatching {
        val state = state(id) ?: return emptyList()
        Offer.parse(Weft.offers(read(id), state, routes(id)))
    }.getOrDefault(emptyList())

    /** The names of those the user hasn't decided on. */
    fun undecided(id: String): Set<String> =
        offers(id).filter { it.state == Offer.UNDECIDED }.map { it.name }.toSet()

    /** Accepts (or rejects) [names] (see [Offer.name]) from now on. */
    fun decide(id: String, names: List<String>, accept: Boolean) {
        setRoutes(id, Weft.decide(routes(id), names.toTypedArray(), accept))
    }

    /** Whether the enrollment server wants the user to sign in again. */
    fun reauth(id: String): Boolean = File(dir, "$id.reauth").exists()

    fun setReauth(id: String, needed: Boolean) {
        val file = File(dir, "$id.reauth")
        if (needed) file.writeText("") else file.delete()
        changed()
    }

    /** The notices, newest first. */
    fun notices(id: String): List<Notice> {
        val file = File(dir, "$id.notices").takeIf { it.exists() } ?: return emptyList()
        val array = runCatching { JSONArray(String(decrypt(file.readBytes()))) }.getOrNull() ?: return emptyList()
        return (0 until array.length()).map {
            val o = array.getJSONObject(it)
            Notice(o.getLong("id"), o.getLong("time"), o.getString("text"))
        }
    }

    /** Keeps a notice (the newest [MAX_NOTICES]); false if it was known already. */
    fun addNotice(id: String, notice: Notice): Boolean {
        val notices = notices(id)
        if (notices.any { it.id == notice.id }) return false
        val array = JSONArray()
        for (n in (listOf(notice) + notices).take(MAX_NOTICES)) {
            array.put(JSONObject().put("id", n.id).put("time", n.time).put("text", n.text))
        }
        File(dir, "$id.notices").writeBytes(encrypt(array.toString().toByteArray()))
        changed()
        return true
    }

    fun delete(id: String) {
        for (suffix in listOf("bin", "bin.tmp", "state", "state.tmp", "name", "reauth", "notices", "routes")) {
            File(dir, "$id.$suffix").delete()
        }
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
        const val MAX_NOTICES = 32
    }
}
