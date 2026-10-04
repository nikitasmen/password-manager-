package dev.pwvault

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import kotlinx.coroutines.delay
import java.io.File
import org.json.JSONObject
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

private const val PAIR_PORT = 8444 // PROTOCOL.md §9

enum class Screen { Pair, Unlock, Vault, Merge }

/**
 * A host this phone is paired with (PROTOCOL.md §6): server.der, device.der and host.json (address, role, the
 * Keystore alias of this phone's key for it) in filesDir/hosts/<id prefix>/.
 */
data class PhoneHost(val id: String, val address: String, val role: Role, val dir: File, val alias: String, val store: EspStore)

/**
 * App state lives here, not in the activity, so a rotation keeps it. Every vault call runs on one worker thread, in
 * order. Files (filesDir): vault.json, sync.json, pin.json, bio.json, and hosts/ (PhoneHost); each host's device
 * key is in the Android Keystore and never leaves it.
 *
 * Standalone (off by default, chosen on the pair screen) is a local-only vault with no board; pairing later syncs
 * it to the board. The demo build (applicationIdSuffix .demo) is always standalone, with its own vault, and allows
 * screenshots, for working on the UI without the board or the real vault.
 */
object App {
    private lateinit var dir: File
    private lateinit var prefs: SharedPreferences
    private var vault: Vault? = null
    private val worker = Executors.newSingleThreadExecutor()
    val pinFile get() = File(dir, "pin.json")
    val bioFile get() = File(dir, "bio.json")
    private val main = Handler(Looper.getMainLooper())
    val deviceName get() = prefs.getString("name", "phone").orEmpty()
    val paired get() = vault != null
    val hasBoard get() = hosts.isNotEmpty()
    val pinHost get() = hosts.firstOrNull { it.role == Role.Dedicated } // the only kind that offers PINs (§11)
    /** The host pin.json's PIN unlocks with (not necessarily the best one); null: no PIN to offer. */
    val pinHostOfFile get() = pinHostId(pinFile, hosts.filter { it.role == Role.Dedicated }.map { it.id })
        ?.let { id -> hosts.find { it.id == id } }
    var hosts by mutableStateOf(listOf<PhoneHost>()) // best role first
    var hostStatus by mutableStateOf(mapOf<String, Vault.Sync>()) // host id -> its last sync

    var screen by mutableStateOf(Screen.Pair)
    var hasVault by mutableStateOf<Boolean?>(null) // null = not checked yet
    var sync by mutableStateOf(Vault.Sync.Disabled)
    var syncedAt by mutableStateOf<Long?>(null)
    var syncError by mutableStateOf("")
    var busy by mutableStateOf(false)
    var syncing by mutableStateOf(false)
    var pairing by mutableStateOf(false)
    var message by mutableStateOf("") // what went wrong, and what to do about it
    var notice by mutableStateOf("") // what just worked
    var items by mutableStateOf(listOf<Credential>())
    var bioOn by mutableStateOf(false) // fingerprint unlock is set up (bio.json)
    var entryAlg by mutableStateOf(Alg.AES) // the vault's cipher for new entries (§3 entry_alg), on every device
        private set
    var theme by mutableStateOf(Theme.System)
        private set
    var update by mutableStateOf<Release?>(null) // a newer release with an APK
    var updating by mutableStateOf<Int?>(null) // download progress, %
    var storage by mutableStateOf("") // the board's flash use, for Settings
    var merge by mutableStateOf<MergePlan?>(null) // read from the board, being reviewed on the Merge screen
    val keepPhone = mutableStateListOf<Boolean>() // one per merge conflict decided so far: true = this phone's copy
    private var setup: BoardSetup? = null // on the board's Wi-Fi setup hotspot
    var setupNetworks by mutableStateOf<List<String>?>(null) // what the board sees, while on its hotspot

    /** System -> Light -> Dark -> System, remembered across launches. */
    fun nextTheme() {
        theme = Theme.entries[(theme.ordinal + 1) % Theme.entries.size]
        prefs.edit().putString("theme", theme.name).apply()
    }

    fun init(ctx: Context) {
        if (::dir.isInitialized) return
        dir = ctx.filesDir
        prefs = ctx.getSharedPreferences("pwvault", Context.MODE_PRIVATE)
        bioOn = bioFile.exists()
        theme = Theme.entries.firstOrNull { it.name == prefs.getString("theme", null) } ?: Theme.System
        load()
    }

    internal fun keystore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    internal fun newDeviceKey(alias: String): KeyPair =
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run {
            initialize(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA384,
                        KeyProperties.DIGEST_SHA512)
                    .build(),
            )
            generateKeyPair()
        }

    private fun keyOf(alias: String?) = alias?.let { keystore().getKey(it, null) as? PrivateKey }

    private fun saveHost(d: File, server: ByteArray, cert: ByteArray, address: String, role: Role, alias: String) {
        d.mkdirs()
        File(d, "server.der").writeBytes(server)
        File(d, "device.der").writeBytes(cert)
        File(d, "host.json").writeText(JSONObject().put("address", address).put("role", role.name.lowercase())
            .put("alias", alias).toString())
    }

    /** A pairing from before hosts/ (at the top of filesDir, prefs "host"/"alias") moves there once. */
    private fun moveFirstHost() {
        val alias = prefs.getString("alias", null) ?: return
        val server = File(dir, "server.der")
        val cert = File(dir, "device.der")
        if (!server.exists() || !cert.exists()) return
        saveHost(File(dir, "hosts/${sha256(server.readBytes()).hex().take(16)}"), server.readBytes(), cert.readBytes(),
            prefs.getString("host", "").orEmpty(), Role.Dedicated, alias)
        prefs.edit().remove("alias").remove("host").commit()
        server.delete()
        cert.delete()
    }

    private fun load() {
        val found = mutableListOf<PhoneHost>()
        if (!BuildConfig.DEMO) {
            moveFirstHost()
            File(dir, "hosts").listFiles()?.forEach { d ->
                runCatching { // one broken folder must not hide the others
                    val j = JSONObject(File(d, "host.json").readText())
                    val key = keyOf(j.getString("alias")) ?: return@runCatching
                    val (h, p) = parseHost(j.getString("address"))
                    val server = File(d, "server.der").readBytes()
                    found += PhoneHost(sha256(server).hex(), j.getString("address"), roleOf(j.getString("role")), d,
                        j.getString("alias"), EspStore(h, p, parseCert(server), key, parseCert(File(d, "device.der").readBytes())))
                }
            }
        }
        hosts = found.sortedWith(compareBy({ it.role }, { it.id }))
        // A pin.json from before PINs named their host is today's PIN host's: say so, so a second board can't change that
        pinHost?.let { h ->
            runCatching {
                val j = JSONObject(pinFile.readText())
                if (j.optString("host").isEmpty()) pinFile.writeText(j.put("host", h.id).toString())
            }
        }
        if (hosts.isEmpty() && !BuildConfig.DEMO && !prefs.getBoolean("standalone", false)) return
        vault = Vault(LocalStore(File(dir, "vault.json")), hosts.map { Host(it.id, it.role, it.store) }, File(dir, "sync.json"))
        hasVault = null
        screen = Screen.Unlock
    }

    private fun run(task: () -> Unit) {
        busy = true
        message = ""
        notice = ""
        worker.execute {
            try {
                task()
            } catch (e: Exception) {
                message = e.message ?: e.toString()
            } finally {
                busy = false
                syncing = false
                pairing = false
            }
        }
    }

    private fun showStatus() {
        val v = vault ?: return
        sync = v.status
        syncError = v.error
        hostStatus = v.hostStatus.associate { it.host.id to it.status }
        if (v.status == Vault.Sync.Ok) syncedAt = System.currentTimeMillis()
    }

    private fun opened() {
        hasVault = true // open now, whatever the last check said (a vault just created was "none" before)
        refreshed()
        screen = Screen.Vault
        if (System.currentTimeMillis() - prefs.getLong("updateCheckedAt", 0) > 24 * 3600_000L) checkUpdate(manual = false)
    }

    /** The vault's data after a sync; leaves the screen alone (a sync can finish while Pair or a sheet is up). */
    private fun refreshed() {
        items = vault!!.credentials()
        entryAlg = vault!!.entryCipher()
        showStatus()
    }

    /** Off the vault's worker: GitHub can be slow, and a vault call shouldn't wait behind it. */
    fun checkUpdate(manual: Boolean) {
        if (BuildConfig.DEMO) return
        Thread {
            try {
                val r = Updater.latest()
                prefs.edit().putLong("updateCheckedAt", System.currentTimeMillis()).apply()
                val newer = isNewerVersion(r.version, BuildConfig.VERSION_NAME)
                update = if (newer && r.apkUrl != null) r else null
                if (manual) notice = when {
                    newer && r.apkUrl == null -> "${r.version} is out, but has no Android build yet."
                    newer -> ""
                    else -> "pwvault ${BuildConfig.VERSION_NAME} is the latest version."
                }
            } catch (e: Exception) {
                if (manual) message = "Couldn't check for updates: ${e.message}"
            }
        }.start()
    }

    fun installUpdate(ctx: Context) {
        val r = update ?: return
        if (!Updater.canInstall(ctx)) {
            notice = "Allow pwvault to install updates, then tap Update again."
            ctx.startActivity(Updater.allowIntent(ctx))
            return
        }
        updating = 0
        Thread {
            try {
                Updater.install(ctx.applicationContext, r) { updating = it }
            } catch (e: Exception) {
                updating = null
                message = "The update didn't download: ${e.message}"
            }
        }.start()
    }

    fun check() = run {
        val exists = vault!!.exists()
        showStatus()
        hasVault = exists
    }

    fun pair(hostText: String, name: String, typed: String) {
        pairing = true
        run {
            val code = normalizePairCode(typed)
            if (code.isEmpty()) throw PairError("The code on the board has 16 characters. Check it and try again.")
            val alias = "device-${System.currentTimeMillis()}"
            val keys = newDeviceKey(alias)
            val (h, port) = parseHost(hostText)
            val p = try {
                pairWithBoard(h, if (port == 443) PAIR_PORT else port + 1, name, code, keys) // other hosts: port + 1
            } catch (e: Exception) {
                keystore().deleteEntry(alias)
                throw e
            }
            prefs.edit().putString("name", name).apply()
            addHost(hostText.trim(), alias, keys, p)
        }
    }

    /** §9's result, in hosts/<id prefix>/. Pairing a host again replaces this phone's key and files for it. */
    private fun addHost(address: String, alias: String, keys: KeyPair, p: Paired) {
        val id = sha256(p.server.encoded).hex()
        val (h, port) = parseHost(address)
        val store = EspStore(h, port, p.server, keys.private, p.cert)
        val role = try {
            store.info().role // also proves the host accepts the cert it just issued, before anything is saved
        } catch (e: Exception) {
            keystore().deleteEntry(alias)
            throw e
        }
        hosts.find { it.id == id }?.let { old -> // its PIN record went with the old pairing (§9)
            if (pinBelongsTo(pinFile, id, pinHost?.id)) pinFile.delete()
            keystore().deleteEntry(old.alias)
            vault?.removeHost(id)
            hosts = hosts - old
        }
        val d = File(dir, "hosts/${id.take(16)}")
        saveHost(d, p.server.encoded, p.cert.encoded, address, role, alias)
        hosts = (hosts + PhoneHost(id, address, role, d, alias, store)).sortedWith(compareBy({ it.role }, { it.id }))
        val v = vault ?: return load() // the first pairing: the vault comes with it
        v.addHost(Host(id, role, store))
        v.sync()
        if (v.unlocked) opened() else { showStatus(); screen = Screen.Unlock }
        notice = "Paired with $address."
    }

    /**
     * §10: this phone's files for the host, its cursors, and pin.json if the PIN is its. [revoke]: ask the host to
     * revoke this phone first (approved there); if that fails, nothing is forgotten.
     */
    fun forgetHost(h: PhoneHost, revoke: Boolean, done: () -> Unit) = run {
        if (revoke) try {
            h.store.revokeSelf()
        } catch (e: DeviceRevoked) { // it already refuses this phone: nothing left to revoke
        } catch (e: StoreUnavailable) {
            throw Exception("The host isn't reachable, so it can't revoke this phone. Forget it without revoking, " +
                "or try again on its network.")
        }
        if (pinBelongsTo(pinFile, h.id, pinHost?.id)) pinFile.delete()
        vault!!.removeHost(h.id)
        keystore().deleteEntry(h.alias)
        h.dir.deleteRecursively()
        hosts = hosts - h
        if (hosts.isEmpty()) prefs.edit().putBoolean("standalone", true).apply() // keeps working here, unpaired
        showStatus()
        notice = "Forgot ${h.address}."
        main.post(done)
    }

    fun startPair() {
        message = ""
        screen = Screen.Pair
    }

    /** Joins the board's setup hotspot, from its Wi-Fi QR, and reads the networks the board sees. */
    fun joinSetup(ctx: Context, ssid: String, pass: String) = run {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q)
            throw Exception("On this Android version, join $ssid in Wi-Fi settings and open http://192.168.4.1.")
        leaveSetup()
        val s = BoardSetup.join(ctx.applicationContext, ssid, pass)
        setup = s
        setupNetworks = try {
            s.networks()
        } catch (e: Exception) {
            val vpn = s.underVpn()
            leaveSetup()
            throw Exception(if (vpn) "A VPN on this phone keeps apps off other networks. Exclude pwvault from it (or " +
                "pause it) and try again." else "Joined the board's hotspot, but it didn't answer (${e.message}).")
        }
    }

    /** The board joins [ssid] and drops its hotspot; the phone goes back to its own network. */
    fun sendWifi(ssid: String, pass: String) = run {
        val s = setup ?: return@run
        s.send(ssid, pass)
        leaveSetup()
        notice = "The board is joining $ssid. Once its screen shows an IP, pair: press BOOT and scan its code. If it " +
            "shows \"wifi setup\" again, the password was wrong."
    }

    fun leaveSetup() {
        setup?.leave()
        setup = null
        setupNetworks = null
    }

    /** Back from the Pair screen without pairing: to the vault if it's open. */
    fun leavePair() {
        message = ""
        screen = if (vault?.unlocked == true) Screen.Vault else Screen.Unlock
    }

    /** No board: the vault stays on this phone until it's paired. */
    fun useStandalone() {
        prefs.edit().putBoolean("standalone", true).apply()
        message = ""
        load()
    }

    fun create(password: String, repeat: String) = run {
        require(password.isNotEmpty() && password == repeat) { "The two passwords don't match." }
        vault!!.create(password)
        opened()
    }

    fun unlock(password: String) = run {
        if (!vault!!.unlock(password)) throw Exception("That master password doesn't open this vault.")
        opened()
    }

    fun unlockPin(pin: String) = run {
        val h = pinHostOfFile ?: throw Exception("PIN unlock isn't set up here. Use the master password.")
        when (val r = unlockWithPin(vault!!, h.store, pinFile, pin, h.id)) {
            PinResult.Unlocked -> opened()
            is PinResult.Wrong -> message = if (r.left == 1) "Wrong PIN. 1 try left before the PIN is deleted."
                else "Wrong PIN. ${r.left} tries left."
            PinResult.Removed -> message = "The PIN was deleted after too many tries, or when this phone was paired " +
                "again. Unlock with the master password."
            is PinResult.Failed -> message = r.why
        }
    }

    fun setPin(master: String, pin: String, repeat: String, done: () -> Unit) = run {
        require(validPin(pin)) { "A PIN is 4 to 32 digits." }
        require(pin == repeat) { "The two PINs don't match." }
        val h = pinHost ?: throw Exception("PIN unlock needs a dedicated host, like the board.")
        setPin(vault!!, h.store, pinFile, master, pin, h.id)
        notice = "PIN set. Next time, unlock with it while the board is reachable."
        done()
    }

    /** Checks the master password, then the system asks for a fingerprint and the vault key is sealed with it. */
    fun enableFingerprint(ctx: Context, master: String, done: () -> Unit) = run {
        require(vault!!.verifyMasterPassword(master)) { "That master password doesn't open this vault." }
        val id = vault!!.vaultId()!!
        val key = vault!!.keyCopy()
        main.post {
            Biometric.enable(ctx, bioFile, id, key, done = {
                key.fill(0)
                bioOn = true
                notice = "Fingerprint unlock is on."
                done()
            }, failed = {
                key.fill(0)
                if (it.isNotEmpty()) message = "Fingerprint unlock wasn't turned on: $it"
            })
        }
    }

    fun disableFingerprint() {
        Biometric.disable(bioFile)
        bioOn = false
        notice = "Fingerprint unlock is off."
    }

    fun unlockFingerprint(ctx: Context) {
        message = ""
        val id = vault?.vaultId() ?: return
        Biometric.open(ctx, bioFile, id, done = { key ->
            run {
                val ok = vault!!.unlockWithKey(key)
                key.fill(0)
                if (!ok) throw Exception("Fingerprint unlock doesn't open this vault any more. Use the master password.")
                opened()
            }
        }, failed = {
            bioOn = bioFile.exists() // gone if the fingerprints changed
            if (it.isNotEmpty()) message = it
        })
    }

    fun removePin() {
        pinFile.delete()
        notice = "PIN removed. Unlock with the master password."
    }

    /** The board joined another network: same pairing, new address. Re-pairing would also delete the PIN. */
    fun setHost(host: PhoneHost, text: String, close: () -> Unit) {
        val (h, p) = parseHost(text)
        host.store.host = h
        host.store.port = p
        File(host.dir, "host.json").let { it.writeText(JSONObject(it.readText()).put("address", text.trim()).toString()) }
        hosts = hosts.map { if (it.id == host.id) it.copy(address = text.trim()) else it }
        close()
        syncNow()
    }

    fun startMerge() {
        message = ""
        notice = ""
        screen = Screen.Merge
    }

    fun planMerge(boardPassword: String) = run {
        merge = vault!!.planMerge(boardPassword) ?: throw Exception("That password doesn't open the board's vault.")
        keepPhone.clear()
    }

    fun cancelMerge() {
        merge?.boardKey?.fill(0)
        merge = null
        keepPhone.clear()
        message = ""
        if (screen == Screen.Merge) screen = Screen.Vault
    }

    fun applyMerge() = run {
        val plan = merge!!
        try {
            vault!!.applyMerge(plan, plan.conflicts.filterIndexed { i, _ -> keepPhone[i] })
        } catch (e: Exception) {
            if (!vault!!.unlocked) { merge = null; hasVault = null; screen = Screen.Unlock } // the vault was swapped
            throw e
        }
        plan.boardKey.fill(0)
        merge = null
        keepPhone.clear()
        val hadFingerprint = bioOn
        Biometric.disable(bioFile) // both sealed the old vault's key
        bioOn = false
        pinFile.delete()
        opened()
        notice = "Merged. From now on, unlock with the board vault's master password." +
            if (hadFingerprint) " Set up fingerprint unlock again in Settings." else ""
    }

    fun loadStorage(h: PhoneHost) = run {
        storage = ""
        storage = try {
            h.store.storage().text().removePrefix("Board storage: ")
        } catch (e: StoreUnavailable) {
            "Unknown while the board is offline"
        }
    }

    fun syncNow() {
        syncing = true
        run {
            vault!!.sync()
            refreshed()
        }
    }

    fun changeEntryAlg(alg: Alg) = run {
        vault!!.setEntryCipher(alg)
        opened()
    }

    fun save(c: Credential) = run {
        vault!!.put(c)
        opened()
    }

    fun delete(platform: String) = run {
        vault!!.remove(platform)
        opened()
        notice = "Deleted $platform."
    }

    fun noteAccess(c: Credential) = worker.execute { vault?.takeIf { it.unlocked }?.noteAccess(c) }

    // Queued behind any running unlock, so a vault opened while going to the background is locked again too
    fun lock() = worker.execute {
        vault?.lock()
        main.post { cancelMerge() }
        items = emptyList()
        message = ""
        notice = ""
        if (screen == Screen.Vault || screen == Screen.Merge) screen = Screen.Unlock
    }
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        if (!BuildConfig.DEMO) // no screenshots, no previews in the app switcher
            window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        App.init(this)
        setContent {
            val dark = App.theme.isDark()
            LaunchedEffect(dark) { // the status bar's icons follow the app's colors, not the phone's
                val bars = if (dark) SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
                else SystemBarStyle.light(android.graphics.Color.TRANSPARENT, android.graphics.Color.TRANSPARENT)
                enableEdgeToEdge(bars, bars)
            }
            PwTheme(dark) {
                Surface(Modifier.fillMaxSize(), color = palette.enclosure) {
                    Column(Modifier.fillMaxSize().safeDrawingPadding().padding(horizontal = 16.dp)) {
                        when (App.screen) {
                            Screen.Pair -> if (App.setupNetworks != null) WifiSetup() else PairScreen()
                            Screen.Unlock -> UnlockScreen()
                            Screen.Vault -> VaultScreen()
                            Screen.Merge -> MergeScreen()
                        }
                    }
                }
            }
        }
    }

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations) App.lock() // leaving the app locks it
    }
}

/** Marked sensitive (keyboards don't preview it) and cleared after 30 s. */
private fun copy(ctx: Context, text: String) {
    val cm = ctx.getSystemService(ClipboardManager::class.java)
    cm.setPrimaryClip(ClipData.newPlainText("pwvault", text).apply {
        description.extras = PersistableBundle().apply { putBoolean("android.content.extra.IS_SENSITIVE", true) }
    })
    Handler(Looper.getMainLooper()).postDelayed({ cm.clearPrimaryClip() }, 30_000)
}

private fun generatePassword(): String {
    val chars = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#%+-.:=?@_"
    val rng = SecureRandom()
    return (1..20).map { chars[rng.nextInt(chars.length)] }.joinToString("")
}

private fun clock(ms: Long) = SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(ms))

// ---- shared pieces ----

/** The status of the board, in the board's own words and font, for the top of the unlock and vault screens. */
private fun boardLine(time: Boolean = true): String = when {
    !App.hasBoard -> if (BuildConfig.DEMO) "no board (demo)" else "no board"
    App.hasVault == null && App.busy -> "reaching board..."
    App.sync == Vault.Sync.Ok -> if (time) "synced " + (App.syncedAt?.let(::clock) ?: "") else "synced"
    App.sync == Vault.Sync.Offline -> "board offline"
    App.sync == Vault.Sync.Error -> "sync failed"
    App.sync == Vault.Sync.Mismatch -> "other vault"
    else -> "board not checked"
}

@Composable
private fun Feedback() {
    if (App.busy && !App.syncing) LinearProgressIndicator(Modifier.fillMaxWidth().padding(top = 12.dp), color = palette.accent,
        trackColor = palette.line)
    if (App.message.isNotEmpty())
        Text(App.message, Modifier.padding(top = 12.dp), color = palette.danger, style = MaterialTheme.typography.bodyMedium)
    if (App.notice.isNotEmpty())
        Text(App.notice, Modifier.padding(top = 12.dp), color = palette.muted, style = MaterialTheme.typography.bodyMedium)
}

@Composable
private fun Prose(text: String, modifier: Modifier = Modifier) =
    Text(text, modifier.padding(vertical = 8.dp), color = palette.muted, style = MaterialTheme.typography.bodyMedium)

@Composable
private fun Heading(text: String) =
    Text(text, Modifier.padding(top = 24.dp, bottom = 4.dp), color = palette.ink, style = MaterialTheme.typography.headlineSmall)

// ---- pair ----

@Composable
private fun ColumnScope.PairScreen() {
    val ctx = LocalContext.current
    var host by rememberSaveable { mutableStateOf("") }
    var name by rememberSaveable { mutableStateOf(App.deviceName) }
    var code by rememberSaveable { mutableStateOf("") }
    var typing by rememberSaveable { mutableStateOf(false) }
    var hotspot by rememberSaveable { mutableStateOf<String?>(null) } // non-null: typing the setup hotspot's password
    val nameOk = validDeviceName(name)

    // The OLED's "wifi setup" QR: WIFI:T:WPA;S:pwvault-ap;P:<password>;;
    fun scanWifi() = GmsBarcodeScanning.getClient(ctx, GmsBarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build())
        .startScan()
        .addOnSuccessListener { b ->
            val w = b.wifi
            if (w?.ssid.isNullOrEmpty()) App.message = "That's not the board's Wi-Fi code. It shows one under \"wifi setup\"."
            else App.joinSetup(ctx, w!!.ssid!!, w.password.orEmpty())
        }
        .addOnFailureListener { App.message = "The scanner didn't open (${it.message})." }

    fun scan() = GmsBarcodeScanning.getClient(ctx, GmsBarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build())
        .startScan()
        .addOnSuccessListener { b ->
            val qr = parsePairQr(b.rawValue.orEmpty())
            if (qr == null) App.message = "That's not the board's pairing code. Press BOOT on the board and scan the code it shows."
            else {
                host = qr.first
                code = qr.second
                App.pair(host, name, code)
            }
        }
        .addOnFailureListener { App.message = "The scanner didn't open (${it.message}). Type the code instead." }

    Column(Modifier.weight(1f).verticalScroll(rememberScrollState())) { // the root's safeDrawingPadding already makes room for the keyboard
        Spacer(Modifier.height(16.dp))
        // The OLED shows the steps while waiting, then what to do on the board during the exchange
        if (App.pairing) Oled(listOf(OledText("pairing"), OledText("press BOOT", y = 22, size = 2), OledText("on the board", y = 44),
            OledText("to approve", y = 54)), rules = listOf(10))
        else Oled(listOf(OledText("pair this phone"), OledText("1 press BOOT", y = 18), OledText("2 scan its code", y = 30),
            OledText("3 press BOOT again", y = 42)), rules = listOf(10))
        Heading(if (App.hasBoard) "Add a host" else "Pair with the board")
        Prose("The board shows a code for 2 minutes after you press BOOT. Scan it, then press BOOT again to let this " +
            "phone in.")
        if (App.paired && !App.hasBoard) Prose("If the board already has a vault, you'll be asked for its master " +
            "password to merge this phone's entries into it.")
        Field(name, { name = it.lowercase().trim() }, "Name for this phone")
        if (!nameOk) Text("Use 1 to 20 lowercase letters, digits or dashes.", color = palette.danger,
            style = MaterialTheme.typography.bodySmall)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Prose("Board says \"wifi setup\"?", Modifier.weight(1f))
            QuietButton("Set up its Wi-Fi", { App.message = ""; hotspot = if (hotspot == null) "" else null })
        }
        AnimatedVisibility(hotspot != null) {
            Column {
                // The hotspot's name is fixed (SETUP_SSID in vault.ino); its password is the line under it on the screen
                // Older boards print the name right above the password, so they get typed as one string
                val pass = hotspot.orEmpty().filterNot { it.isWhitespace() }.lowercase().removePrefix("pwvault-ap")
                val join = {
                    // vault.ino's alphabet: 10 of 2-9 and a-z without i, l, o
                    if (Regex("[2-9a-hjkmnp-z]{10}").matches(pass)) App.joinSetup(ctx, "pwvault-ap", pass)
                    else App.message = "The password is the 10 characters on the board's screen, without pwvault-ap."
                }
                Field(hotspot.orEmpty(), { hotspot = it }, "Hotspot password, from the board's screen", onDone = join)
                Row {
                    QuietButton("Join its hotspot", join, enabled = !App.busy && hotspot.orEmpty().isNotBlank())
                    QuietButton("Scan its code", { App.message = ""; scanWifi() }, enabled = !App.busy)
                }
            }
        }
        AnimatedVisibility(typing) {
            Column {
                Field(host, { host = it }, "Board address, as shown on its screen")
                Field(code, { code = it }, "Code", caps = true, onDone = { App.pair(host, name, code) })
            }
        }
        Feedback()
    }
    Column(Modifier.navigationBarsPadding().padding(bottom = 8.dp)) {
        if (typing) PrimaryButton("Pair", { App.pair(host, name, code) }, enabled = !App.busy && nameOk && host.isNotBlank())
        else PrimaryButton("Scan the code", { App.message = ""; scan() }, enabled = !App.busy && nameOk)
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            QuietButton(if (typing) "Scan instead" else "Type the code instead", { typing = !typing })
            if (!App.paired) QuietButton("Use without a board", { App.useStandalone() }, color = palette.muted)
            else QuietButton("Cancel", { App.leavePair() }, color = palette.muted)
        }
    }
}

/** On the board's setup hotspot: pick the network it should join. */
@Composable
private fun ColumnScope.WifiSetup() {
    var ssid by rememberSaveable { mutableStateOf("") }
    var pass by rememberSaveable { mutableStateOf("") }
    val go = { App.sendWifi(ssid, pass) }
    Column(Modifier.weight(1f).verticalScroll(rememberScrollState())) {
        Spacer(Modifier.height(16.dp))
        Oled(listOf(OledText("wifi setup"), OledText("phone connected", y = 18), OledText("pick a network", y = 30)),
            rules = listOf(10))
        Heading("Board Wi-Fi")
        Prose("Pick the network the board should join. The ESP32 only sees 2.4 GHz networks.")
        App.setupNetworks.orEmpty().forEach { n -> QuietButton(n, { ssid = n }, color = if (n == ssid) palette.accent else palette.ink) }
        Field(ssid, { ssid = it }, "Network")
        Field(pass, { pass = it }, "Wi-Fi password", secret = true, onDone = go)
        Feedback()
    }
    Column(Modifier.navigationBarsPadding().padding(bottom = 8.dp)) {
        PrimaryButton("Connect the board", go, enabled = !App.busy && ssid.isNotEmpty())
        QuietButton("Cancel", { App.leaveSetup() }, color = palette.muted)
    }
}

// ---- unlock ----

private enum class Method { Fingerprint, Pin, Password }

@Composable
private fun ColumnScope.UnlockScreen() {
    LaunchedEffect(Unit) { if (App.hasVault == null) App.check() }
    val ctx = LocalContext.current
    var secret by remember { mutableStateOf("") }
    var repeat by remember { mutableStateOf("") }
    val focus = remember { FocusRequester() }
    // What's set up on this phone, best first. A PIN needs the board; a fingerprint doesn't.
    val methods = listOfNotNull(
        Method.Fingerprint.takeIf { App.bioOn && Biometric.available(ctx) },
        Method.Pin.takeIf { App.pinHostOfFile != null },
        Method.Password,
    )
    var chosen by remember { mutableStateOf<Method?>(null) }
    val method = chosen?.takeIf { it in methods } ?: methods.first()
    val creating = App.hasVault == false && (App.sync == Vault.Sync.Ok || !App.hasBoard)
    val stranded = App.hasVault == false && !creating // no copy here, and the board can't be reached
    val go = {
        when {
            creating -> App.create(secret, repeat)
            method == Method.Fingerprint -> App.unlockFingerprint(ctx)
            method == Method.Pin -> App.unlockPin(secret)
            else -> App.unlock(secret)
        }
        secret = ""
        repeat = ""
    }

    Column(Modifier.weight(1f).verticalScroll(rememberScrollState())) { // the root's safeDrawingPadding already makes room for the keyboard
        Spacer(Modifier.height(16.dp))
        Oled(listOf(OledText("pwvault", x = 22, y = 14, size = 2), OledText(boardLine(), y = 42),
            OledText(App.hosts.firstOrNull()?.address ?: "local vault", y = 56)))
        when {
            App.hasVault == null -> Prose("Looking for the vault on the board.", Modifier.padding(top = 16.dp))
            stranded -> {
                Heading("Can't reach the board")
                Prose("This phone doesn't have a copy of the vault yet, so it needs the board once. Join the Wi-Fi " +
                    "the board is on and try again.")
                if (App.syncError.isNotEmpty()) Text(App.syncError, color = palette.muted, style = MaterialTheme.typography.bodySmall)
            }
            creating -> {
                Heading("Create your vault")
                Prose("The master password is the only way into the vault. Nobody can reset it, so pick one you won't forget.")
                Field(secret, { secret = it }, "Master password", Modifier.focusRequester(focus), secret = true)
                Field(repeat, { repeat = it }, "Master password again", secret = true, onDone = go)
            }
            method == Method.Fingerprint -> {
                Heading("Unlock")
                Prose("Tap the button below, then touch the fingerprint sensor.")
            }
            else -> {
                Heading(if (method == Method.Pin) "Unlock with your PIN" else "Unlock")
                if (App.sync == Vault.Sync.Offline && App.hasBoard)
                    Prose(if (method == Method.Pin) "A PIN needs the board, which is offline. Use the master password instead."
                        else "The board is offline, so this opens the copy on this phone. It syncs when the board is back.")
                Field(secret, { secret = it }, if (method == Method.Pin) "PIN" else "Master password",
                    Modifier.focusRequester(focus), secret = true, digits = method == Method.Pin, onDone = go)
                LaunchedEffect(method) { runCatching { focus.requestFocus() } }
            }
        }
        Feedback()
    }
    Column(Modifier.navigationBarsPadding().padding(bottom = 8.dp)) {
        when {
            stranded -> PrimaryButton("Try again", { App.check() }, enabled = !App.busy)
            creating -> PrimaryButton("Create vault", go, enabled = !App.busy && secret.isNotEmpty() && repeat.isNotEmpty())
            method == Method.Fingerprint -> PrimaryButton("Unlock with fingerprint", go, enabled = !App.busy)
            App.hasVault == true -> PrimaryButton("Unlock", go, enabled = !App.busy && secret.isNotEmpty())
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Row {
                if (App.hasVault == true) for (m in methods) if (m != method)
                    QuietButton(when (m) {
                        Method.Fingerprint -> "Fingerprint"
                        Method.Pin -> "PIN"
                        Method.Password -> "Master password"
                    }, { chosen = m; secret = ""; App.message = "" })
            }
            if (!BuildConfig.DEMO) QuietButton(if (App.hasBoard) "Pair a host" else "Pair with a board", { App.startPair() },
                color = palette.muted)
        }
    }
}

// ---- vault ----

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ColumnScope.VaultScreen() {
    var query by remember { mutableStateOf("") }
    var open by remember { mutableStateOf<Credential?>(null) }
    var edit by remember { mutableStateOf<Credential?>(null) } // platform "" = a new entry
    var pinSheet by remember { mutableStateOf(false) }
    var bioSheet by remember { mutableStateOf(false) }
    var hostSheet by remember { mutableStateOf<PhoneHost?>(null) }
    var settings by remember { mutableStateOf(false) }
    val shown = App.items.filter { it.platform.contains(query, true) || it.username.contains(query, true) }
    val count = App.items.size

    Spacer(Modifier.height(12.dp))
    // One line of the board's screen: how the vault stands, and how big it is
    val state = if (App.syncing) "syncing..." else boardLine(time = false)
    val size = (if (count == 1) "1 entry" else "$count entries").let { if ((state.length + it.length + 1) * 6 > 128) "$count" else it }
    Oled(listOf(OledText(state, y = 2), OledText(size, y = 2, right = true)), rows = 11)
    if (App.sync == Vault.Sync.Error && App.syncError.isNotEmpty())
        Text(App.syncError, Modifier.padding(top = 8.dp), color = palette.danger, style = MaterialTheme.typography.bodySmall,
            maxLines = 3, overflow = TextOverflow.Ellipsis)
    App.update?.let { r -> UpdateBanner(r) }
    if (App.sync == Vault.Sync.Mismatch) Banner("The board holds a different vault. Move this phone's entries into it?") {
        QuietButton("Merge", { App.startMerge() }, enabled = !App.busy)
    }
    if (count > 0) Field(query, { query = it }, "Search", Modifier.padding(top = 8.dp))
    Feedback()

    PullToRefreshBox(App.syncing, { App.syncNow() }, Modifier.weight(1f).padding(top = 8.dp)) {
        LazyColumn(Modifier.fillMaxSize()) {
            if (count == 0) item {
                Heading("No entries yet")
                Prose("Add the first one with the button below. It's saved on this phone" +
                    if (App.hasBoard) " and on the board." else ".")
            } else if (shown.isEmpty()) item {
                Prose("Nothing matches “$query”.", Modifier.padding(top = 16.dp))
            }
            if (shown.isNotEmpty()) item {
                // One quiet block, like the desktop's list: rows separated by 1 px lines
                Column(Modifier.clip(RoundedCornerShape(6.dp)).background(palette.surface).border(1.dp, palette.line, RoundedCornerShape(6.dp))) {
                    shown.forEachIndexed { i, c ->
                        if (i > 0) HorizontalDivider(color = palette.line)
                        Column(Modifier.fillMaxWidth().clickable { open = c; App.noteAccess(c) }
                            .padding(horizontal = 16.dp, vertical = 12.dp)) {
                            Text(c.platform, color = palette.ink, style = MaterialTheme.typography.titleMedium, maxLines = 1,
                                overflow = TextOverflow.Ellipsis)
                            Text(c.username, color = palette.muted, style = MaterialTheme.typography.bodyMedium, maxLines = 1,
                                overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
            }
        }
    }

    Row(Modifier.fillMaxWidth().navigationBarsPadding().padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
        QuietButton("Lock", { App.lock() }, color = palette.muted)
        QuietButton("Settings", { settings = true }, color = palette.muted)
        Spacer(Modifier.width(8.dp))
        PrimaryButton("Add entry", { edit = Credential("", "", "", App.entryAlg) }, enabled = !App.busy, modifier = Modifier.weight(1f))
    }

    open?.let { c -> EntrySheet(c, close = { open = null }, edit = { open = null; edit = c }) }
    edit?.let { EditSheet(it) { edit = null } }
    if (pinSheet) PinSheet { pinSheet = false }
    if (bioSheet) FingerprintSheet { bioSheet = false }
    hostSheet?.let { h -> HostSheet(h) { hostSheet = null } }
    // One sheet at a time: a setting that needs its own sheet closes Settings first
    if (settings) SettingsSheet(close = { settings = false }, pin = { settings = false; pinSheet = true },
        fingerprint = { settings = false; bioSheet = true }, host = { settings = false; hostSheet = it })
}

/**
 * Everything that isn't an entry, grouped by what it acts on: this phone, the board, the app. Each row says what
 * the setting is now, and its button says what tapping does.
 */
@Composable
private fun SettingsSheet(close: () -> Unit, pin: () -> Unit, fingerprint: () -> Unit, host: (PhoneHost) -> Unit) {
    val ctx = LocalContext.current
    // Show the host's settings (entry_alg), not the copy from the last sync, and push any change that didn't reach it
    LaunchedEffect(Unit) { if (App.hasBoard && !App.busy) App.syncNow() }
    Sheet(close) { Column(Modifier.verticalScroll(rememberScrollState())) { // taller than a small phone
        Text("Settings", color = palette.ink, style = MaterialTheme.typography.headlineSmall)

        Group("This phone")
        Setting("Name", App.deviceName)
        if (App.pinHost != null) Setting("PIN unlock", if (App.pinFile.exists()) "On, while the board is reachable" else "Off") {
            QuietButton(if (App.pinFile.exists()) "Change" else "Set up", pin)
        }
        if (App.bioOn || Biometric.available(ctx)) Setting("Fingerprint unlock", if (App.bioOn) "On" else "Off") {
            Switch(App.bioOn, { if (App.bioOn) App.disableFingerprint() else fingerprint() },
                colors = SwitchDefaults.colors(checkedTrackColor = palette.accent, checkedThumbColor = palette.onAccent))
        }
        Setting("Colors", when (App.theme) { Theme.System -> "Follow the phone"; Theme.Light -> "Light"; Theme.Dark -> "Dark" }) {
            QuietButton(when (App.theme) { Theme.System -> "Use light"; Theme.Light -> "Use dark"; Theme.Dark -> "Follow phone" },
                { App.nextTheme() })
        }

        Group("Entries")
        val other = if (App.entryAlg == Alg.AES) Alg.CHACHA else Alg.AES
        Setting("Encryption for new entries", "${algName(App.entryAlg)}, on every device") {
            QuietButton("Use ${algName(other).substringBefore('-')}", { App.changeEntryAlg(other) }, enabled = !App.busy)
        }

        if (!BuildConfig.DEMO) {
            // §6: the board, or a computer running pwvault --serve; this phone syncs with whichever it can reach
            Group("Hosts")
            if (App.hasBoard) Setting("Sync", boardLine().replaceFirstChar { it.uppercase() }) {
                QuietButton("Sync now", { App.syncNow() }, enabled = !App.busy)
            }
            for (h in App.hosts) Setting(h.address, "${h.role.name.lowercase()} host, ${hostLine(h)}") {
                QuietButton("Manage", { host(h) })
            }
            if (!App.hasBoard) Setting("Pairing", "None: the vault is only on this phone") {
                QuietButton("Pair", { close(); App.startPair() })
            } else Setting("Add a host", "Another board, or a computer that hosts the vault") {
                QuietButton("Add", { close(); App.startPair() })
            }
        }

        if (!BuildConfig.DEMO) {
            Group("App")
            Setting("Version", BuildConfig.VERSION_NAME) {
                QuietButton("Check for updates", { App.checkUpdate(manual = true) })
            }
        }
        Feedback()
    } }
}

@Composable
private fun Group(title: String) {
    Text(title, Modifier.padding(top = 24.dp, bottom = 4.dp), color = palette.accent,
        style = MaterialTheme.typography.titleMedium)
    HorizontalDivider(color = palette.line)
}

/** One setting: its name, what it is now, and at most one action. */
@Composable
private fun Setting(name: String, value: String, action: (@Composable () -> Unit)? = null) {
    Row(Modifier.fillMaxWidth().heightIn(min = 56.dp).padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(name, color = palette.ink, style = MaterialTheme.typography.bodyLarge)
            Text(value, color = palette.muted, style = MaterialTheme.typography.bodySmall, maxLines = 2,
                overflow = TextOverflow.Ellipsis)
        }
        action?.invoke()
    }
    HorizontalDivider(color = palette.line)
}

private fun hostLine(h: PhoneHost) = when (App.hostStatus[h.id]) {
    Vault.Sync.Ok -> "synced"
    Vault.Sync.Offline -> "not reachable from here"
    Vault.Sync.Mismatch -> "holds another vault"
    Vault.Sync.Error -> "sync failed"
    else -> "not checked yet"
}

/** One host: its address (it may move network), storage, pairing, and forgetting it (§10). */
@Composable
private fun HostSheet(h: PhoneHost, close: () -> Unit) {
    LaunchedEffect(h.id) { App.loadStorage(h) }
    var address by remember { mutableStateOf(h.address) }
    var forgetting by remember { mutableStateOf(false) }
    val go = { if (address.isNotBlank()) App.setHost(h, address, close) }
    Sheet(close) { Column(Modifier.verticalScroll(rememberScrollState())) {
        Text(h.address, color = palette.ink, style = MaterialTheme.typography.headlineSmall)
        Prose("A ${h.role.name.lowercase()} host, ${hostLine(h)}. Storage: ${App.storage.ifEmpty { "checking..." }}")
        Field(address, { address = it }, "Address", onDone = go)
        Text("If it joined another network, type the IP it shows now. The pairing and PIN stay.",
            color = palette.muted, style = MaterialTheme.typography.bodySmall)
        Row(Modifier.fillMaxWidth().padding(top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Spacer(Modifier.weight(1f))
            PrimaryButton("Save address", go, enabled = !App.busy && address.isNotBlank() && address != h.address,
                modifier = Modifier.width(160.dp))
        }
        HorizontalDivider(Modifier.padding(vertical = 16.dp), color = palette.line)
        if (forgetting) {
            Text("Forget ${h.address}? This phone stops syncing with it and deletes its certificate for it. The vault on " +
                "this phone stays. Asking the host to revoke this phone first needs an approval there (BOOT on the board).",
                color = palette.ink, style = MaterialTheme.typography.bodyMedium)
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                QuietButton("Keep it", { forgetting = false }, color = palette.muted)
                QuietButton("Forget", { App.forgetHost(h, revoke = false, close) }, color = palette.danger, enabled = !App.busy)
                QuietButton("Revoke, then forget", { App.forgetHost(h, revoke = true, close) }, color = palette.danger,
                    enabled = !App.busy)
            }
        } else QuietButton("Forget this host", { forgetting = true }, color = palette.danger)
        Feedback()
    } }
}

@Composable
private fun UpdateBanner(r: Release) {
    val ctx = LocalContext.current
    val p = App.updating
    Banner(if (p == null) "pwvault ${r.version.trimStart('v')} is available." else "Downloading the update, $p%") {
        QuietButton("Update", { App.installUpdate(ctx) }, enabled = p == null)
    }
}

@Composable
private fun Banner(text: String, action: @Composable () -> Unit) =
    Row(Modifier.fillMaxWidth().padding(top = 8.dp).clip(RoundedCornerShape(6.dp)).background(palette.surface)
        .border(1.dp, palette.line, RoundedCornerShape(6.dp)).padding(start = 16.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Text(text, Modifier.weight(1f), color = palette.ink, style = MaterialTheme.typography.bodyMedium)
        action()
    }

// ---- merge ----

/**
 * This phone's vault into the board's, when they differ (a phone used standalone, then paired): the board vault's
 * password, then each conflict, then a summary. Nothing is written before Merge.
 */
@Composable
private fun ColumnScope.MergeScreen() {
    val plan = App.merge
    val step = App.keepPhone.size // conflicts decided so far
    Column(Modifier.weight(1f).verticalScroll(rememberScrollState())) {
        Spacer(Modifier.height(16.dp))
        when {
            plan == null -> MergePassword()
            step < plan.conflicts.size -> MergeConflict(plan.conflicts[step], step, plan.conflicts.size)
            else -> MergeSummary(plan)
        }
        Feedback()
    }
    Column(Modifier.navigationBarsPadding().padding(bottom = 8.dp)) {
        when {
            plan == null -> {}
            step < plan.conflicts.size -> {
                val left = plan.conflicts.size - step
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    PrimaryButton("Keep phone's", { App.keepPhone += true }, modifier = Modifier.weight(1f))
                    PrimaryButton("Keep board's", { App.keepPhone += false }, modifier = Modifier.weight(1f))
                }
                if (left >= 2) QuietButton("Use the newer one for the rest", {
                    plan.conflicts.drop(step).forEach { App.keepPhone += it.phoneUpdated > it.boardUpdated }
                }, color = palette.muted, modifier = Modifier.fillMaxWidth())
            }
            else -> PrimaryButton("Merge", { App.applyMerge() }, enabled = !App.busy)
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            QuietButton("Cancel", { App.cancelMerge() }, color = palette.muted, enabled = !App.busy)
            if (plan != null && step > 0) QuietButton("Back", { App.keepPhone.removeAt(step - 1) }, enabled = !App.busy)
        }
    }
}

@Composable
private fun MergePassword() {
    var secret by remember { mutableStateOf("") }
    val go = { if (secret.isNotEmpty()) { App.planMerge(secret); secret = "" } }
    Heading("Merge into the board's vault")
    Prose("The board holds a different vault. Its entries stay; this phone's are added to it, and you choose where " +
        "both have the same site. Afterwards this phone uses the board's vault and its master password.")
    Field(secret, { secret = it }, "The board vault's master password", secret = true, onDone = go)
    PrimaryButton("Continue", go, enabled = !App.busy && secret.isNotEmpty(), modifier = Modifier.padding(top = 8.dp))
}

@Composable
private fun MergeConflict(c: Conflict, i: Int, n: Int) {
    Row(Modifier.fillMaxWidth().padding(top = 24.dp, bottom = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(c.board.platform, Modifier.weight(1f), color = palette.ink, style = MaterialTheme.typography.headlineSmall,
            maxLines = 1, overflow = TextOverflow.Ellipsis)
        Text("${i + 1} of $n", color = palette.muted, style = MaterialTheme.typography.bodyMedium)
    }
    val user = c.phone.username != c.board.username
    val pass = c.phone.password != c.board.password
    Prose(when {
        user && pass -> "The username and the password differ."
        user -> "The usernames differ; the passwords are the same."
        else -> "The passwords differ; the usernames are the same."
    })
    key(c) { // each conflict starts with its passwords hidden
        MergeCard("This phone", c.phone, c.phoneUpdated, c.phoneUpdated > c.boardUpdated, user)
        MergeCard("Board", c.board, c.boardUpdated, c.boardUpdated > c.phoneUpdated, user)
    }
}

/** One side of a conflict. The dates come from each device's clock: "newer" is a hint. */
@Composable
private fun MergeCard(title: String, c: Credential, updated: Long, newer: Boolean, userDiffers: Boolean) {
    var show by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth().padding(top = 8.dp).clip(RoundedCornerShape(6.dp)).background(palette.surface)
        .border(1.dp, palette.line, RoundedCornerShape(6.dp)).padding(horizontal = 16.dp, vertical = 8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(title, Modifier.weight(1f), color = palette.accent, style = MaterialTheme.typography.titleMedium)
            if (newer) Text("newer", color = palette.accent, style = MaterialTheme.typography.labelLarge)
        }
        Text(c.username, Modifier.padding(top = 4.dp), color = if (userDiffers) palette.ink else palette.muted,
            style = MaterialTheme.typography.bodyLarge)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(if (show) c.password else "•".repeat(12), Modifier.weight(1f), color = palette.ink, style = Mono)
            QuietButton(if (show) "Hide" else "Show", { show = !show }, color = palette.muted)
        }
        Text("Changed " + SimpleDateFormat("d MMM yyyy, HH:mm", Locale.getDefault()).format(Date(updated)),
            color = palette.muted, style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun MergeSummary(plan: MergePlan) {
    val phone = App.keepPhone.count { it }
    val board = plan.conflicts.size - phone
    Heading("Ready to merge")
    val lines = listOfNotNull(
        plan.add.size.takeIf { it > 0 }?.let { "Adds $it from this phone." },
        phone.takeIf { it > 0 }?.let { "Replaces $it on the board with this phone's." },
        board.takeIf { it > 0 }?.let { "Keeps the board's for $it." },
        plan.same.takeIf { it > 0 }?.let { "$it already match." },
    ).ifEmpty { listOf("Nothing to add: the board already has everything.") }
    for (l in lines) Prose(l)
    Prose("From now on, unlock with the board vault's master password." +
        if (App.bioOn || App.pinFile.exists()) " Fingerprint and PIN unlock need setting up again." else "")
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun Sheet(close: () -> Unit, content: @Composable ColumnScope.() -> Unit) =
    ModalBottomSheet(close, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = palette.surface, shape = RoundedCornerShape(topStart = 14.dp, topEnd = 14.dp)) {
        Column(Modifier.padding(horizontal = 20.dp).padding(bottom = 16.dp).navigationBarsPadding().imePadding(), content = content)
    }

/** A value with its own actions; "Copy" answers with "Copied" for a moment. */
@Composable
private fun ValueRow(label: String, value: String, secret: Boolean = false) {
    val ctx = LocalContext.current
    var show by remember { mutableStateOf(false) }
    var copied by remember { mutableStateOf(false) }
    LaunchedEffect(copied) { if (copied) { delay(1500); copied = false } }
    Text(label, Modifier.padding(top = 16.dp), color = palette.muted, style = MaterialTheme.typography.bodySmall)
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(if (secret && !show) "•".repeat(12) else value, Modifier.weight(1f),
            color = palette.ink, style = if (secret) Mono else MaterialTheme.typography.bodyLarge)
        if (secret) QuietButton(if (show) "Hide" else "Show", { show = !show }, color = palette.muted)
        QuietButton(if (copied) "Copied" else "Copy", { copy(ctx, value); copied = true })
    }
}

@Composable
private fun EntrySheet(c: Credential, close: () -> Unit, edit: () -> Unit) {
    var confirm by remember { mutableStateOf(false) }
    Sheet(close) {
        Text(c.platform, color = palette.ink, style = MaterialTheme.typography.headlineSmall)
        ValueRow("Username", c.username)
        ValueRow("Password", c.password, secret = true)
        Text("Copied values are cleared from the clipboard after 30 seconds.", Modifier.padding(top = 12.dp),
            color = palette.muted, style = MaterialTheme.typography.bodySmall)
        HorizontalDivider(Modifier.padding(vertical = 16.dp), color = palette.line)
        if (confirm) {
            Text("Delete ${c.platform}? It's removed from the board and every device on their next sync.",
                color = palette.ink, style = MaterialTheme.typography.bodyMedium)
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                QuietButton("Keep it", { confirm = false }, color = palette.muted)
                QuietButton("Delete", { App.delete(c.platform); close() }, color = palette.danger)
            }
        } else Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            QuietButton("Delete", { confirm = true }, color = palette.danger)
            QuietButton("Edit", edit)
        }
    }
}

@Composable
private fun EditSheet(c: Credential, close: () -> Unit) {
    val isNew = c.platform.isEmpty()
    var platform by remember { mutableStateOf(c.platform) }
    var username by remember { mutableStateOf(c.username) }
    var password by remember { mutableStateOf(c.password) }
    val show = remember { mutableStateOf(false) } // hidden until asked, or until a password is generated
    // PROTOCOL.md §4: one account per platform, so adding an existing platform replaces it
    val replaces = isNew && App.items.any { it.platform.equals(platform.trim(), ignoreCase = true) }
    val ready = platform.isNotBlank() && username.isNotEmpty() && password.isNotEmpty()
    val save = { if (ready) { App.save(Credential(platform.trim(), username, password, c.alg)); close() } }
    Sheet(close) {
        Text(if (isNew) "New entry" else "Edit ${c.platform}", color = palette.ink, style = MaterialTheme.typography.headlineSmall)
        if (isNew) Field(platform, { platform = it }, "Site or app", Modifier.padding(top = 8.dp))
        if (replaces) Text("You already have ${platform.trim()}. Saving replaces it: the vault keeps one account per site.",
            color = palette.danger, style = MaterialTheme.typography.bodySmall)
        Field(username, { username = it }, "Username or email")
        Field(password, { password = it }, "Password", secret = true, onDone = save, visible = show)
        QuietButton("Generate a strong password", { password = generatePassword(); show.value = true })
        Row(Modifier.fillMaxWidth().padding(top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            QuietButton("Cancel", close, color = palette.muted)
            Spacer(Modifier.width(8.dp))
            PrimaryButton(if (isNew) "Add entry" else "Save changes", save, enabled = ready, modifier = Modifier.weight(1f))
        }
    }
}

@Composable
private fun PinSheet(close: () -> Unit) {
    var master by remember { mutableStateOf("") }
    var pin by remember { mutableStateOf("") }
    var repeat by remember { mutableStateOf("") }
    val has = App.pinFile.exists()
    Sheet(close) {
        Text(if (has) "Change your PIN" else "Set a PIN", color = palette.ink, style = MaterialTheme.typography.headlineSmall)
        Prose("A PIN unlocks this phone while the board is reachable. After 5 wrong tries the board deletes it, and " +
            "you unlock with the master password again.")
        Field(master, { master = it }, "Master password", secret = true)
        Field(pin, { pin = it }, "New PIN, 4 to 32 digits", secret = true, digits = true)
        Field(repeat, { repeat = it }, "New PIN again", secret = true, digits = true,
            onDone = { App.setPin(master, pin, repeat, close) })
        Row(Modifier.fillMaxWidth().padding(top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            if (has) QuietButton("Remove PIN", { App.removePin(); close() }, color = palette.danger)
            else QuietButton("Cancel", close, color = palette.muted)
            Spacer(Modifier.width(8.dp))
            PrimaryButton("Save PIN", { App.setPin(master, pin, repeat, close) },
                enabled = !App.busy && master.isNotEmpty() && pin.isNotEmpty(), modifier = Modifier.weight(1f))
        }
        Feedback()
    }
}

@Composable
private fun FingerprintSheet(close: () -> Unit) {
    val ctx = LocalContext.current
    var master by remember { mutableStateOf("") }
    val go = { App.enableFingerprint(ctx, master, close) }
    Sheet(close) {
        Text("Turn on fingerprint unlock", color = palette.ink, style = MaterialTheme.typography.headlineSmall)
        Prose("Unlock this phone's vault with a fingerprint, even away from the board. If anyone adds a fingerprint to " +
            "this phone, it turns itself off and asks for the master password again.")
        Field(master, { master = it }, "Master password", secret = true, onDone = go)
        Row(Modifier.fillMaxWidth().padding(top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            QuietButton("Cancel", close, color = palette.muted)
            Spacer(Modifier.width(8.dp))
            PrimaryButton("Continue", go, enabled = !App.busy && master.isNotEmpty(), modifier = Modifier.weight(1f))
        }
        Feedback()
    }
}

private fun algName(a: Alg) = when (a) { Alg.AES -> "AES-256-GCM"; Alg.CHACHA -> "ChaCha20-Poly1305" }
