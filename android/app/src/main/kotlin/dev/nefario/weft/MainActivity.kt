package dev.nefario.weft

import android.Manifest
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

class MainActivity : ComponentActivity() {
    /** An invite this activity was opened with (a weft:// link), not yet shown. */
    private var invite by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // no other app's overlay may cover what the user confirms (joining
        // a network, the code from signing in): hidden from Android 12 on,
        // and before that, the confirming dialogs ignore touches through
        // one (see `IgnoreObscuredTouches`)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            window.setHideOverlayWindows(true)
        }
        invite = inviteOf(intent)
        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                App(Profiles(this), invite) { invite = null }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        inviteOf(intent)?.let { invite = it }
    }

    private fun inviteOf(intent: Intent?): String? =
        intent?.takeIf { it.action == Intent.ACTION_VIEW }?.dataString?.takeIf { it.startsWith("weft://") }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun App(profiles: Profiles, invite: String?, inviteShown: () -> Unit) {
    val context = LocalContext.current
    var list by remember { mutableStateOf(profiles.list()) }
    var selected by remember { mutableStateOf(profiles.selected()) }
    var state by remember { mutableStateOf(State.read(context)) }
    /** A message to show in a dialog, e.g. why an import failed. */
    var message by remember { mutableStateOf<String?>(null) }
    var deleting by remember { mutableStateOf<Profile?>(null) }
    var renaming by remember { mutableStateOf<Profile?>(null) }
    /** Joining a network: the invite typed or pasted so far. */
    var joining by remember { mutableStateOf<String?>(null) }
    var details by remember { mutableStateOf<Profile?>(null) }
    var signingIn by remember { mutableStateOf<Profile?>(null) }
    /** Deciding on what a profile's network offers. */
    var deciding by remember { mutableStateOf<Profile?>(null) }
    var firewall by remember { mutableStateOf<Profile?>(null) }
    /** Bumped when a profile's files may have changed (notices, signing in). */
    var changes by remember { mutableStateOf(0) }
    /** Why Weft ended a process of the app, not yet shown. */
    var crashes by remember { mutableStateOf(Crashes.read(context)) }

    LaunchedEffect(invite) {
        if (invite != null) {
            joining = invite
            inviteShown()
        }
    }

    DisposableEffect(Unit) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, intent: Intent) {
                state = State.read(c)
                changes++
            }
        }
        ContextCompat.registerReceiver(
            context, receiver, IntentFilter(State.ACTION_CHANGED), ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        state = State.read(context)
        onDispose { context.unregisterReceiver(receiver) }
    }

    // what checking a profile for updates came to
    DisposableEffect(Unit) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, intent: Intent) {
                val id = intent.getStringExtra(WeftVpnService.EXTRA_PROFILE)
                val name = profiles.list().find { it.id == id }?.name ?: ""
                val error = intent.getStringExtra(WeftVpnService.EXTRA_ERROR)
                message = when {
                    error != null -> c.getString(R.string.refresh_failed, name, error)
                    else -> when (intent.getStringExtra(WeftVpnService.EXTRA_RESULT)) {
                        "updated" -> c.getString(R.string.refresh_updated, name)
                        "too_soon" -> c.getString(R.string.refresh_too_soon)
                        else -> c.getString(R.string.refresh_unchanged, name)
                    }
                }
                changes++
            }
        }
        ContextCompat.registerReceiver(
            context, receiver, IntentFilter(WeftVpnService.ACTION_REFRESH_ANSWER), ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        onDispose { context.unregisterReceiver(receiver) }
    }

    // the VPN service's process ending while the app is open: its crash
    // comes just before the process ends, and the state is stale after
    val scope = rememberCoroutineScope()
    DisposableEffect(Unit) {
        val observer = Crashes.watch(context) {
            context.mainExecutor.execute {
                crashes = Crashes.read(context)
                scope.launch {
                    // at most 5 s
                    var tries = 50
                    while (tries-- > 0 && State.vpnRunning(context)) delay(100)
                    state = State.read(context)
                }
            }
        }
        onDispose { observer.stopWatching() }
    }

    val import = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        try {
            val text = context.contentResolver.openInputStream(uri)!!.use { it.readBytes().decodeToString() }
            profiles.add(text)
            list = profiles.list()
            selected = profiles.selected()
        } catch (e: Exception) {
            message = context.getString(R.string.import_failed, e.message ?: e.toString())
        }
    }
    val connect: () -> Unit = {
        selected?.let { WeftVpnService.connect(context, it) }
    }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (VpnService.prepare(context) == null) connect()
    }
    val notifications = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    val askForNotifications = {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    Scaffold(topBar = { TopAppBar(title = { Text(stringResource(R.string.app_name)) }) }) { padding ->
        Column(
            Modifier.padding(padding).padding(16.dp).fillMaxSize(),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text(describe(state), style = MaterialTheme.typography.titleMedium)
            val active = state is State.Running || state is State.Connecting || state is State.Waiting
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (active) {
                    Button(onClick = { WeftVpnService.disconnect(context) }) {
                        Text(stringResource(R.string.disconnect))
                    }
                } else {
                    Button(enabled = selected != null, onClick = {
                        askForNotifications()
                        val ask = VpnService.prepare(context)
                        if (ask != null) permission.launch(ask) else connect()
                    }) {
                        Text(stringResource(R.string.connect))
                    }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = {
                    askForNotifications()
                    joining = ""
                }) {
                    Text(stringResource(R.string.join_network))
                }
                OutlinedButton(onClick = { import.launch(arrayOf("*/*")) }) {
                    Text(stringResource(R.string.import_profile))
                }
            }
            if (list.isEmpty()) {
                Text(stringResource(R.string.no_profiles))
            }
            LazyColumn {
                items(list, key = { it.id }) { profile ->
                    Row(
                        Modifier.fillMaxWidth().clickable {
                            val switching = profile.id != selected &&
                                (state is State.Running || state is State.Connecting || state is State.Waiting)
                            profiles.select(profile.id)
                            selected = profile.id
                            // like Wi-Fi: choosing another network while
                            // connected switches to it
                            if (switching) WeftVpnService.connect(context, profile.id)
                        },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(selected = profile.id == selected, onClick = null)
                        Column(Modifier.weight(1f).padding(start = 8.dp)) {
                            Text(profile.name)
                            // read again when something changed
                            val reauth = changes.let { profile.enrolled && profiles.reauth(profile.id) }
                            if (reauth) {
                                Text(
                                    stringResource(R.string.needs_sign_in),
                                    color = MaterialTheme.colorScheme.error,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                            val review = remember(changes, profile.id) {
                                profile.enrolled && profiles.undecided(profile.id).isNotEmpty()
                            }
                            if (review) {
                                Text(
                                    stringResource(R.string.offers_review),
                                    color = MaterialTheme.colorScheme.primary,
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.clickable { deciding = profile },
                                )
                            }
                        }
                        ProfileMenu(
                            profile,
                            onDetails = { details = profile },
                            onOffers = { deciding = profile },
                            onFirewall = { firewall = profile },
                            onRefresh = { WeftVpnService.refresh(context, profile.id) },
                            onRename = { renaming = profile },
                            onDelete = { deleting = profile },
                        )
                    }
                }
            }
        }
    }

    joining?.let {
        JoinDialog(it, onClose = { joined ->
            joining = null
            if (joined != null) {
                list = profiles.list()
                selected = profiles.selected()
                message = context.getString(R.string.enrolled, joined.name)
            }
        })
    }
    details?.let { profile ->
        changes.let { DetailsDialog(profiles, profile, onSignIn = { details = null; signingIn = profile }, onClose = { details = null }) }
    }
    deciding?.let { profile ->
        OffersDialog(profiles, profile, changes, running = selected == profile.id &&
            (state is State.Running || state is State.Connecting)) {
            deciding = null
            changes++
        }
    }
    firewall?.let { profile ->
        FirewallDialog(profiles, profile, running = selected == profile.id &&
            (state is State.Running || state is State.Connecting)) { firewall = null }
    }
    signingIn?.let { profile ->
        ReauthDialog(profile, onClose = { done ->
            signingIn = null
            changes++
            if (done) message = context.getString(R.string.signed_in_again)
        })
    }
    message?.let {
        AlertDialog(
            onDismissRequest = { message = null },
            confirmButton = { TextButton(onClick = { message = null }) { Text(stringResource(R.string.ok)) } },
            text = { Text(it) },
        )
    }
    crashes.firstOrNull()?.let { crash ->
        val seen = {
            crash.file.delete()
            crashes = Crashes.read(context)
        }
        AlertDialog(
            onDismissRequest = {},
            title = { Text(stringResource(R.string.crash_title)) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(if (crash.vpn) R.string.crash_vpn else R.string.crash_app))
                    SelectionContainer { Text(crash.text, style = MaterialTheme.typography.bodySmall) }
                }
            },
            confirmButton = { TextButton(onClick = seen) { Text(stringResource(R.string.ok)) } },
            dismissButton = {
                TextButton(onClick = {
                    context.getSystemService(ClipboardManager::class.java)
                        .setPrimaryClip(ClipData.newPlainText("Weft crash", crash.text))
                }) { Text(stringResource(R.string.copy)) }
            },
        )
    }
    renaming?.let { profile ->
        RenameDialog(profile) { name ->
            renaming = null
            if (name != null) {
                profiles.rename(profile.id, name)
                list = profiles.list()
            }
        }
    }
    deleting?.let { profile ->
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text(stringResource(R.string.delete_title, profile.name)) },
            text = { Text(stringResource(R.string.delete_text)) },
            confirmButton = {
                TextButton(onClick = {
                    profiles.delete(profile.id)
                    list = profiles.list()
                    selected = profiles.selected()
                    deleting = null
                }) { Text(stringResource(R.string.delete)) }
            },
            dismissButton = { TextButton(onClick = { deleting = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}

/** A profile's actions: its details (enrolled ones), its firewall, renaming it, deleting it. */
@Composable
private fun ProfileMenu(
    profile: Profile,
    onDetails: () -> Unit,
    onOffers: () -> Unit,
    onFirewall: () -> Unit,
    onRefresh: () -> Unit,
    onRename: () -> Unit,
    onDelete: () -> Unit,
) {
    var open by remember { mutableStateOf(false) }
    Box {
        TextButton(onClick = { open = true }) { Text("⋮") }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            if (profile.enrolled) {
                DropdownMenuItem(text = { Text(stringResource(R.string.details)) }, onClick = { open = false; onDetails() })
                DropdownMenuItem(text = { Text(stringResource(R.string.offers)) }, onClick = { open = false; onOffers() })
                DropdownMenuItem(text = { Text(stringResource(R.string.refresh)) }, onClick = { open = false; onRefresh() })
            }
            DropdownMenuItem(text = { Text(stringResource(R.string.firewall)) }, onClick = { open = false; onFirewall() })
            DropdownMenuItem(text = { Text(stringResource(R.string.rename)) }, onClick = { open = false; onRename() })
            DropdownMenuItem(text = { Text(stringResource(R.string.delete)) }, onClick = { open = false; onDelete() })
        }
    }
}

/** A new name for [profile], only on this phone; [onClose] gets it, or null. */
@Composable
private fun RenameDialog(profile: Profile, onClose: (String?) -> Unit) {
    // all of it selected: typing replaces it
    var name by remember { mutableStateOf(TextFieldValue(profile.name, TextRange(0, profile.name.length))) }
    val focus = remember { FocusRequester() }
    LaunchedEffect(Unit) { focus.requestFocus() }
    AlertDialog(
        onDismissRequest = { onClose(null) },
        title = { Text(stringResource(R.string.rename_title)) },
        text = {
            OutlinedTextField(
                name, { name = it },
                modifier = Modifier.focusRequester(focus),
                label = { Text(stringResource(R.string.profile_name)) },
                singleLine = true,
            )
        },
        confirmButton = {
            TextButton(enabled = name.text.isNotBlank(), onClick = { onClose(name.text.trim()) }) {
                Text(stringResource(R.string.rename))
            }
        },
        dismissButton = { TextButton(onClick = { onClose(null) }) { Text(stringResource(R.string.cancel)) } },
    )
}

/** Where joining a network is. */
private sealed interface Join {
    /** Typing or pasting the invite. */
    data object Invite : Join
    /** The user confirms the server and CA. */
    data class Confirm(val info: InviteInfo) : Join
    /** Asking the server. */
    data object Busy : Join
    /** Signing in at [url], then entering the code. */
    data class SignIn(val handle: Long, val url: String) : Join
    data class Waiting(val handle: Long) : Join
    /** Joined: [profile] was stored; traffic to [networks] goes through Weft. */
    /** [offers]: what the network offers, for the user to decide on now. */
    data class Done(val profile: Profile, val networks: List<String>, val offers: List<Offer>) : Join
}

/** Joining a network with an invite ([initial]); [onClose] gets the new profile, if any. */
@Composable
private fun JoinDialog(initial: String, onClose: (Profile?) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var invite by remember { mutableStateOf(initial) }
    var step by remember { mutableStateOf<Join>(Join.Invite) }
    var code by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    /** The enrollment kept by the library, to cancel when the dialog closes. */
    var pending by remember { mutableStateOf(0L) }
    /** The user agreed to a machine's invite. */
    var machine by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        if (initial.isNotEmpty()) {
            try {
                step = Join.Confirm(Weft.readInvite(initial))
            } catch (e: IllegalArgumentException) {
                error = context.getString(R.string.invite_invalid, e.message)
            }
        }
    }

    val close = { profile: Profile? ->
        if (pending != 0L) Weft.cancel(pending)
        onClose(profile)
    }

    /** What the server said: done, sign in, wait, or an error. */
    fun went(progress: Progress, previous: Join) {
        pending = progress.handle
        when {
            progress.state != null -> {
                pending = 0L
                val profile = try {
                    Profiles(context).addEnrolled(progress.state, machine)
                } catch (e: Exception) {
                    error = context.getString(R.string.enroll_failed, e.message ?: e.toString())
                    step = previous
                    return
                }
                // what the network's certificate makes this device route:
                // the user sees it before connecting
                val networks = runCatching {
                    val profiles = Profiles(context)
                    Weft.inspect(profiles.read(profile.id), progress.state, profiles.routes(profile.id)).routes.toList()
                }.getOrDefault(emptyList())
                val offers = Profiles(context).offers(profile.id).filter { it.state == Offer.UNDECIDED }
                step = Join.Done(profile, networks, offers)
            }
            progress.error != null -> {
                error = progress.error
                if (!progress.again) pending = 0L
                step = if (progress.again) previous else Join.Invite
            }
            progress.url != null -> step = Join.SignIn(progress.handle, progress.url)
            else -> step = Join.Waiting(progress.handle)
        }
    }

    fun ask(previous: Join, call: () -> Progress) {
        step = Join.Busy
        error = null
        scope.launch {
            val result = withContext(Dispatchers.IO) { runCatching(call) }
            result.fold(
                { went(it, previous) },
                {
                    error = context.getString(R.string.enroll_failed, it.message ?: it.toString())
                    pending = 0L
                    step = Join.Invite
                },
            )
        }
    }

    val current = step
    if (current is Join.Waiting) {
        LaunchedEffect(current) {
            delay(60_000)
            ask(current) { Weft.collect(current.handle, null) }
        }
    }

    AlertDialog(
        onDismissRequest = {},
        title = {
            Text(
                stringResource(
                    when (current) {
                        is Join.Confirm -> if (current.info.machine) R.string.join_machine_title else R.string.join_title
                        is Join.Done -> R.string.joined_title
                        else -> R.string.join_network
                    },
                ),
            )
        },
        text = {
            IgnoreObscuredTouches()
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                when (current) {
                    Join.Invite -> OutlinedTextField(
                        invite, { invite = it.trim() },
                        label = { Text(stringResource(R.string.invite_hint)) },
                        singleLine = true,
                    )
                    is Join.Confirm -> {
                        if (current.info.machine) {
                            Text(stringResource(R.string.join_machine), color = MaterialTheme.colorScheme.error)
                        }
                        Text(stringResource(R.string.join_server, current.info.server))
                        Text(current.info.ca?.let { stringResource(R.string.join_ca, it) } ?: stringResource(R.string.join_no_ca))
                        Text(stringResource(R.string.join_warning), style = MaterialTheme.typography.bodySmall)
                    }
                    Join.Busy -> Text(stringResource(R.string.enrolling))
                    is Join.SignIn -> SignInFields(current.url, code) { code = it }
                    is Join.Waiting -> Text(stringResource(R.string.waiting_approval))
                    is Join.Done -> {
                        Text(stringResource(R.string.joined_networks))
                        SelectionContainer {
                            Text(current.networks.joinToString("\n").ifEmpty { stringResource(R.string.none) })
                        }
                        Text(stringResource(R.string.joined_remove), style = MaterialTheme.typography.bodySmall)
                        if (current.offers.isNotEmpty()) {
                            Text(stringResource(R.string.offers_joined))
                            for (offer in current.offers) OfferText(offer)
                        }
                    }
                }
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            when (current) {
                Join.Invite -> TextButton(onClick = {
                    try {
                        step = Join.Confirm(Weft.readInvite(invite))
                        error = null
                    } catch (e: IllegalArgumentException) {
                        error = context.getString(R.string.invite_invalid, e.message)
                    }
                }) { Text(stringResource(R.string.submit_code)) }
                is Join.Confirm -> TextButton(onClick = {
                    val text = invite
                    // the server names the device (the invite's name, or one of
                    // its own): this is only what the protocol asks for
                    val device = Build.MODEL?.takeIf { it.isNotBlank() } ?: "android"
                    val asMachine = current.info.machine
                    machine = asMachine
                    ask(current) { Weft.enroll(text, device, asMachine) }
                }) { Text(stringResource(if (current.info.machine) R.string.join_as_machine else R.string.join)) }
                is Join.SignIn -> TextButton(enabled = code.isNotBlank(), onClick = {
                    val typed = code
                    code = ""
                    ask(current) { Weft.collect(current.handle, typed) }
                }) { Text(stringResource(R.string.submit_code)) }
                is Join.Done -> if (current.offers.isEmpty()) {
                    TextButton(onClick = { onClose(current.profile) }) { Text(stringResource(R.string.close)) }
                } else {
                    TextButton(onClick = {
                        Profiles(context).decide(current.profile.id, current.offers.map { it.name }, true)
                        onClose(current.profile)
                    }) { Text(stringResource(R.string.offers_accept)) }
                }
                else -> {}
            }
        },
        dismissButton = {
            if (current !is Join.Done) {
                TextButton(onClick = { close(null) }) { Text(stringResource(R.string.cancel)) }
            } else if (current.offers.isNotEmpty()) {
                // undecided: the profile's list asks again
                TextButton(onClick = { onClose(current.profile) }) { Text(stringResource(R.string.offers_not_now)) }
            }
        },
    )
}

/** Signing in at [url], and the field for the code the page shows. */
@Composable
private fun SignInFields(url: String, code: String, onCode: (String) -> Unit) {
    val context = LocalContext.current
    Text(stringResource(R.string.sign_in_text))
    SelectionContainer { Text(url, style = MaterialTheme.typography.bodySmall) }
    Button(onClick = {
        try {
            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (e: android.content.ActivityNotFoundException) {
            copy(context, url)
        }
    }) { Text(stringResource(R.string.open_sign_in)) }
    TextButton(onClick = { copy(context, url) }) { Text(stringResource(R.string.copy_link)) }
    OutlinedTextField(
        code, onCode,
        label = { Text(stringResource(R.string.code_hint)) },
        singleLine = true,
        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters),
    )
}

private fun copy(context: Context, text: String) {
    context.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newRawUri("", Uri.parse(text)))
}

/** What the network offers: a route, a DNS zone or a segment's multicast, and what's special about it. */
@Composable
private fun OfferText(offer: Offer) {
    Column {
        Text(if (offer.segment != null) offer.via else offer.name, fontFamily = FontFamily.Monospace)
        Text(
            when {
                offer.segment != null -> stringResource(R.string.offers_segment, offer.segment)
                offer.zone -> stringResource(R.string.offers_zone_via, offer.via)
                else -> stringResource(R.string.offers_route_via, offer.via)
            },
            style = MaterialTheme.typography.bodySmall,
        )
        val warning = when {
            offer.default -> R.string.offers_default
            offer.public && offer.zone -> R.string.offers_public_zone
            offer.public -> R.string.offers_public_route
            else -> null
        }
        warning?.let {
            Text(
                stringResource(it),
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

/**
 * The routes, DNS zones and segments an enrolled profile's network offers,
 * to accept or reject each. [running]: the VPN runs with this profile, and connects
 * again for new decisions (the routes and the resolver are the VPN's).
 */
@Composable
private fun OffersDialog(profiles: Profiles, profile: Profile, changes: Int, running: Boolean, onClose: () -> Unit) {
    val context = LocalContext.current
    // read again when the profile's files changed (e.g. a new configuration)
    var offers by remember(changes) { mutableStateOf(profiles.offers(profile.id)) }
    var changed by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val decide = { names: List<String>, accept: Boolean ->
        try {
            profiles.decide(profile.id, names, accept)
            offers = profiles.offers(profile.id)
            changed = true
        } catch (e: Exception) {
            error = e.message ?: e.toString()
        }
    }
    val close = {
        if (changed && running) WeftVpnService.connect(context, profile.id)
        onClose()
    }
    AlertDialog(
        onDismissRequest = close,
        title = { Text(stringResource(R.string.offers)) },
        text = {
            IgnoreObscuredTouches()
            Column(
                Modifier.heightIn(max = 480.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(stringResource(R.string.offers_intro), style = MaterialTheme.typography.bodySmall)
                if (offers.isEmpty()) Text(stringResource(R.string.offers_none))
                for (offer in offers) {
                    Column {
                        OfferText(offer)
                        Text(
                            when (offer.state) {
                                Offer.ACCEPTED -> stringResource(R.string.offers_accepted)
                                Offer.REJECTED -> stringResource(R.string.offers_rejected)
                                Offer.UNDECIDED -> stringResource(R.string.offers_undecided)
                                else -> stringResource(R.string.offers_left_out, offer.reason.orEmpty())
                            },
                            style = MaterialTheme.typography.titleSmall,
                        )
                        if (offer.state != Offer.LEFT_OUT) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                if (offer.state != Offer.ACCEPTED) {
                                    OutlinedButton(onClick = { decide(listOf(offer.name), true) }) {
                                        Text(stringResource(R.string.offers_accept))
                                    }
                                }
                                if (offer.state != Offer.REJECTED) {
                                    OutlinedButton(onClick = { decide(listOf(offer.name), false) }) {
                                        Text(stringResource(R.string.offers_reject))
                                    }
                                }
                            }
                        }
                    }
                }
                if (changed && running) {
                    Text(stringResource(R.string.offers_reconnect), style = MaterialTheme.typography.bodySmall)
                }
                OutlinedButton(onClick = { WeftVpnService.refresh(context, profile.id) }) {
                    Text(stringResource(R.string.refresh))
                }
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = { TextButton(onClick = close) { Text(stringResource(R.string.close)) } },
        dismissButton = {
            val undecided = offers.filter { it.state == Offer.UNDECIDED }.map { it.name }
            if (undecided.size > 1) {
                TextButton(onClick = { decide(undecided, true) }) { Text(stringResource(R.string.offers_accept_all)) }
            }
        },
    )
}

/** Who a rule is for, and to where, unless it's this device. */
@Composable
private fun describe(rule: InboundRule): String {
    val who = (rule.groups ?: rule.cidrs)?.joinToString(", ")?.let { stringResource(R.string.firewall_from, it) }
        ?: stringResource(R.string.firewall_from_everyone)
    return rule.localCidrs?.let { "$who, " + stringResource(R.string.firewall_to, it.joinToString(", ")) } ?: who
}

/**
 * A profile's own inbound firewall rules: to add simple ones, and remove
 * any. [running]: the VPN runs with this profile, and connects again for
 * changes.
 */
@Composable
private fun FirewallDialog(profiles: Profiles, profile: Profile, running: Boolean, onClose: () -> Unit) {
    val context = LocalContext.current
    var changed by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var rules by remember { mutableStateOf<List<InboundRule>>(emptyList()) }
    var proto by remember { mutableStateOf("tcp") }
    var port by remember { mutableStateOf("") }
    var everyone by remember { mutableStateOf(true) }
    var groups by remember { mutableStateOf("") }
    val machine = remember(profile) {
        profiles.state(profile.id)?.let { runCatching { Weft.summary(it).machine }.getOrNull() } ?: false
    }
    fun load(): Boolean = try {
        rules = profiles.rules(profile.id)
        true
    } catch (e: Exception) {
        error = e.message ?: e.toString()
        false
    }
    LaunchedEffect(profile.id) { load() }
    // whether it worked
    fun change(edit: () -> Unit): Boolean = try {
        edit()
        changed = true
        error = null
        load()
    } catch (e: Exception) {
        error = e.message ?: e.toString()
        false
    }
    val ports = proto == "tcp" || proto == "udp"
    val close = {
        if (changed && running) WeftVpnService.connect(context, profile.id)
        onClose()
    }
    AlertDialog(
        onDismissRequest = close,
        title = { Text(stringResource(R.string.firewall)) },
        text = {
            IgnoreObscuredTouches()
            Column(
                Modifier.heightIn(max = 480.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(stringResource(R.string.firewall_intro), style = MaterialTheme.typography.bodySmall)
                if (machine) Text(stringResource(R.string.firewall_machine), style = MaterialTheme.typography.bodySmall)
                if (rules.isEmpty()) Text(stringResource(R.string.firewall_none))
                rules.forEachIndexed { index, rule ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                listOfNotNull(protoName(rule.proto), rule.port).joinToString(" "),
                                fontFamily = FontFamily.Monospace,
                            )
                            Text(describe(rule), style = MaterialTheme.typography.bodySmall)
                        }
                        TextButton(onClick = { change { profiles.removeRule(profile.id, index) } }) {
                            Text(stringResource(R.string.firewall_remove))
                        }
                    }
                }
                if (changed && running) {
                    Text(stringResource(R.string.firewall_reconnect), style = MaterialTheme.typography.bodySmall)
                }
                Text(stringResource(R.string.firewall_new), style = MaterialTheme.typography.titleSmall)
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    for (p in listOf("tcp", "udp", "icmp", "any")) {
                        FilterChip(selected = proto == p, onClick = { proto = p }, label = { Text(protoName(p)) })
                    }
                }
                if (ports) {
                    OutlinedTextField(
                        port, { port = it },
                        label = { Text(stringResource(R.string.firewall_port)) },
                        singleLine = true,
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    FilterChip(everyone, { everyone = true }, { Text(stringResource(R.string.firewall_everyone)) })
                    FilterChip(!everyone, { everyone = false }, { Text(stringResource(R.string.firewall_groups)) })
                }
                if (!everyone) {
                    OutlinedTextField(
                        groups, { groups = it },
                        label = { Text(stringResource(R.string.firewall_groups_hint)) },
                        singleLine = true,
                    )
                }
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                OutlinedButton(
                    // every port only if the user chose any protocol
                    enabled = (!ports || port.isNotBlank()) && (everyone || groups.isNotBlank()),
                    onClick = {
                        val added = change {
                            profiles.addRule(profile.id, proto, if (ports) port else null, if (everyone) null else groups)
                        }
                        if (added) {
                            port = ""
                            groups = ""
                        }
                    },
                ) { Text(stringResource(R.string.firewall_add)) }
            }
        },
        confirmButton = { TextButton(onClick = close) { Text(stringResource(R.string.close)) } },
    )
}

@Composable
private fun protoName(proto: String): String =
    if (proto == "any") stringResource(R.string.firewall_any) else proto.uppercase()

/** An enrolled profile: its certificate, and the network's notices. */
@Composable
private fun DetailsDialog(profiles: Profiles, profile: Profile, onSignIn: () -> Unit, onClose: () -> Unit) {
    val summary = remember(profile) { profiles.state(profile.id)?.let { runCatching { Weft.summary(it) }.getOrNull() } }
    val networks = remember(profile) {
        runCatching {
            Weft.inspect(profiles.read(profile.id), profiles.state(profile.id), profiles.routes(profile.id)).routes
        }.getOrNull()
    }
    val notices = profiles.notices(profile.id)
    val none = stringResource(R.string.none)
    val context = LocalContext.current
    // from the VPN service, while this profile runs
    var dns by remember { mutableStateOf<DnsStatus?>(null) }
    DisposableEffect(profile.id) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, intent: Intent) {
                if (intent.getStringExtra(WeftVpnService.EXTRA_PROFILE) != profile.id) return
                dns = intent.getStringExtra(WeftVpnService.EXTRA_JSON)?.let { DnsStatus.parse(it) }
            }
        }
        ContextCompat.registerReceiver(
            context, receiver, IntentFilter(WeftVpnService.ACTION_DNS_STATUS_ANSWER), ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        if (State.read(context) is State.Running) WeftVpnService.dnsStatus(context, profile.id)
        onDispose { context.unregisterReceiver(receiver) }
    }
    AlertDialog(
        onDismissRequest = onClose,
        title = { Text(profile.name) },
        text = {
            Column(
                Modifier.heightIn(max = 480.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                summary?.let {
                    Text(stringResource(R.string.details_server, it.server))
                    if (it.removed) {
                        Text(stringResource(R.string.details_removed), color = MaterialTheme.colorScheme.error)
                    } else {
                        if (it.machine) Text(stringResource(R.string.details_machine))
                        Text(stringResource(R.string.details_addresses, it.addresses.joinToString(", ")))
                        Text(stringResource(R.string.details_groups, it.groups.joinToString(", ").ifEmpty { none }))
                        networks?.let { n -> Text(stringResource(R.string.details_networks, n.joinToString(", ").ifEmpty { none })) }
                        if (it.valid) {
                            Text(stringResource(R.string.details_expires, time(it.notAfter)))
                        } else {
                            Text(stringResource(R.string.details_expired), color = MaterialTheme.colorScheme.error)
                        }
                    }
                }
                if (profiles.reauth(profile.id)) {
                    Text(stringResource(R.string.needs_sign_in), color = MaterialTheme.colorScheme.error)
                }
                dns?.let { DnsDetails(it) }
                Text(stringResource(R.string.notices), style = MaterialTheme.typography.titleSmall)
                if (notices.isEmpty()) Text(stringResource(R.string.no_notices))
                for (notice in notices) {
                    Text(time(notice.time), style = MaterialTheme.typography.bodySmall)
                    Text(notice.text)
                }
            }
        },
        confirmButton = { TextButton(onClick = onClose) { Text(stringResource(R.string.close)) } },
        dismissButton = {
            if (summary?.removed == false) {
                TextButton(onClick = onSignIn) { Text(stringResource(R.string.sign_in_again)) }
            }
        },
    )
}

/** The running resolver's zones, and how its queries went. */
@Composable
private fun DnsDetails(dns: DnsStatus) {
    Text(stringResource(R.string.dns), style = MaterialTheme.typography.titleSmall)
    if (dns.zones.isEmpty()) Text(stringResource(R.string.dns_no_zones))
    for (zone in dns.zones) {
        val servers = zone.servers.map {
            if (it.overlay) stringResource(R.string.dns_through_weft, it.address) else it.address
        }
        val text = if (zone.fallback) R.string.dns_zone else R.string.dns_zone_no_fallback
        Text(stringResource(text, zone.zones.joinToString(", "), servers.joinToString(", ")))
    }
    fun n(key: String) = dns.counters[key] ?: 0L
    if (n("queries") > 0) {
        Text(
            stringResource(
                R.string.dns_counters,
                n("queries"), n("zone_answers"), n("upstream_answers"), n("fallbacks"), n("servfail"),
            ),
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

private fun time(unix: Long): String = DateFormat.getDateTimeInstance().format(Date(unix * 1000))

/**
 * Signing in again to an enrolled profile, through the VPN service, which
 * owns its enrollment thread. [onClose]: whether it worked.
 */
@Composable
private fun ReauthDialog(profile: Profile, onClose: (Boolean) -> Unit) {
    val context = LocalContext.current
    var url by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(true) }
    var code by remember { mutableStateOf("") }

    DisposableEffect(profile.id) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, intent: Intent) {
                if (intent.getStringExtra(WeftVpnService.EXTRA_PROFILE) != profile.id) return
                busy = false
                if (intent.getBooleanExtra(WeftVpnService.EXTRA_DONE, false)) {
                    onClose(true)
                    return
                }
                intent.getStringExtra(WeftVpnService.EXTRA_URL)?.let { url = it }
                error = intent.getStringExtra(WeftVpnService.EXTRA_ERROR)
                if (error != null && !intent.getBooleanExtra(WeftVpnService.EXTRA_AGAIN, false)) url = null
            }
        }
        ContextCompat.registerReceiver(
            context, receiver, IntentFilter(WeftVpnService.ACTION_REAUTH_ANSWER), ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        WeftVpnService.reauth(context, profile.id)
        onDispose { context.unregisterReceiver(receiver) }
    }

    AlertDialog(
        onDismissRequest = {},
        title = { Text(stringResource(R.string.reauth_title, profile.name)) },
        text = {
            IgnoreObscuredTouches()
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                val current = url
                if (busy) Text(stringResource(R.string.enrolling))
                if (current != null) SignInFields(current, code) { code = it }
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            if (url != null) {
                TextButton(enabled = code.isNotBlank() && !busy, onClick = {
                    busy = true
                    error = null
                    WeftVpnService.reauthCode(context, profile.id, code)
                    code = ""
                }) { Text(stringResource(R.string.submit_code)) }
            }
        },
        dismissButton = {
            TextButton(onClick = {
                WeftVpnService.reauthCancel(context, profile.id)
                onClose(false)
            }) { Text(stringResource(R.string.cancel)) }
        },
    )
}

@Composable
private fun describe(state: State): String = when (state) {
    State.Stopped -> stringResource(R.string.state_stopped)
    is State.Connecting -> stringResource(R.string.state_connecting, state.profile)
    is State.Running -> stringResource(R.string.state_running, state.profile)
    is State.Waiting -> stringResource(R.string.state_waiting, state.profile)
    is State.Failed -> stringResource(R.string.state_failed, state.reason)
}

/**
 * The dialog this is in ignores touches while another app's window covers
 * it (Android 10 and 11; from 12 on, the activity hides such windows). Only
 * the dialogs that confirm something: on the whole app, a screen dimmer
 * would make every touch fail.
 */
@Composable
private fun IgnoreObscuredTouches() {
    val view = LocalView.current
    DisposableEffect(view) {
        // a dialog is a window of its own: its root view gets every touch
        view.rootView.filterTouchesWhenObscured = true
        onDispose {}
    }
}
