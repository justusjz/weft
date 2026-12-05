package dev.nefario.weft

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                App(Profiles(this))
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun App(profiles: Profiles) {
    val context = LocalContext.current
    var list by remember { mutableStateOf(profiles.list()) }
    var selected by remember { mutableStateOf(profiles.selected()) }
    var state by remember { mutableStateOf(State.read(context)) }
    /** A message to show in a dialog, e.g. why an import failed. */
    var message by remember { mutableStateOf<String?>(null) }
    var deleting by remember { mutableStateOf<Profile?>(null) }

    DisposableEffect(Unit) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, intent: Intent) {
                state = State.read(c)
            }
        }
        ContextCompat.registerReceiver(
            context, receiver, IntentFilter(State.ACTION_CHANGED), ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        state = State.read(context)
        onDispose { context.unregisterReceiver(receiver) }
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

    Scaffold(topBar = { TopAppBar(title = { Text(stringResource(R.string.app_name)) }) }) { padding ->
        Column(
            Modifier.padding(padding).padding(16.dp).fillMaxSize(),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text(describe(state), style = MaterialTheme.typography.titleMedium)
            val active = state is State.Running || state is State.Connecting
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (active) {
                    Button(onClick = { WeftVpnService.disconnect(context) }) {
                        Text(stringResource(R.string.disconnect))
                    }
                } else {
                    Button(enabled = selected != null, onClick = {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
                        }
                        val ask = VpnService.prepare(context)
                        if (ask != null) permission.launch(ask) else connect()
                    }) {
                        Text(stringResource(R.string.connect))
                    }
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
                            profiles.select(profile.id)
                            selected = profile.id
                        },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(selected = profile.id == selected, onClick = null)
                        Text(profile.name, Modifier.weight(1f).padding(start = 8.dp))
                        TextButton(onClick = { deleting = profile }) {
                            Text(stringResource(R.string.delete))
                        }
                    }
                }
            }
        }
    }

    message?.let {
        AlertDialog(
            onDismissRequest = { message = null },
            confirmButton = { TextButton(onClick = { message = null }) { Text(stringResource(R.string.ok)) } },
            text = { Text(it) },
        )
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

@Composable
private fun describe(state: State): String = when (state) {
    State.Stopped -> stringResource(R.string.state_stopped)
    is State.Connecting -> stringResource(R.string.state_connecting, state.profile)
    is State.Running -> stringResource(R.string.state_running, state.profile)
    is State.Failed -> stringResource(R.string.state_failed, state.reason)
}
