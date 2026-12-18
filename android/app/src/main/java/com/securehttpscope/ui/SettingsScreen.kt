package com.securehttpscope.ui

import android.content.Context
import android.content.Intent
import android.provider.Settings as AndroidSettings
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.securehttpscope.data.BackendClient
import com.securehttpscope.data.Settings
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(context: Context) {
    val settings = remember { Settings(context) }
    val scope = rememberCoroutineScope()
    var url by remember { mutableStateOf(settings.backendUrl) }
    var key by remember { mutableStateOf(settings.apiKey) }
    var minutes by remember { mutableStateOf(settings.autoAnalyzeMinutes) }
    var test by remember { mutableStateOf<String?>(null) }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState())
            .statusBarsPadding().padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        SectionTitle("Settings")

        GlassCard {
            Text("Analysis backend", color = Palette.Ink, style = MaterialTheme.typography.titleMedium)
            Muted("Your own SecureHTTPScope server. Metadata is sent only here, and only when you analyze.")
            OutlinedTextField(
                url, { url = it }, label = { Text("Address (https://...)") }, singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
            )
            OutlinedTextField(
                key, { key = it }, label = { Text("API key") }, singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
            )
            Row(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = {
                    settings.backendUrl = url; settings.apiKey = key
                    scope.launch {
                        test = BackendClient(settings).health().fold({ it }, { it.message ?: "Connection failed" })
                    }
                }) { Text("Save and test") }
            }
            test?.let { Muted(it, Modifier.padding(top = 6.dp)) }
        }

        GlassCard {
            Text("Automatic analysis interval", color = Palette.Ink, style = MaterialTheme.typography.titleMedium)
            Row(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(5, 15, 30, 60).forEach { m ->
                    FilterChip(
                        selected = minutes == m,
                        onClick = { minutes = m; settings.autoAnalyzeMinutes = m },
                        label = { Text("$m min") },
                    )
                }
            }
            Muted("Used only when \"Analyze automatically\" is on in the Monitor tab.", Modifier.padding(top = 6.dp))
        }

        GlassCard {
            Text("Keep protection running", color = Palette.Ink, style = MaterialTheme.typography.titleMedium)
            Muted(
                "Android can stop background apps to save battery. For the most reliable always-on monitoring, " +
                    "turn on Always-on VPN for SecureHTTPScope and allow unrestricted battery use.",
            )
            Row(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = {
                    context.startActivity(Intent(AndroidSettings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                }) { Text("VPN settings") }
                OutlinedButton(onClick = {
                    context.startActivity(
                        Intent(AndroidSettings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                    )
                }) { Text("Battery") }
            }
        }

        GlassCard {
            Text("About and limits", color = Palette.Ink, style = MaterialTheme.typography.titleMedium)
            Muted(
                "SecureHTTPScope never decrypts HTTPS. TLS 1.3, QUIC and Encrypted Client Hello hide details, " +
                    "IPv6 and ICMP are not monitored, and Android or the user can stop monitoring at any time. " +
                    "Missing information is shown as missing, never as a vulnerability.",
                Modifier.padding(top = 4.dp),
            )
        }
    }
}
