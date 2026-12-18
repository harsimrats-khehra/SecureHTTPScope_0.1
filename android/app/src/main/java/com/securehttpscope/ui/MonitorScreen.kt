package com.securehttpscope.ui

import android.content.Context
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.securehttpscope.data.Settings
import com.securehttpscope.monitor.MonitorState
import com.securehttpscope.monitor.Protection

@Composable
fun MonitorScreen(context: Context, actions: Actions) {
    val settings = remember { Settings(context) }
    val status by MonitorState.status.collectAsStateWithLifecycle()
    val stats by MonitorState.stats.collectAsStateWithLifecycle()
    var autoProtect by remember { mutableStateOf(settings.autoProtect) }
    var autoAnalyze by remember { mutableStateOf(settings.autoAnalyze) }
    val active = status == Protection.RUNNING || status == Protection.PAUSED || status == Protection.STARTING

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState())
            .statusBarsPadding().padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        SectionTitle("Monitor")

        GlassCard {
            Text(
                when (status) {
                    Protection.RUNNING -> "Monitoring is on"
                    Protection.PAUSED -> "Monitoring is paused"
                    Protection.STARTING -> "Starting..."
                    Protection.PERMISSION_NEEDED -> "Approval needed"
                    Protection.STOPPED -> "Monitoring is off"
                },
                fontSize = 20.sp, fontWeight = FontWeight.Bold, color = Palette.Ink,
            )
            Muted("${stats.flows} connections, ${stats.tlsFlows} with TLS, ${formatBytes(stats.bytes)} seen this session")
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                if (!active) {
                    Button(onClick = actions.start) {
                        Icon(Icons.Default.PlayArrow, null); Spacer(Modifier.width(6.dp)); Text("Start")
                    }
                } else {
                    if (status == Protection.PAUSED) {
                        Button(onClick = actions.resume) {
                            Icon(Icons.Default.PlayArrow, null); Spacer(Modifier.width(6.dp)); Text("Resume")
                        }
                    } else {
                        OutlinedButton(onClick = actions.pause) {
                            Icon(Icons.Default.Pause, null); Spacer(Modifier.width(6.dp)); Text("Pause")
                        }
                    }
                    Button(
                        onClick = actions.stop,
                        colors = ButtonDefaults.buttonColors(containerColor = Palette.Red),
                    ) { Icon(Icons.Default.Stop, null); Spacer(Modifier.width(6.dp)); Text("Stop") }
                }
            }
            Muted("Pause keeps your internet working but records nothing. Stop turns the tunnel off and keeps it off until you press Start.", Modifier.padding(top = 10.dp))
        }

        GlassCard {
            Text("Automatic behaviour", fontWeight = FontWeight.Bold, color = Palette.Ink)
            SwitchRow(
                "Start automatically", "Starts when you open the app, after a restart, and if Android stops the service. A manual Stop always wins.",
                autoProtect,
            ) { autoProtect = it; settings.autoProtect = it }
            SwitchRow(
                "Analyze automatically", "Every ${settings.autoAnalyzeMinutes} minutes, send connection metadata to the backend you set in Settings. Off by default; nothing is uploaded otherwise.",
                autoAnalyze,
            ) { autoAnalyze = it; settings.autoAnalyze = it }
        }

        GlassCard {
            Text("What is collected", fontWeight = FontWeight.Bold, color = Palette.Ink)
            Muted(
                "Destination address and port, byte and packet counts, timing, and the visible parts of the TLS " +
                    "handshake (server name, versions, cipher suites, and certificates for TLS 1.2). " +
                    "Page content, passwords and messages are never read or stored.",
                Modifier.padding(top = 4.dp),
            )
        }

        OutlinedButton(onClick = actions.newSession, modifier = Modifier.fillMaxWidth()) { Text("Clear this session's data") }
    }
}

@Composable
fun SwitchRow(title: String, detail: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(top = 10.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, color = Palette.Ink, fontWeight = FontWeight.Medium)
            Muted(detail)
        }
        Switch(checked, onChange)
    }
}
