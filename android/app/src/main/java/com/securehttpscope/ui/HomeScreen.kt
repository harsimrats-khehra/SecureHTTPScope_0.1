package com.securehttpscope.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.securehttpscope.monitor.MonitorState
import com.securehttpscope.monitor.Protection

@Composable
fun HomeScreen(busy: Boolean, actions: Actions, onOpenWebsite: (String) -> Unit) {
    val status by MonitorState.status.collectAsStateWithLifecycle()
    val stats by MonitorState.stats.collectAsStateWithLifecycle()
    val traffic by MonitorState.traffic.collectAsStateWithLifecycle()
    val summary by MonitorState.summary.collectAsStateWithLifecycle()
    val error by MonitorState.lastError.collectAsStateWithLifecycle()

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState())
            .statusBarsPadding().padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Default.Security, null, tint = Palette.Blue, modifier = Modifier.size(44.dp))
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text("SecureHTTPScope", fontSize = 22.sp, fontWeight = FontWeight.Bold, color = Palette.Ink)
                Muted("Deep HTTPS Security Analyzer")
            }
        }

        ProtectionBanner(status, stats.flows, stats.tlsFlows, actions)

        GlassCard {
            ScoreGauge(summary?.score, summary?.scoreLabel ?: "Run an analysis")
            summary?.let { Muted(it.scoreNote, Modifier.padding(top = 8.dp)) }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            StatTile(Icons.Default.Public, "${summary?.connections ?: stats.flows}", "Connections", Tone.Info, Modifier.weight(1f))
            StatTile(Icons.Default.Lock, summary?.tlsVersion ?: "N/A", "TLS version", Tone.Info, Modifier.weight(1f))
            StatTile(
                Icons.Default.VerifiedUser,
                summary?.securePercent?.let { "$it%" } ?: "N/A", "No issues", Tone.Good, Modifier.weight(1f),
            )
            StatTile(
                Icons.Default.Warning, "${summary?.alerts ?: 0}", "Alerts",
                if ((summary?.alerts ?: 0) > 0) Tone.Warn else Tone.Neutral, Modifier.weight(1f),
            )
        }

        Button(onClick = actions.analyze, enabled = !busy && stats.flows > 0, modifier = Modifier.fillMaxWidth()) {
            if (busy) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = androidx.compose.ui.graphics.Color.White)
            else Text("Analyze now")
        }
        error?.let { Text(it, color = Palette.Red, fontSize = 13.sp) }

        GlassCard {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("Live Traffic", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = Palette.Ink)
                Muted("${formatBytes(stats.bytes)} total")
            }
            Spacer(Modifier.height(8.dp))
            TrafficChart(traffic)
        }

        GlassCard {
            Text("Recent Connections", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = Palette.Ink)
            val recent = summary?.recent.orEmpty()
            if (recent.isEmpty()) {
                Muted("Run an analysis to list the connections that were observed.", Modifier.padding(top = 8.dp))
            }
            recent.take(8).forEach { item ->
                Row(
                    Modifier.fillMaxWidth().clickable { onOpenWebsite(item.host) }.padding(vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    LetterBadge(item.host)
                    Column(Modifier.weight(1f).padding(horizontal = 10.dp)) {
                        Text(item.host, color = Palette.Ink, maxLines = 1, fontWeight = FontWeight.Medium)
                        if (item.host != item.address) Muted(item.address)
                    }
                    Text(item.protocol, color = Palette.Ink, fontSize = 13.sp, modifier = Modifier.padding(end = 8.dp))
                    val (text, tone) = statusPill(item.status)
                    Pill(text, tone)
                }
            }
        }
    }
}

@Composable
private fun ProtectionBanner(status: Protection, flows: Int, tlsFlows: Int, actions: Actions) {
    val (title, detail, tone) = when (status) {
        Protection.RUNNING -> Triple("Live analysis active", "Monitoring network metadata ($flows connections, $tlsFlows with TLS)", Tone.Good)
        Protection.PAUSED -> Triple("Monitoring paused", "Nothing is being recorded. Your traffic still flows.", Tone.Warn)
        Protection.STARTING -> Triple("Starting...", "Setting up the secure tunnel", Tone.Info)
        Protection.PERMISSION_NEEDED -> Triple("Approval needed", "Android must confirm the VPN before monitoring can start.", Tone.Warn)
        Protection.STOPPED -> Triple("Monitoring is off", "Start it to watch connection security.", Tone.Neutral)
    }
    GlassCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                if (status == Protection.RUNNING) Icons.Default.CheckCircle else Icons.Default.Info,
                null, tint = tone.fg, modifier = Modifier.size(34.dp),
            )
            Column(Modifier.weight(1f).padding(horizontal = 12.dp)) {
                Text(title, fontWeight = FontWeight.Bold, color = Palette.Ink)
                Muted(detail)
            }
            when (status) {
                Protection.STOPPED, Protection.PERMISSION_NEEDED -> TextButton(onClick = actions.start) { Text("Start") }
                Protection.PAUSED -> TextButton(onClick = actions.resume) { Text("Resume") }
                else -> {}
            }
        }
    }
}
