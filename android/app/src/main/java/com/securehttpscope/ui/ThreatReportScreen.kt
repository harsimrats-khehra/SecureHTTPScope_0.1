package com.securehttpscope.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.securehttpscope.data.Finding
import com.securehttpscope.monitor.MonitorState

@Composable
fun FindingRow(finding: Finding) {
    val (icon, tone) = when (finding.severity) {
        "High" -> Icons.Default.Error to Tone.Bad
        "Medium" -> Icons.Default.Warning to Tone.Warn
        else -> Icons.Default.Info to Tone.Info
    }
    Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalAlignment = Alignment.Top) {
        Icon(icon, null, tint = tone.fg, modifier = Modifier.size(28.dp))
        Column(Modifier.weight(1f).padding(horizontal = 10.dp)) {
            Text(finding.title, fontWeight = FontWeight.SemiBold, color = Palette.Ink)
            Text(finding.description, fontSize = 13.sp, color = Palette.Muted)
        }
        Muted(finding.ruleId)
    }
}

@Composable
fun ThreatReportScreen(busy: Boolean, actions: Actions) {
    val summary by MonitorState.summary.collectAsStateWithLifecycle()
    var showLimits by remember { mutableStateOf(false) }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState())
            .statusBarsPadding().padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        SectionTitle("Threat Report")
        val s = summary
        if (s == null) {
            GlassCard {
                Text("No report yet", fontWeight = FontWeight.Bold, color = Palette.Ink)
                Muted("Run an analysis from the Home tab. The report is created by your analysis backend.", Modifier.padding(top = 4.dp))
            }
            return@Column
        }

        GlassCard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.Description, null, tint = Palette.Blue, modifier = Modifier.size(40.dp))
                Column(Modifier.weight(1f).padding(horizontal = 12.dp)) {
                    Text("Security Report", fontWeight = FontWeight.Bold, color = Palette.Ink)
                    Muted("Generated ${s.generatedAt.take(16).replace('T', ' ')} UTC")
                }
                Button(onClick = actions.exportPdf, enabled = !busy) { Text("Export PDF") }
            }
        }

        GlassCard {
            Text("Executive Summary", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = Palette.Ink)
            Text(s.executiveSummary, Modifier.padding(top = 8.dp), color = Palette.Ink, fontSize = 15.sp)
        }

        GlassCard {
            Text("Findings Overview", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = Palette.Ink)
            Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SeverityTile(s.info, "Info", Icons.Default.Info, Tone.Info, Modifier.weight(1f))
                SeverityTile(s.medium, "Medium", Icons.Default.Warning, Tone.Warn, Modifier.weight(1f))
                SeverityTile(s.high, "High", Icons.Default.Error, Tone.Bad, Modifier.weight(1f))
            }
            if (s.certificateIssues > 0) {
                Muted(
                    "${s.certificateIssues} certificate(s) could not be validated as trusted. " +
                        "This is reported separately from the score.",
                    Modifier.padding(top = 10.dp),
                )
            }
            if (s.unusualFlows > 0) {
                Muted(
                    "${s.unusualFlows} flow(s) also looked unusual compared with the rest of this session. " +
                        "That is a hint to look closer, not proof of an attack.",
                    Modifier.padding(top = 10.dp),
                )
            }
        }

        GlassCard {
            Text("Detailed Findings", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = Palette.Ink)
            if (s.findings.isEmpty()) Muted("No configured rule produced a finding.", Modifier.padding(top = 6.dp))
            s.findings.forEach { FindingRow(it) }
        }

        GlassCard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.Lightbulb, null, tint = Palette.Amber, modifier = Modifier.size(32.dp))
                Column(Modifier.padding(start = 12.dp)) {
                    Text("Recommendations", fontWeight = FontWeight.Bold, color = Palette.Ink)
                    s.recommendations.forEach { Text(it, fontSize = 14.sp, color = Palette.Ink) }
                }
            }
        }

        TextButton(onClick = { showLimits = !showLimits }) {
            Text(if (showLimits) "Hide limitations" else "How to read this report")
        }
        if (showLimits) GlassCard { s.limitations.forEach { Muted("- $it", Modifier.padding(bottom = 4.dp)) } }
    }
}
