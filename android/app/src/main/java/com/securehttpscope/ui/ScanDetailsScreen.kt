package com.securehttpscope.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.securehttpscope.data.Website

private val TABS = listOf("Overview", "Certificate", "TLS", "Packets")

@Composable
fun ScanDetailsScreen(website: Website, onBack: () -> Unit) {
    var tab by rememberSaveable { mutableStateOf(0) }
    val (statusText, statusTone) = statusPill(website.status)

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState())
            .statusBarsPadding().padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") }
            SectionTitle("Scan Details", Modifier.padding(start = 8.dp))
        }

        GlassCard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                LetterBadge(website.hostname, 52.dp)
                Column(Modifier.weight(1f).padding(horizontal = 12.dp)) {
                    Text(website.hostname, fontSize = 20.sp, fontWeight = FontWeight.Bold, color = Palette.Ink)
                    Muted(
                        when (website.confidence) {
                            "identified" -> "Name from TLS SNI"
                            "probable" -> "Name from a matching DNS answer"
                            else -> "No name evidence"
                        },
                    )
                }
                Pill(statusText, statusTone)
            }
        }

        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            TABS.forEachIndexed { index, name ->
                Column(Modifier.clickable { tab = index }, horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(
                        name, fontSize = 15.sp, color = if (tab == index) Palette.Blue else Palette.Ink,
                        fontWeight = if (tab == index) FontWeight.SemiBold else FontWeight.Normal,
                    )
                    if (tab == index) HorizontalDivider(Modifier.width(40.dp), thickness = 2.dp, color = Palette.Blue)
                    else Spacer(Modifier.height(2.dp))
                }
            }
        }

        when (tab) {
            0 -> Overview(website)
            1 -> CertificateTab(website)
            2 -> TlsTab(website)
            else -> PacketsTab(website)
        }
    }
}

@Composable
private fun CertificateCard(website: Website) {
    GlassCard {
        val cert = website.certificate
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Default.VerifiedUser, null, tint = Palette.Blue)
            Text("TLS Certificate Health", Modifier.weight(1f).padding(start = 8.dp), fontSize = 18.sp,
                fontWeight = FontWeight.Bold, color = Palette.Ink)
            if (cert != null) {
                when (cert.chainStatus) {
                    "trusted" -> Pill("Valid", Tone.Good)
                    "untrusted" -> Pill("Not trusted", Tone.Warn)
                    "invalid_hostname" -> Pill("Name mismatch", Tone.Bad)
                    "verification_error", "invalid_configuration" -> Pill("Check failed", Tone.Warn)
                    else -> Pill("Not checked", Tone.Neutral)
                }
            }
        }
        if (cert == null) {
            Muted(website.certificateNote ?: "No certificate was visible.", Modifier.padding(top = 8.dp))
        } else {
            KeyValue("Issuer", cert.issuer)
            KeyValue("Subject", cert.subject)
            KeyValue("Valid until", cert.validUntil?.take(10))
            KeyValue("Key", cert.key)
            Muted(
                when (cert.chainStatus) {
                    "trusted" -> "The certificate chain validated against the trusted root store."
                    else -> cert.chainMessage ?: "The chain could not be validated."
                },
                Modifier.padding(top = 6.dp),
            )
            Muted("Revocation is not checked during passive analysis.", Modifier.padding(top = 4.dp))
        }
    }
}

@Composable
private fun Overview(website: Website) {
    CertificateCard(website)
    GlassCard {
        Text("What the phone could observe", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = Palette.Ink)
        CheckLine("Server name (SNI) or DNS answer", website.confidence != "unknown")
        CheckLine("TLS version selected by the server", website.tlsVersions.isNotEmpty())
        CheckLine("Cipher suite selected by the server", website.ciphers.isNotEmpty())
        CheckLine("Certificate (visible in TLS 1.2 and earlier)", website.certificate != null)
        Muted(
            "HTTP security headers such as HSTS or CSP travel inside encrypted HTTPS, " +
                "so they cannot be read passively and are not shown.",
            Modifier.padding(top = 6.dp),
        )
    }
    GlassCard {
        Text("Packet Flow", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = Palette.Ink)
        KeyValue("Total Packets", "%,d".format(website.packets))
        KeyValue("Total Bytes", formatBytes(website.bytes))
        KeyValue("Longest connection", "%.1f s".format(website.durationSeconds))
    }
    ResultCard(website)
}

@Composable
private fun ResultCard(website: Website) {
    val problems = website.findings.filter { it.severity != "Informational" }
    GlassCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                if (problems.isEmpty()) Icons.Default.CheckCircle else Icons.Default.Warning, null,
                tint = if (problems.isEmpty()) Palette.GreenBright else Palette.Amber,
                modifier = Modifier.size(36.dp),
            )
            Column(Modifier.padding(start = 12.dp)) {
                Text("Analysis Result", fontWeight = FontWeight.Bold, color = Palette.Ink)
                Text(
                    if (problems.isEmpty()) "No weak TLS settings were found in what was observable."
                    else "${problems.size} TLS setting(s) deserve review. See the TLS tab.",
                    color = Palette.Ink, fontSize = 14.sp,
                )
            }
        }
    }
}

@Composable
private fun CertificateTab(website: Website) = CertificateCard(website)

@Composable
private fun TlsTab(website: Website) {
    GlassCard {
        Text("Negotiated settings", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = Palette.Ink)
        KeyValue("TLS version", website.tlsVersions.joinToString().ifEmpty { null })
        KeyValue("Cipher suite", website.ciphers.joinToString().ifEmpty { null })
        KeyValue("Destination", website.ips.joinToString().ifEmpty { null })
    }
    GlassCard {
        Text("Findings", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = Palette.Ink)
        if (website.findings.isEmpty()) Muted("No rule findings for this website.", Modifier.padding(top = 6.dp))
        website.findings.forEach { FindingRow(it) }
    }
}

@Composable
private fun PacketsTab(website: Website) {
    GlassCard {
        KeyValue("Connections", "${website.connections}")
        KeyValue("Total packets", "%,d".format(website.packets))
        KeyValue("Total bytes", formatBytes(website.bytes))
        KeyValue("Longest connection", "%.1f s".format(website.durationSeconds))
        KeyValue("Addresses", website.ips.joinToString().ifEmpty { null })
        Muted("Only counts and timing are recorded. Payload content is never stored.", Modifier.padding(top = 6.dp))
    }
}
