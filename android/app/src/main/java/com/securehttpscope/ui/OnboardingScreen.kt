package com.securehttpscope.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Composable
fun OnboardingScreen(onAccept: () -> Unit) {
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState())
            .statusBarsPadding().padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Icon(Icons.Default.Security, null, tint = Palette.Blue, modifier = Modifier.size(64.dp))
        Text("Welcome to SecureHTTPScope", fontSize = 26.sp, color = Palette.Ink, style = MaterialTheme.typography.headlineSmall)
        GlassCard {
            Text("What this app does", color = Palette.Ink, style = MaterialTheme.typography.titleMedium)
            Muted("It rates how securely your phone's HTTPS connections are set up, by looking at connection metadata.", Modifier.padding(top = 4.dp))
        }
        GlassCard {
            Text("How it works", color = Palette.Ink, style = MaterialTheme.typography.titleMedium)
            Muted(
                "Android will ask you to approve a VPN connection. The VPN stays on your phone: your traffic is passed " +
                    "straight on to the internet and only metadata is noted. A notification is always visible while " +
                    "monitoring runs, and you can pause or stop it at any time.",
                Modifier.padding(top = 4.dp),
            )
        }
        GlassCard {
            Text("What is never done", color = Palette.Ink, style = MaterialTheme.typography.titleMedium)
            Muted(
                "No decryption of HTTPS, no reading of page content or passwords, and no upload anywhere unless you " +
                    "set up your own analysis server and ask for it.",
                Modifier.padding(top = 4.dp),
            )
        }
        GlassCard {
            Text("Runs in the background", color = Palette.Ink, style = MaterialTheme.typography.titleMedium)
            Muted(
                "After you approve once, protection starts by itself whenever you open the app or restart your phone. " +
                    "Pressing Stop turns it off until you press Start, and you can switch automatic start off in the Monitor tab.",
                Modifier.padding(top = 4.dp),
            )
        }
        Button(onClick = onAccept, modifier = Modifier.fillMaxWidth()) { Text("I understand, enable protection") }
    }
}
