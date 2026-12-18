package com.securehttpscope.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color

object Palette {
    val Blue = Color(0xFF1E6BFF)
    val BlueSoft = Color(0xFFDCEBFF)
    val Green = Color(0xFF16A34A)
    val GreenBright = Color(0xFF22C55E)
    val GreenSoft = Color(0xFFD6F5E3)
    val Amber = Color(0xFFD97706)
    val AmberSoft = Color(0xFFFFEBC8)
    val Red = Color(0xFFDC2626)
    val RedSoft = Color(0xFFFFDADA)
    val Grey = Color(0xFF64748B)
    val GreySoft = Color(0xFFE8EDF4)
    val Ink = Color(0xFF0F1B3D)
    val Muted = Color(0xFF5B6B8C)
}

@Composable
fun SecureTheme(content: @Composable () -> Unit) {
    // The design is a light, glassy look; it stays light even in system dark mode.
    @Suppress("UNUSED_VARIABLE") val dark = isSystemInDarkTheme()
    MaterialTheme(
        colorScheme = lightColorScheme(primary = Palette.Blue, onSurface = Palette.Ink),
        content = content,
    )
}

@Composable
fun AppBackground(content: @Composable () -> Unit) {
    Box(
        Modifier.fillMaxSize().background(
            Brush.verticalGradient(listOf(Color(0xFFDDEEFF), Color(0xFFE9F9F1))),
        ),
    ) { content() }
}
