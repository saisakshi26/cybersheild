package com.cybershield.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val NavyBg = Color(0xFF090F1D)
val CardBg = Color(0xFF111B2E)
val InnerCardBg = Color(0xFF0C1526)
val CyberCyan = Color(0xFF22D3EE)
val RiskRed = Color(0xFFFCA5A5)
val RiskAmber = Color(0xFFFCD34D)
val RiskGreen = Color(0xFF6EE7B7)

private val CyberShieldColorScheme = darkColorScheme(
    primary = CyberCyan,
    onPrimary = Color(0xFF07111F),
    background = NavyBg,
    onBackground = Color(0xFFF1F5F9),
    surface = CardBg,
    onSurface = Color(0xFFF1F5F9),
    surfaceVariant = InnerCardBg,
    onSurfaceVariant = Color(0xFF94A3B8)
)

@Composable
fun CyberShieldTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = CyberShieldColorScheme,
        content = content
    )
}
