package com.claudeguard.vpn.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

object VpnColors {
    val BgDark = Color(0xFF101518)
    val SurfaceDark = Color(0xFF171E23)
    val CardDark = Color(0xFF1E282E)
    val BorderDark = Color(0xFF2D3A42)
    val TextPrimary = Color(0xFFF1F5F8)
    val TextSecondary = Color(0xFF94A3B0)
    val AccentTeal = Color(0xFF14B8A6)
    val AccentTealBg = Color(0xFF123030)
    val AccentTerracotta = Color(0xFFD97757)
    val ShieldGreen = Color(0xFF22C55E)
    val ShieldGreenBg = Color(0xFF122C1E)
    val KillRed = Color(0xFFEF4444)
    val KillRedBg = Color(0xFF361619)
    val WarnAmber = Color(0xFFF59E0B)
    val WarnAmberBg = Color(0xFF332610)
}

private val VpnDarkScheme = darkColorScheme(
    primary = VpnColors.AccentTeal,
    onPrimary = Color(0xFF061A1A),
    secondary = VpnColors.AccentTerracotta,
    onSecondary = Color(0xFF180C08),
    background = VpnColors.BgDark,
    onBackground = VpnColors.TextPrimary,
    surface = VpnColors.SurfaceDark,
    onSurface = VpnColors.TextPrimary,
    surfaceVariant = VpnColors.CardDark,
    onSurfaceVariant = VpnColors.TextSecondary,
    error = VpnColors.KillRed,
    outline = VpnColors.BorderDark
)

@Composable
fun ClaudeAppGuardTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = VpnDarkScheme,
        content = content
    )
}
