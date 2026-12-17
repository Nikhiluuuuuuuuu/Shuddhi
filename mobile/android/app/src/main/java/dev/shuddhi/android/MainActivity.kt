package dev.shuddhi.android

import android.app.role.RoleManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateIntAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Shapes
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import uniffi.shuddhi_ffi.FfiCleaningPreset
import uniffi.shuddhi_ffi.cleanTextMobile

/**
 * Android 15/16 Material 3 Expressive dashboard displaying ONLY automatic protection statistics
 * and the bottom-pinned self-update action button — zero manual copy/paste UI.
 */
class MainActivity : ComponentActivity() {
    private val roleLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { /* Role confirmation handled by system */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        ShuddhiStatsStore.refresh(this)
        requestBrowserBrokerRoleOnce()

        setContent {
            ShuddhiExpressiveTheme {
                val stats by ShuddhiStatsStore.stats.collectAsState()
                val updateState by ShuddhiUpdateManager.state.collectAsState()

                ShuddhiStatsScreen(
                    stats = stats,
                    updateState = updateState,
                    onCheckUpdates = { ShuddhiUpdateManager.checkAndUpgrade(this) }
                )
            }
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) {
            ShuddhiStatsStore.refresh(this)
            autoCleanClipboardSilently()
        }
    }

    private fun autoCleanClipboardSilently() {
        val cb = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val raw = cb.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim().orEmpty()
        if (raw.isEmpty() || !raw.contains("://") || ShuddhiStatsStore.shouldSkipAutoClipboard(this, raw)) {
            return
        }
        val res = cleanTextMobile(raw, FfiCleaningPreset.BALANCED)
        if (res.changed && res.cleanedText != raw) {
            ShuddhiStatsStore.markAutoClipboardCleaned(this, res.cleanedText)
            cb.setPrimaryClip(ClipData.newPlainText("Shuddhi Clean URL", res.cleanedText))
            ShuddhiStatsStore.recordTextResult(this, res)
        }
    }

    private fun requestBrowserBrokerRoleOnce() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            !ShuddhiStatsStore.hasPromptedBrokerRole(this)
        ) {
            val rm = getSystemService(RoleManager::class.java)
            if (rm != null && rm.isRoleAvailable(RoleManager.ROLE_BROWSER) && !rm.isRoleHeld(RoleManager.ROLE_BROWSER)) {
                ShuddhiStatsStore.markPromptedBrokerRole(this)
                roleLauncher.launch(rm.createRequestRoleIntent(RoleManager.ROLE_BROWSER))
            }
        }
    }
}

@Composable
private fun ShuddhiExpressiveTheme(content: @Composable () -> Unit) {
    val darkTheme = isSystemInDarkTheme()
    val context = LocalContext.current

    val colorScheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
    } else if (darkTheme) {
        darkColorScheme(
            primary = Color(0xFFD0BCFF),
            onPrimary = Color(0xFF381E72),
            surface = Color(0xFF141218),
            surfaceContainerHigh = Color(0xFF2B2930),
            onSurface = Color(0xFFE6E0E9),
            onSurfaceVariant = Color(0xFFCAC4D0)
        )
    } else {
        lightColorScheme(
            primary = Color(0xFF6750A4),
            onPrimary = Color(0xFFFFFFFF),
            surface = Color(0xFFFEF7FF),
            surfaceContainerHigh = Color(0xFFF3EDF7),
            onSurface = Color(0xFF1D1B20),
            onSurfaceVariant = Color(0xFF49454F)
        )
    }

    val expressiveShapes = Shapes(
        small = RoundedCornerShape(14.dp),
        medium = RoundedCornerShape(22.dp),
        large = RoundedCornerShape(28.dp),
        extraLarge = RoundedCornerShape(32.dp)
    )

    MaterialTheme(
        colorScheme = colorScheme,
        shapes = expressiveShapes,
        content = content
    )
}

@Composable
private fun ShuddhiStatsScreen(
    stats: ShuddhiStats,
    updateState: AndroidUpdateState,
    onCheckUpdates: () -> Unit
) {
    Scaffold(
        containerColor = MaterialTheme.colorScheme.surface,
        bottomBar = {
            BottomUpdateFooter(
                updateState = updateState,
                onCheckUpdates = onCheckUpdates
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .padding(innerPadding)
                .padding(horizontal = 20.dp, vertical = 20.dp),
            verticalArrangement = Arrangement.spacedBy(20.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = "Shuddhi",
                        style = MaterialTheme.typography.headlineLarge.copy(
                            fontWeight = FontWeight.Bold,
                            letterSpacing = (-0.5).sp
                        ),
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Text(
                        text = "Automatic URL Protection",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                Surface(
                    shape = CircleShape,
                    color = MaterialTheme.colorScheme.secondaryContainer,
                    tonalElevation = 2.dp
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(8.dp)
                                .clip(CircleShape)
                                .background(Color(0xFF22C55E))
                        )
                        Text(
                            text = "Active",
                            style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.SemiBold),
                            color = MaterialTheme.colorScheme.onSecondaryContainer
                        )
                    }
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    ExpressiveStatCard(
                        modifier = Modifier.weight(1f),
                        label = "Links Cleaned",
                        numericValue = stats.linksCleaned.toInt(),
                        formattedOverride = null
                    )
                    ExpressiveStatCard(
                        modifier = Modifier.weight(1f),
                        label = "Trackers Stripped",
                        numericValue = stats.trackersStripped.toInt(),
                        formattedOverride = null
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    ExpressiveStatCard(
                        modifier = Modifier.weight(1f),
                        label = "Redirects Bypassed",
                        numericValue = stats.hopsUnwrapped.toInt(),
                        formattedOverride = null
                    )
                    ExpressiveStatCard(
                        modifier = Modifier.weight(1f),
                        label = "Bytes Saved",
                        numericValue = 0,
                        formattedOverride = formatCompactBytes(stats.bytesSaved)
                    )
                }
            }

            Spacer(modifier = Modifier.weight(1f))
        }
    }
}

@Composable
private fun ExpressiveStatCard(
    modifier: Modifier = Modifier,
    label: String,
    numericValue: Int,
    formattedOverride: String?
) {
    val animatedNum by animateIntAsState(
        targetValue = numericValue,
        animationSpec = spring(
            dampingRatio = Spring.DampingRatioLowBouncy,
            stiffness = Spring.StiffnessMediumLow
        ),
        label = label
    )

    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(24.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        tonalElevation = 3.dp
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp, vertical = 20.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Text(
                text = formattedOverride ?: animatedNum.toString(),
                style = MaterialTheme.typography.headlineMedium.copy(
                    fontWeight = FontWeight.Bold,
                    fontFeatureSettings = "tnum"
                ),
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun BottomUpdateFooter(
    updateState: AndroidUpdateState,
    onCheckUpdates: () -> Unit
) {
    val isBusy = updateState is AndroidUpdateState.Checking ||
        updateState is AndroidUpdateState.Downloading ||
        updateState is AndroidUpdateState.Verifying ||
        updateState is AndroidUpdateState.Installing

    val label = when (updateState) {
        AndroidUpdateState.Idle -> "Check for Updates"
        AndroidUpdateState.Checking -> "Checking for Updates..."
        is AndroidUpdateState.UpToDate -> "Up to Date · v${updateState.version}"
        is AndroidUpdateState.Downloading -> "Downloading v${updateState.version} (${updateState.percent}%)"
        is AndroidUpdateState.Verifying -> "Verifying v${updateState.version}..."
        is AndroidUpdateState.Installing -> "Upgrading to v${updateState.version}..."
        is AndroidUpdateState.NeedsInstallPermission -> "Allow Install & Upgrade v${updateState.version}"
        is AndroidUpdateState.Error -> "Retry Update Check"
    }

    val caption = when (updateState) {
        AndroidUpdateState.Idle -> "Version ${BuildConfig.VERSION_NAME}"
        is AndroidUpdateState.UpToDate -> "Shuddhi v${updateState.version} is the latest release"
        is AndroidUpdateState.NeedsInstallPermission -> "Grant permission once to finish direct upgrade"
        is AndroidUpdateState.Error -> updateState.message
        else -> null
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(horizontal = 20.dp, vertical = 14.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        if (caption != null) {
            Text(
                text = caption,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }

        Button(
            onClick = onCheckUpdates,
            enabled = !isBusy,
            shape = CircleShape,
            colors = ButtonDefaults.buttonColors(
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary
            ),
            modifier = Modifier
                .fillMaxWidth()
                .height(56.dp)
        ) {
            if (isBusy) {
                CircularProgressIndicator(
                    modifier = Modifier
                        .size(18.dp)
                        .padding(end = 2.dp),
                    strokeWidth = 2.dp,
                    color = MaterialTheme.colorScheme.onPrimary
                )
                Spacer(modifier = Modifier.size(10.dp))
            }
            Text(
                text = label,
                style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold)
            )
        }
    }
}
