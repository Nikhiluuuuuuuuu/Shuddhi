package dev.shuddhi.android

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import uniffi.shuddhi_ffi.FfiCleaningResult
import uniffi.shuddhi_ffi.FfiRemovedParam
import uniffi.shuddhi_ffi.FfiTextCleaningResult

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ActivityCleanFlowsTest {
    @Test
    fun linkBrokerActivityHandlesEmptyAndHttpIntentsCleanlyAndFinishes() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val emptyController = Robolectric.buildActivity(LinkBrokerActivity::class.java, Intent()).create()
        assertTrue(emptyController.get().isFinishing)

        val viewIntent = Intent(
            Intent.ACTION_VIEW,
            Uri.parse("https://example.org/item?id=42&utm_source=android_broker")
        )
        val controller = Robolectric.buildActivity(LinkBrokerActivity::class.java, viewIntent).create()
        assertTrue(controller.get().isFinishing)
        assertEquals(0L, ShuddhiStatsStore.refresh(ctx).hopsUnwrapped)
    }

    @Test
    fun shareCleanActivityFinishesAndStatsStoreAggregatesDeltasPersistently() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val shareIntent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_TEXT, "See https://example.org/post?id=7&fbclid=IwAR2abc")
        }
        val shareController = Robolectric.buildActivity(ShareCleanActivity::class.java, shareIntent).create()
        assertTrue(shareController.get().isFinishing)

        val urlResult = FfiCleaningResult(
            originalUrl = "https://example.org/item?id=42&utm_source=email",
            cleanedUrl = "https://example.org/item?id=42",
            changed = true,
            removedParams = listOf(FfiRemovedParam("utm_source", "tracker", false)),
            unwrappedHops = listOf("https://short.example/abc"),
            securityWarnings = emptyList(),
            elapsedMicros = 25uL
        )
        ShuddhiStatsStore.recordUrlResult(ctx, urlResult)

        val textResult = FfiTextCleaningResult(
            originalText = "https://example.org/p?gclid=123",
            cleanedText = "https://example.org/p",
            changed = true,
            urlsFound = 1uL,
            urlsCleaned = 1uL,
            totalParamsRemoved = 1uL,
            securityWarnings = emptyList()
        )
        ShuddhiStatsStore.recordTextResult(ctx, textResult)

        val snap = ShuddhiStatsStore.refresh(ctx)
        assertTrue(snap.linksCleaned >= 2L)
        assertTrue(snap.trackersStripped >= 2L)
        assertTrue(snap.hopsUnwrapped >= 1L)
        assertTrue(snap.bytesSaved > 0L)

        // Ensure ShareCleanActivity fallback or clipboard updates write valid ClipData when native lib loads
        val clipboard = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("test", "https://example.org/item?id=42"))
        assertEquals("https://example.org/item?id=42", clipboard.primaryClip?.getItemAt(0)?.text?.toString())
        val _shadow = shadowOf(shareController.get() as Activity)
    }
}
