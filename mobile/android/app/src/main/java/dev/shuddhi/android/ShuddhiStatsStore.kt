package dev.shuddhi.android

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import uniffi.shuddhi_ffi.FfiCleaningResult
import uniffi.shuddhi_ffi.FfiTextCleaningResult

data class ShuddhiStats(
    val linksCleaned: Long = 0L,
    val trackersStripped: Long = 0L,
    val hopsUnwrapped: Long = 0L,
    val bytesSaved: Long = 0L
)

/**
 * Shared persistent statistics store updated automatically by LinkBrokerActivity,
 * ShareCleanActivity, ProcessTextCleanActivity, ShuddhiTileService, and foreground hygiene.
 */
object ShuddhiStatsStore {
    private const val PREFS_NAME = "shuddhi_stats_prefs"
    private const val KEY_LINKS = "links_cleaned"
    private const val KEY_TRACKERS = "trackers_stripped"
    private const val KEY_HOPS = "hops_unwrapped"
    private const val KEY_BYTES = "bytes_saved"
    private const val KEY_LAST_CLIP_DIGEST = "last_clip_digest"
    private const val KEY_BROKER_PROMPTED = "broker_role_prompted"

    private val _stats = MutableStateFlow(ShuddhiStats())
    val stats: StateFlow<ShuddhiStats> = _stats.asStateFlow()

    fun refresh(context: Context): ShuddhiStats {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val snap = ShuddhiStats(
            linksCleaned = prefs.getLong(KEY_LINKS, 0L),
            trackersStripped = prefs.getLong(KEY_TRACKERS, 0L),
            hopsUnwrapped = prefs.getLong(KEY_HOPS, 0L),
            bytesSaved = prefs.getLong(KEY_BYTES, 0L)
        )
        _stats.value = snap
        return snap
    }

    fun recordUrlResult(context: Context, result: FfiCleaningResult) {
        if (!result.changed) return
        val saved = (result.originalUrl.toByteArray().size - result.cleanedUrl.toByteArray().size)
            .coerceAtLeast(0)
            .toLong()
        increment(
            context = context,
            links = 1L,
            trackers = result.removedParams.size.coerceAtLeast(1).toLong(),
            hops = result.unwrappedHops.size.toLong(),
            bytes = saved
        )
    }

    fun recordTextResult(context: Context, result: FfiTextCleaningResult) {
        if (!result.changed) return
        val saved = (result.originalText.toByteArray().size - result.cleanedText.toByteArray().size)
            .coerceAtLeast(0)
            .toLong()
        increment(
            context = context,
            links = result.urlsCleaned.toLong().coerceAtLeast(1L),
            trackers = result.totalParamsRemoved.toLong().coerceAtLeast(1L),
            hops = 0L,
            bytes = saved
        )
    }

    @Synchronized
    fun increment(context: Context, links: Long, trackers: Long, hops: Long, bytes: Long) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val next = ShuddhiStats(
            linksCleaned = prefs.getLong(KEY_LINKS, 0L) + links,
            trackersStripped = prefs.getLong(KEY_TRACKERS, 0L) + trackers,
            hopsUnwrapped = prefs.getLong(KEY_HOPS, 0L) + hops,
            bytesSaved = prefs.getLong(KEY_BYTES, 0L) + bytes
        )
        prefs.edit()
            .putLong(KEY_LINKS, next.linksCleaned)
            .putLong(KEY_TRACKERS, next.trackersStripped)
            .putLong(KEY_HOPS, next.hopsUnwrapped)
            .putLong(KEY_BYTES, next.bytesSaved)
            .apply()
        _stats.value = next
    }

    fun shouldSkipAutoClipboard(context: Context, text: String): Boolean {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getInt(KEY_LAST_CLIP_DIGEST, 0) == text.hashCode() && text.isNotEmpty()
    }

    fun markAutoClipboardCleaned(context: Context, text: String) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putInt(KEY_LAST_CLIP_DIGEST, text.hashCode()).apply()
    }

    fun hasPromptedBrokerRole(context: Context): Boolean {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getBoolean(KEY_BROKER_PROMPTED, false)
    }

    fun markPromptedBrokerRole(context: Context) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putBoolean(KEY_BROKER_PROMPTED, true).apply()
    }
}

fun formatCompactBytes(bytes: Long): String = when {
    bytes < 1_024L -> "$bytes B"
    bytes < 1_048_576L -> String.format("%.1f KB", bytes / 1024.0)
    else -> String.format("%.1f MB", bytes / 1_048_576.0)
}
