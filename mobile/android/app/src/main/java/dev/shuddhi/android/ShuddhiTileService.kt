package dev.shuddhi.android

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.widget.Toast
import uniffi.shuddhi_ffi.FfiCleaningPreset
import uniffi.shuddhi_ffi.cleanTextMobile

/**
 * Quick Settings Tile letting Android users sanitize their active clipboard in one tap
 * and automatically sync cleaning metrics into `ShuddhiStatsStore`.
 */
class ShuddhiTileService : TileService() {
    override fun onStartListening() {
        qsTile?.apply {
            state = Tile.STATE_ACTIVE
            label = "Shuddhi Clean"
            updateTile()
        }
    }

    override fun onClick() {
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val raw = clipboard.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()
        if (raw.isNullOrBlank()) {
            Toast.makeText(this, "Clipboard empty", Toast.LENGTH_SHORT).show()
            return
        }
        val result = cleanTextMobile(raw, FfiCleaningPreset.BALANCED)
        if (result.changed) {
            ShuddhiStatsStore.markAutoClipboardCleaned(this, result.cleanedText)
            ShuddhiStatsStore.recordTextResult(this, result)
            clipboard.setPrimaryClip(ClipData.newPlainText("Shuddhi Clean", result.cleanedText))
            Toast.makeText(this, "Cleaned ${result.totalParamsRemoved} tracker(s)", Toast.LENGTH_SHORT).show()
        } else {
            Toast.makeText(this, "Clipboard already clean", Toast.LENGTH_SHORT).show()
        }
    }
}
