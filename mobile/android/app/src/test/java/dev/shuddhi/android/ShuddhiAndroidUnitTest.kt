package dev.shuddhi.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ShuddhiAndroidUnitTest {
    @Test
    fun semverComparisonHandlesReleasesAndTags() {
        assertTrue(ShuddhiUpdateManager.compareSemver("0.4.1", "0.5.0") < 0)
        assertEquals(0, ShuddhiUpdateManager.compareSemver("v0.5.0", "0.5.0"))
        assertTrue(ShuddhiUpdateManager.compareSemver("1.0.0", "0.9.9") > 0)
    }

    @Test
    fun sha256SumsParserNormalizesPaths() {
        val txt = """
            0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  ./Shuddhi-0.5.0-android-universal.apk
            fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 *shuddhi.whl
        """.trimIndent()
        val map = ShuddhiUpdateManager.parseSha256Sums(txt)
        assertEquals(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            map["Shuddhi-0.5.0-android-universal.apk"]
        )
        assertEquals(
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
            map["shuddhi.whl"]
        )
    }

    @Test
    fun compactByteFormattingCoversAllUnits() {
        assertEquals("512 B", formatCompactBytes(512))
        assertEquals("2.0 KB", formatCompactBytes(2048))
        assertEquals("1.5 MB", formatCompactBytes(1_572_864))
    }
}
