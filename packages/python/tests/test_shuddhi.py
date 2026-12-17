import os
from pathlib import Path
import shutil
import unittest

from shuddhi import ShuddhiError, clean_text, clean_url, clean_urls_batch, native_library_path


class ShuddhiPythonSdkTests(unittest.TestCase):
    def test_clean_url_and_text_preserves_signed_links(self) -> None:
        res = clean_url("https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42s&si=LeakTok&utm_source=py")
        self.assertTrue(res["changed"])
        self.assertEqual(
            res["cleaned_url"],
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42s",
        )

        signed = "https://bucket.s3.amazonaws.com/f.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=deadbeef&utm_source=portal"
        signed_res = clean_url(signed)
        self.assertFalse(signed_res["changed"])
        self.assertEqual(signed_res["cleaned_url"], signed)

        txt = clean_text("Check https://example.org/p?id=7&fbclid=IwAR3 today!")
        self.assertTrue(txt["changed"])
        self.assertEqual(txt["cleaned_text"], "Check https://example.org/p?id=7 today!")

    def test_presets_batch_and_invalid_input_handling(self) -> None:
        batch = clean_urls_batch(
            [
                "https://www.amazon.com/Item-Name/dp/B09XS7JWHH?tag=partner-20&th=1",
                "https://example.org/post?id=42&utm_source=feed",
            ],
            preset="share_ready",
        )
        self.assertEqual(len(batch), 2)
        self.assertEqual(batch[0]["cleaned_url"], "https://www.amazon.com/dp/B09XS7JWHH?th=1")
        self.assertEqual(batch[1]["cleaned_url"], "https://example.org/post?id=42")

        with self.assertRaises(ShuddhiError):
            clean_url("not a url")
        with self.assertRaises(ShuddhiError):
            clean_url("https://example.org/", preset="invalid_preset")

        # Native library should resolve inside workspace builds cleanly
        lib_path = native_library_path()
        if lib_path is not None:
            self.assertTrue(Path(lib_path).is_file())

    def test_cli_fallback_if_binary_on_path(self) -> None:
        if not shutil.which("shuddhi"):
            return
        prev = os.environ.get("SHUDDHI_FORCE_CLI_FALLBACK")
        os.environ["SHUDDHI_FORCE_CLI_FALLBACK"] = "1"
        try:
            out = clean_url("https://example.org/?id=5&utm_source=cli_fallback")
            self.assertEqual(out["cleaned_url"], "https://example.org/?id=5")
        finally:
            if prev is None:
                os.environ.pop("SHUDDHI_FORCE_CLI_FALLBACK", None)
            else:
                os.environ["SHUDDHI_FORCE_CLI_FALLBACK"] = prev


if __name__ == "__main__":
    unittest.main()
