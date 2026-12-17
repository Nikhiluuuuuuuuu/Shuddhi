import unittest
from shuddhi import clean_text, clean_url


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


if __name__ == "__main__":
    unittest.main()
