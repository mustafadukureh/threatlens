import unittest

from url_analyzer import analyze_url, levenshtein


def names(report):
    return {s.name for s in report.signals}


class TestUrlAnalyzer(unittest.TestCase):
    def test_clean_url_is_low(self):
        r = analyze_url("https://www.example.com/about")
        self.assertEqual(r.level, "low")
        self.assertEqual(r.score, 0)

    def test_real_brand_domain_not_flagged(self):
        r = analyze_url("https://mail.google.com/inbox")
        self.assertEqual(r.score, 0)

    def test_brand_in_subdomain(self):
        r = analyze_url("https://paypal.com.account-verify.example.net/login")
        self.assertIn("brand_in_subdomain", names(r))
        self.assertEqual(r.level, "high")

    def test_homoglyph_lookalike(self):
        r = analyze_url("https://paypa1.com")
        self.assertIn("homoglyph_lookalike", names(r))

    def test_typo_lookalike(self):
        r = analyze_url("https://gooogle.com")
        self.assertIn("typo_lookalike", names(r))

    def test_userinfo_trick(self):
        r = analyze_url("https://login.microsoft.com@evil.example/")
        self.assertIn("userinfo_in_url", names(r))

    def test_ip_host(self):
        r = analyze_url("http://192.0.2.10/login")
        self.assertIn("ip_host", names(r))

    def test_punycode(self):
        r = analyze_url("https://xn--pple-43d.com")
        self.assertIn("punycode_or_non_ascii", names(r))

    def test_shortener(self):
        r = analyze_url("http://bit.ly/abc123")
        self.assertIn("url_shortener", names(r))

    def test_unusual_scheme(self):
        r = analyze_url("data:text/html;base64,PHNjcmlwdD4=")
        self.assertIn("unusual_scheme", names(r))

    def test_empty_rejected(self):
        with self.assertRaises(ValueError):
            analyze_url("   ")

    def test_malformed_url_rejected(self):
        with self.assertRaises(ValueError):
            analyze_url("http://[abc/login")

    def test_missing_host_rejected(self):
        with self.assertRaises(ValueError):
            analyze_url("https://")

    def test_levenshtein(self):
        self.assertEqual(levenshtein("kitten", "sitting"), 3)


if __name__ == "__main__":
    unittest.main()