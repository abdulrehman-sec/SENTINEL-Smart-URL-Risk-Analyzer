
import unittest
from analyzer import analyze_url


class TestURLAnalyzer(unittest.TestCase):

    def test_safe_url(self):
        result = analyze_url("https://example.com")

        self.assertTrue(result["valid"])
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["risk"], "Safe")
        self.assertEqual(result["explanations"], [])

    def test_legitimate_url_with_keyword(self):
       result = analyze_url("https://example.com/login")

       self.assertTrue(result["valid"])
       self.assertEqual(result["score"], 0)
       self.assertNotIn(
        "Suspicious keyword in subdomain: login",
        result["threats"]
    )

    def test_ip_address_detection(self):
        result = analyze_url("http://192.168.1.1/login")

        self.assertEqual(result["score"], 35)
        self.assertEqual(result["risk"], "Suspicious")

    def test_encoded_character_detection(self):
        result = analyze_url(
            "https://example.com/login%40account"
        )

        self.assertEqual(result["score"], 10)
        self.assertEqual(result["risk"], "Safe")

    def test_brand_impersonation_detection(self):
        result = analyze_url("https://paypalsecure.com")

        self.assertEqual(result["score"], 20)
        self.assertEqual(result["risk"], "Suspicious")

    def test_brand_in_subdomain_detection_google(self):
        result = analyze_url(
            "https://accounts.google.com.security-check.example.com"
        )

        self.assertTrue(result["valid"])
        self.assertEqual(result["risk"], "Suspicious")
        self.assertIn(
            "Possible brand impersonation detected: google",
            result["threats"]
        )

    def test_brand_in_subdomain_detection_paypal(self):
        result = analyze_url(
            "https://paypal.com.login.example.org"
        )

        self.assertTrue(result["valid"])
        self.assertEqual(result["risk"], "Suspicious")
        self.assertIn(
            "Possible brand impersonation detected: paypal",
            result["threats"]
        )

    def test_typosquatting_detection(self):
        result = analyze_url("https://paypa1.com")

        self.assertEqual(result["score"], 20)
        self.assertEqual(result["risk"], "Suspicious")

    def test_http_detection(self):
        result = analyze_url("http://example.com")

        self.assertEqual(result["score"], 10)
        self.assertIn("URL does not use HTTPS.", result["threats"])

    def test_suspicious_keyword_detection(self):
        result = analyze_url("https://login.example.com")

        self.assertTrue(result["valid"])
        self.assertEqual(result["score"], 5)
        self.assertIn(
        "Suspicious keyword in subdomain: login",
        result["threats"]
    )

    def test_multiple_suspicious_keywords(self):
        result = analyze_url(
        "https://secure-login-verify.example.com"
    )

        self.assertTrue(result["valid"])
        self.assertEqual(result["score"], 15)
        self.assertEqual(len(result["threats"]), 3)

    def test_keyword_in_query_string(self):
        result = analyze_url(
        "https://example.com/?next=login&action=verify"
    )

        self.assertTrue(result["valid"])
        self.assertEqual(result["score"], 0)
        self.assertFalse(
        any("Suspicious keyword" in threat
            for threat in result["threats"])
    )

    def test_suspicious_symbol_detection(self):
        result = analyze_url("https://user@example.com")

        self.assertEqual(result["score"], 10)
        self.assertIn("URL contains suspicious symbols.", result["threats"])

    def test_long_url_detection(self):
        url = "https://example.com/" + "a" * 100
        result = analyze_url(url)

        self.assertEqual(result["score"], 10)
        self.assertIn("URL is unusually long.", result["threats"])

    def test_excessive_subdomains_detection(self):
        result = analyze_url("https://a.b.c.d.example.com")

        self.assertEqual(result["score"], 15)
        self.assertIn(
            "URL contains an unusually large number of subdomains.",
            result["threats"]
        )

    def test_multiple_suspicious_indicators(self):
        result = analyze_url(
            "http://192.168.1.1/login"
        )

        self.assertEqual(result["score"], 35)
        self.assertEqual(result["risk"], "Suspicious")

    def test_keyword_inside_unrelated_word(self):
        result = analyze_url("https://loginside.example.com")

        self.assertTrue(result["valid"])
        self.assertEqual(result["score"], 0)
        self.assertFalse(
        any("Suspicious keyword" in threat
            for threat in result["threats"])
    )

    def test_invalid_url(self):
        result = analyze_url("not-a-url")

        self.assertFalse(result["valid"])
        self.assertIn("error", result)

    def test_unsupported_url_scheme(self):
       result = analyze_url("ftp://example.com")

       self.assertFalse(result["valid"])
       self.assertIn("error", result)

    def test_invalid_domain_encoding(self):
      result = analyze_url("https://exa\u0000mple.com")

      self.assertFalse(result["valid"])
      self.assertEqual(result["error"], "Invalid domain name.")

    def test_unicode_homograph_detection(self):
     result = analyze_url("https://раypal.com")

     self.assertTrue(result["valid"])
     self.assertIn(
        "Potential Unicode homograph attack detected.",
        result["threats"]
    )
     self.assertGreaterEqual(result["score"], 25)
     self.assertTrue(
    any(
        "visually resemble" in item["explanation"]
        for item in result["explanations"]
    )
)

    def test_legitimate_unicode_domain(self):
     result = analyze_url("https://例え.テスト")

     self.assertTrue(result["valid"])
     self.assertNotIn(
        "Potential Unicode homograph attack detected.",
        result["threats"]
    )


if __name__ == "__main__":
    unittest.main()
