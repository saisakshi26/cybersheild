import os
import unittest
from unittest.mock import patch

# Provide safe test-only environment defaults before importing app modules
os.environ.setdefault("JWT_SECRET_KEY", "test-only-secret-key-for-cybershield-suite-32bytes")

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app


class TestCyberShieldApiIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(bind=cls.engine)
        cls.TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=cls.engine)

        def override_get_db():
            db = cls.TestingSession()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = override_get_db
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        app.dependency_overrides.clear()
        cls.engine.dispose()

    def _register_and_login(self, username: str, email: str, password: str) -> str:
        reg = self.client.post(
            "/api/auth/register",
            json={"username": username, "email": email, "password": password},
        )
        self.assertEqual(reg.status_code, 201, reg.text)

        tok = self.client.post(
            "/api/auth/token",
            data={"username": email, "password": password},
        )
        self.assertEqual(tok.status_code, 200, tok.text)
        return tok.json()["access_token"]

    def test_full_platform_workflow_and_isolation(self):
        # 1. Health & unauthenticated checks
        self.assertEqual(self.client.get("/api/health").status_code, 200)
        self.assertEqual(self.client.get("/api/dashboard/overview").status_code, 401)

        # 2. Register user 1 & verify duplicate registration returns 409
        token1 = self._register_and_login("user_one", "one@example.com", "StrongPass12345!")
        dup = self.client.post(
            "/api/auth/register",
            json={"username": "user_one", "email": "one@example.com", "password": "StrongPass12345!"},
        )
        self.assertEqual(dup.status_code, 409)

        headers1 = {"Authorization": f"Bearer {token1}"}
        me = self.client.get("/api/auth/me", headers=headers1)
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["username"], "user_one")

        # 3. Website Scanner SSRF block check (localhost must be blocked in result)
        ssrf = self.client.post(
            "/api/scans/website",
            headers=headers1,
            json={"scan_type": "website", "target": "http://127.0.0.1:8000/"},
        )
        self.assertEqual(ssrf.status_code, 201)
        self.assertEqual(ssrf.json()["status"], "failed")

        # 4. Download Guardian file scan + classification + YARA + entropy
        file_resp = self.client.post(
            "/api/files/scan",
            headers=headers1,
            files={"file": ("report.pdf", b"%PDF-1.4\n/JavaScript\n", "application/pdf")},
        )
        self.assertEqual(file_resp.status_code, 200)
        self.assertEqual(file_resp.json()["result"]["risk_classification"], "suspicious")
        self.assertIn("entropy", file_resp.json()["result"])
        self.assertIn("yara", file_resp.json()["result"])
        file_scan_id = file_resp.json()["scan_id"]

        # 4b. YARA EICAR signature inside a ZIP archive -> confirmed_malicious
        import io
        import zipfile
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr(
                "eicar.txt",
                b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
            )
            zf.writestr("dropper.ps1", b"powershell -EncodedCommand ZQBjAGgAbwA=")
        yara_zip_resp = self.client.post(
            "/api/files/scan",
            headers=headers1,
            files={"file": ("payload.zip", zip_buf.getvalue(), "application/zip")},
        )
        self.assertEqual(yara_zip_resp.status_code, 200)
        yara_res = yara_zip_resp.json()["result"]
        self.assertEqual(yara_res["risk_classification"], "confirmed_malicious")
        matched_rules = {m["rule"] for m in yara_res["yara"]["matches"]}
        self.assertIn("EICAR_Test_File", matched_rules)
        self.assertIn("Suspicious_PowerShell_Dropper", matched_rules)

        # 5. Permission Guardian manual scan
        perm_resp = self.client.post(
            "/api/permissions/scan",
            headers=headers1,
            json={"source": "android_apk", "permissions": ["android.permission.CAMERA", "android.permission.INTERNET"]},
        )
        self.assertEqual(perm_resp.status_code, 200)
        self.assertEqual(perm_resp.json()["result"]["risk_counts"]["high"], 1)

        # 6. OAuth Security check
        oauth_resp = self.client.post(
            "/api/oauth/scan",
            headers=headers1,
            json={"url": "http://accounts.google.com.verify-login.xyz/signin"},
        )
        self.assertEqual(oauth_resp.status_code, 200)
        self.assertEqual(oauth_resp.json()["result"]["classification"], "suspected_credential_phishing")

        # 7. Personal Data Protection (consent enforcement + masking)
        no_consent = self.client.post(
            "/api/data-protection/check-email",
            headers=headers1,
            json={"email": "alice@example.com", "consent_given": False},
        )
        self.assertEqual(no_consent.status_code, 400)

        with patch(
            "app.services.data_protection._lookup_xposedornot",
            return_value={
                "status": "checked",
                "provider": "xposedornot",
                "breach_count": 1,
                "breaches": [
                    {
                        "name": "ExampleShop",
                        "domain": "exampleshop.com",
                        "breach_date": "2024",
                        "data_classes": ["Email addresses", "Passwords"],
                        "industry": "Retail",
                    }
                ],
            },
        ):
            email_resp = self.client.post(
                "/api/data-protection/check-email",
                headers=headers1,
                json={"email": "alice@example.com", "consent_given": True},
            )
            self.assertEqual(email_resp.status_code, 200)
            email_res = email_resp.json()["result"]
            self.assertEqual(email_res["risk_level"], "high")
            self.assertEqual(email_res["breach_intelligence"]["breaches"][0]["domain"], "exampleshop.com")
            self.assertNotIn("alice@example.com", str(email_res))

        pii_resp = self.client.post(
            "/api/data-protection/scan-text",
            headers=headers1,
            json={"text": "Contact alice@example.com for details", "consent_given": True},
        )
        self.assertEqual(pii_resp.status_code, 200)

        # 7b. Phishing Message & Link Analyzer
        phish_resp = self.client.post(
            "/api/phishing/analyze-message",
            headers=headers1,
            json={
                "sender": "alerts@northstar.example",
                "reply_to": "collector@evil-verify.xyz",
                "message": "URGENT ACTION REQUIRED: verify your account within 24 hours at http://paypa1-login.xyz/verify",
            },
        )
        self.assertEqual(phish_resp.status_code, 200)
        self.assertEqual(phish_resp.json()["result"]["risk_level"], "high")
        self.assertEqual(len(phish_resp.json()["result"]["extracted_links"]), 1)

        # 8. Dashboard Overview & Integrations Status
        ov = self.client.get("/api/dashboard/overview", headers=headers1).json()
        self.assertIsNotNone(ov["security_score"])
        self.assertGreaterEqual(ov["total_scans"], 4)
        self.assertIn("risk_distribution", ov)

        integ = self.client.get("/api/system/integrations", headers=headers1)
        self.assertEqual(integ.status_code, 200)
        self.assertIn("gemini_ai", integ.json())

        # 9. PDF Report Export
        pdf_resp = self.client.get(f"/api/scans/{file_scan_id}/pdf", headers=headers1)
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertEqual(pdf_resp.headers["content-type"], "application/pdf")
        self.assertTrue(pdf_resp.content.startswith(b"%PDF-1.4"))

        # 10. Digital Cleanup Audit + Confirmation-gated delete
        audit = self.client.get("/api/cleanup/audit", headers=headers1)
        self.assertEqual(audit.status_code, 200)
        self.assertGreater(audit.json()["summary"]["total_cleanup_items"], 0)

        del_no_confirm = self.client.delete(f"/api/cleanup/scans/{file_scan_id}", headers=headers1)
        self.assertEqual(del_no_confirm.status_code, 400)

        # 11. User-level isolation: user 2 cannot download user 1's PDF or ask advisor about user 1's scan
        token2 = self._register_and_login("user_two", "two@example.com", "StrongPass12345!")
        headers2 = {"Authorization": f"Bearer {token2}"}
        self.assertEqual(self.client.get(f"/api/scans/{file_scan_id}/pdf", headers=headers2).status_code, 404)

        with patch("app.services.rag.advisor.is_gemini_configured", return_value=False):
            adv_denied = self.client.post(
                "/api/advisor/ask",
                headers=headers2,
                json={"question": "Explain this scan", "scan_id": file_scan_id},
            )
            self.assertEqual(adv_denied.status_code, 404)


if __name__ == "__main__":
    unittest.main()
