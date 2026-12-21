import unittest
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.models.knowledge import KnowledgeChunk  # noqa: F401
from app.models.scan import Scan
from app.models.user import User
from app.services.rag.advisor import answer_security_question
from app.services.rag.chunker import chunk_text
from app.services.rag.vector_store import ingest_knowledge_base, retrieve_relevant_chunks


class TestRagAdvisor(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(bind=self.engine)
        self.Session = sessionmaker(bind=self.engine)
        self.db = self.Session()

        self.user_a = User(username="alice_sec", email="alice@example.com", hashed_password="x")
        self.user_b = User(username="bob_sec", email="bob@example.com", hashed_password="y")
        self.db.add_all([self.user_a, self.user_b])
        self.db.commit()
        self.db.refresh(self.user_a)
        self.db.refresh(self.user_b)

        self.scan_b = Scan(
            user_id=self.user_b.id,
            scan_type="website",
            target="https://private-bob-site.example",
            status="completed",
            result={"risk_label": "High-Risk Indicators", "findings": [{"name": "HTTPS not enabled", "severity": "high", "description": "HTTP only"}]},
        )
        self.db.add(self.scan_b)
        self.db.commit()
        self.db.refresh(self.scan_b)

    def tearDown(self):
        self.db.close()
        self.engine.dispose()

    def test_chunking_and_retrieval_quality(self):
        chunks = chunk_text("word " * 150, chunk_size=50, overlap=10)
        self.assertGreaterEqual(len(chunks), 3)

        with patch("app.services.rag.vector_store.is_gemini_configured", return_value=False):
            ingest_info = ingest_knowledge_base(self.db, refresh=True)
            self.assertGreater(ingest_info["chunk_count"], 0)

            oauth_hits, low_conf = retrieve_relevant_chunks(self.db, "How does OAuth redirect_uri work?")
            self.assertFalse(low_conf)
            self.assertEqual(oauth_hits[0]["topic"], "oauth")

            perm_hits, _ = retrieve_relevant_chunks(self.db, "Why is Android camera and microphone permission risky?")
            self.assertEqual(perm_hits[0]["topic"], "permissions")

    def test_user_data_isolation(self):
        with patch("app.services.rag.advisor.is_gemini_configured", return_value=False):
            denied = answer_security_question(
                self.db,
                user_id=self.user_a.id,
                question="Explain this scan",
                scan_id=self.scan_b.id,
            )
            self.assertFalse(denied["success"])
            self.assertEqual(denied["status_code"], 404)

            general = answer_security_question(
                self.db,
                user_id=self.user_a.id,
                question="Explain my latest scan",
            )
            self.assertTrue(general["success"])
            self.assertEqual(general["referenced_scans"], [])

    def test_source_grounding_and_failure_handling(self):
        with patch("app.services.rag.advisor.is_gemini_configured", return_value=False):
            low_conf_res = answer_security_question(
                self.db,
                user_id=self.user_a.id,
                question="zzzzqqqq xxxx unrelated query",
            )
            self.assertTrue(low_conf_res["success"])
            self.assertFalse(low_conf_res["gemini_configured"])
            self.assertTrue(low_conf_res["low_confidence_retrieval"])
            self.assertIn("not configured", low_conf_res["answer"].lower())

            phishing_res = answer_security_question(
                self.db,
                user_id=self.user_a.id,
                question="How do I spot phishing emails?",
            )
            self.assertTrue(phishing_res["success"])
            self.assertGreater(len(phishing_res["sources"]), 0)
            self.assertIn("source_title", phishing_res["sources"][0])
            self.assertIn("source_reference", phishing_res["sources"][0])


if __name__ == "__main__":
    unittest.main()
