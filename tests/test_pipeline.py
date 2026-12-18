from __future__ import annotations

import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import main as pipeline


class PipelineTests(unittest.TestCase):
    def test_split_name_cyrillic_titles_and_prefixes(self) -> None:
        parsed = pipeline.split_name("Dr. Иван van der Петров, PhD")
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.first, "ivan")
        self.assertEqual(parsed.last, "vanderpetrov")
        self.assertIn("title_stripped", parsed.flags)
        self.assertIn("surname_prefix", parsed.flags)
        self.assertIn("non_ascii", parsed.flags)

    def test_split_name_rejects_noise(self) -> None:
        self.assertIsNone(pipeline.split_name("HR Recruiting Team"))
        self.assertIsNone(pipeline.split_name("https://example.com"))
        self.assertIsNone(pipeline.split_name("Single"))

    def test_parse_spf_and_dmarc(self) -> None:
        spf = pipeline.parse_spf_record('"v=spf1 include:_spf.google.com include:sendgrid.net -all"')
        self.assertIsNotNone(spf)
        assert spf is not None
        self.assertEqual(spf["all_qualifier"], "-all")
        self.assertIn("Google Workspace", spf["providers"])
        self.assertIn("SendGrid", spf["providers"])

        dmarc = pipeline.parse_dmarc_record("v=DMARC1; p=quarantine; sp=reject; pct=50; rua=mailto:dmarc@example.com")
        self.assertIsNotNone(dmarc)
        assert dmarc is not None
        self.assertEqual(dmarc["policy"], "quarantine")
        self.assertEqual(dmarc["subdomain_policy"], "reject")
        self.assertEqual(dmarc["pct"], 50)
        self.assertEqual(dmarc["rua"], ["mailto:dmarc@example.com"])

    def test_infer_dominant_template_and_build_candidates(self) -> None:
        records = [
            pipeline.PersonRecord(full_name="Alice Smith", company="Acme", known_email="a.smith@acme.com"),
            pipeline.PersonRecord(full_name="Bob Jones", company="Acme", known_email="b.jones@acme.com"),
        ]
        dominant = pipeline.infer_dominant_template(records)
        self.assertEqual(dominant, "f.last")

        parsed = pipeline.split_name("Charlie Brown")
        self.assertIsNotNone(parsed)
        assert parsed is not None
        cands = pipeline.build_candidates(
            parsed,
            ["first.last", "f.last", "first"],
            domain="acme.com",
            preferred_template=dominant,
            min_confidence=0.6,
        )
        values = [c.value for c in cands]
        self.assertIn("c.brown@acme.com", values)
        self.assertIn("charlie.brown@acme.com", values)
        self.assertTrue(all(c.confidence >= 0.6 for c in cands))

    def test_cached_http_fetcher_ttl_and_retry(self) -> None:
        now = [1_700_000_000]
        calls = {"count": 0}

        def fake_fetch(url: str, timeout: float, headers: dict[str, str] | None) -> bytes:
            calls["count"] += 1
            if calls["count"] == 1:
                raise TimeoutError("transient timeout")
            return f"payload-{now[0]}".encode("utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            conn = pipeline.init_db(Path(tmp) / "cache.sqlite3")
            try:
                fetcher = pipeline.CachedHttpFetcher(
                    conn=conn,
                    ttl_seconds=60,
                    retries=1,
                    backoff_base=0.0,
                    raw_fetcher=fake_fetch,
                    clock=lambda: now[0],
                )
                first = fetcher.fetch("https://example.test/dns")
                second = fetcher.fetch("https://example.test/dns")
                self.assertEqual(first, b"payload-1700000000")
                self.assertEqual(second, b"payload-1700000000")
                self.assertEqual(fetcher.hits, 1)
                self.assertEqual(fetcher.misses, 1)

                now[0] += 120
                third = fetcher.fetch("https://example.test/dns")
                self.assertEqual(third, b"payload-1700000120")
                self.assertEqual(fetcher.misses, 2)
            finally:
                conn.close()

    def test_save_results_audit_diff_and_exports(self) -> None:
        rec_v1 = pipeline.PersonRecord(full_name="Jane Doe", role="Engineer", company="Acme")
        rec_v2 = pipeline.PersonRecord(full_name="Jane Doe", role="Staff Engineer", company="Acme")
        cand = pipeline.CandidateHandle(value="jane.doe@acme.com", template="first.last", confidence=0.87)
        finding = pipeline.SourceFinding(source="doh", category="spf", target="acme.com", value="v=spf1 -all", confidence=0.95)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            conn = pipeline.init_db(tmp_path / "audit.sqlite3")
            try:
                diff1 = pipeline.save_results_to_db(conn, [(rec_v1, [cand])], [finding], company="Acme", domain="acme.com")
                self.assertEqual(diff1["new_persons"], 1)
                self.assertEqual(diff1["changed_persons"], 0)
                self.assertEqual(diff1["new_findings"], 1)

                diff2 = pipeline.save_results_to_db(conn, [(rec_v2, [cand])], [finding], company="Acme", domain="acme.com")
                self.assertEqual(diff2["new_persons"], 0)
                self.assertEqual(diff2["changed_persons"], 1)
                self.assertEqual(diff2["new_findings"], 0)

                runs_count = conn.execute("SELECT COUNT(*) FROM audit_runs").fetchone()[0]
                self.assertEqual(runs_count, 2)
            finally:
                conn.close()

            json_out = tmp_path / "report.json"
            csv_out = tmp_path / "candidates.csv"
            txt_out = tmp_path / "emails.txt"
            md_out = tmp_path / "report.md"

            pipeline.export_json(json_out, [(rec_v2, [cand])], [finding], inferred_template="first.last")
            pipeline.export_csv(csv_out, [(rec_v2, [cand])])
            pipeline.export_emails_txt(txt_out, [(rec_v2, [cand])])
            pipeline.export_markdown(md_out, "Acme", "acme.com", [(rec_v2, [cand])], [finding], inferred_template="first.last")

            payload = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(payload["stats"]["persons"], 1)
            self.assertEqual(txt_out.read_text(encoding="utf-8").strip(), "jane.doe@acme.com")
            self.assertIn("# OSINT Report: acme.com", md_out.read_text(encoding="utf-8"))

            with csv_out.open("r", encoding="utf-8", newline="") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual(rows[0]["candidate"], "jane.doe@acme.com")


if __name__ == "__main__":
    unittest.main()
