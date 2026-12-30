from __future__ import annotations
import datetime
import gzip
import json
import pathlib
import sys
import tempfile
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import dmarcdesk as dd


def sample_xml(
    org: str,
    report_id: str,
    domain: str,
    records: list[tuple[str, int, str, str, str, str, str]],
    p: str = "none",
) -> bytes:
    rec_xml = []
    for ip, count, edkim, espf, hfrom, rdkim_dom, rspf_dom in records:
        rdkim_res = "pass" if rdkim_dom else "fail"
        rspf_res = "pass" if rspf_dom else "fail"
        rec_xml.append(f"""
  <record>
    <row>
      <source_ip>{ip}</source_ip>
      <count>{count}</count>
      <policy_evaluated>
        <disposition>{p}</disposition>
        <dkim>{edkim}</dkim>
        <spf>{espf}</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>{hfrom}</header_from>
    </identifiers>
    <auth_results>
      <dkim><domain>{rdkim_dom or hfrom}</domain><result>{rdkim_res}</result></dkim>
      <spf><domain>{rspf_dom or hfrom}</domain><result>{rspf_res}</result></spf>
    </auth_results>
  </record>""")
    body = f"""<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <report_metadata>
    <org_name>{org}</org_name>
    <email>noreply-dmarc@example.net</email>
    <report_id>{report_id}</report_id>
    <date_range><begin>1798000000</begin><end>1798086400</end></date_range>
  </report_metadata>
  <policy_published>
    <domain>{domain}</domain>
    <adkim>r</adkim><aspf>r</aspf><p>{p}</p><sp>{p}</sp><pct>100</pct>
  </policy_published>
  {''.join(rec_xml)}
</feedback>"""
    return body.encode("utf-8")


class DmarcDeskTests(unittest.TestCase):
    def test_rfc9989_alignment_vs_raw_auth_separation(self):
        # 90 aligned messages + 4 raw SPF pass on sendgrid.net that FAILED alignment + 6 hard fails = 90.0% pass
        xml_a = sample_xml(
            "google.com",
            "rep-1001",
            "acme.vn",
            [
                ("203.0.113.10", 90, "pass", "pass", "acme.vn", "acme.vn", "acme.vn"),
                ("198.51.100.55", 4, "fail", "fail", "acme.vn", "", "em882.sendgrid.net"),
                ("192.0.2.99", 6, "fail", "fail", "acme.vn", "", ""),
            ],
        )
        # Period B: SendGrid custom DKIM aligned -> 96 aligned + 4 hard fails = 96.0% pass (+6.0%)
        xml_b = sample_xml(
            "google.com",
            "rep-2001",
            "acme.vn",
            [
                ("203.0.113.10", 92, "pass", "pass", "acme.vn", "acme.vn", "acme.vn"),
                ("198.51.100.55", 4, "pass", "fail", "acme.vn", "acme.vn", "em882.sendgrid.net"),
                ("192.0.2.99", 4, "fail", "fail", "acme.vn", "", ""),
            ],
        )
        ra = dd.parse_dmarc_xml(xml_a, "a.xml")
        rb = dd.parse_dmarc_xml(xml_b, "b.xml")
        ws = dd.compare_workspace([ra], [rb], {"acme.vn": "Acme Fintech"})
        c = ws["clients"][0]
        self.assertEqual(c["period_a"]["pass_rate_pct"], 90.0)
        self.assertEqual(c["period_a"]["misaligned_raw_pass"], 4)
        self.assertEqual(c["period_b"]["pass_rate_pct"], 96.0)
        self.assertEqual(c["period_b"]["misaligned_raw_pass"], 0)
        self.assertEqual(c["delta_pass_rate_pct"], 6.0)

    def test_deduplication_and_conflict_detection(self):
        xml1 = sample_xml("Microsoft", "msg-77", "cloudzone.example", [("203.0.113.5", 50, "pass", "pass", "cloudzone.example", "cloudzone.example", "cloudzone.example")])
        xml1_dup = sample_xml("Microsoft", "msg-77", "cloudzone.example", [("203.0.113.5", 50, "pass", "pass", "cloudzone.example", "cloudzone.example", "cloudzone.example")])
        xml1_conflict = sample_xml("Microsoft", "msg-77", "cloudzone.example", [("203.0.113.5", 85, "pass", "pass", "cloudzone.example", "cloudzone.example", "cloudzone.example")])

        r1 = dd.parse_dmarc_xml(xml1, "copy1.xml")
        r2 = dd.parse_dmarc_xml(xml1_dup, "copy2.xml")
        r3 = dd.parse_dmarc_xml(xml1_conflict, "tampered.xml")

        batch = dd.deduplicate_reports([r1, r2, r3])
        self.assertEqual(len(batch.accepted), 1)
        self.assertEqual(len(batch.duplicates_skipped), 1)
        self.assertEqual(len(batch.conflicts), 1)
        # Ensure total count is 50 (not double-counted to 100 or 185!)
        summary = dd.summarize_period(batch.accepted)
        self.assertEqual(summary["total_messages"], 50)

    def test_xxe_and_path_traversal_blocked(self):
        xxe = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><feedback></feedback>'
        with self.assertRaises(dd.SecurityError):
            dd.parse_dmarc_xml(xxe, "evil.xml")

        with tempfile.TemporaryDirectory() as tmp:
            zpath = pathlib.Path(tmp) / "evil.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("../escape.xml", b"<feedback/>")
            with self.assertRaises(dd.SecurityError):
                dd.load_reports_from_paths([zpath])

    def test_gzip_zip_ingestion_and_tenant_isolation_gate(self):
        xml_c1 = sample_xml("Google", "id-1", "alpha-bank.example", [("203.0.113.1", 100, "pass", "pass", "alpha-bank.example", "alpha-bank.example", "alpha-bank.example")])
        xml_c2 = sample_xml("Google", "id-2", "beta-retail.example", [("198.51.100.2", 80, "pass", "pass", "beta-retail.example", "beta-retail.example", "beta-retail.example")])

        with tempfile.TemporaryDirectory() as tmp:
            tdir = pathlib.Path(tmp)
            gz_path = tdir / "c1.xml.gz"
            gz_path.write_bytes(gzip.compress(xml_c1))
            zip_path = tdir / "c2.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr("c2.xml", xml_c2)

            reps = dd.load_reports_from_paths([gz_path, zip_path])
            ws = dd.compare_workspace(reps, reps, {"alpha-bank.example": "Alpha Bank", "beta-retail.example": "Beta Retail"})

            # Multi-client export without Pro license must raise LicenseError
            with self.assertRaises(dd.LicenseError):
                dd.export_client_zips(ws, tdir / "out_unlicensed")

            # Also verify cross-tenant contamination detector directly
            with self.assertRaises(dd.TenantIsolationError):
                dd._assert_zero_cross_tenant_leak(
                    "Alpha Bank",
                    {"alpha-bank.example"},
                    {"beta-retail.example"},
                    {"report.html": "Leaked foreign domain beta-retail.example inside report!"},
                )

            # Single-client export (<= 2 domains) succeeds on Free tier with zero foreign contamination
            ws_single = dd.compare_workspace([reps[0]], [reps[0]], {"alpha-bank.example": "Alpha Bank"})
            packs = dd.export_client_zips(ws_single, tdir / "out_single")
            self.assertEqual(len(packs), 1)
            with zipfile.ZipFile(packs[0]) as zf:
                self.assertEqual(sorted(zf.namelist()), ["manifest.json", "report.html", "sources.csv"])
                self.assertIn("READY_ENFORCE", zf.read("report.html").decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
