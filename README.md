# KhietLabs DMARC Desk (`v1.0.0`)

**Local-First Multi-Tenant DMARC Period Comparator & Isolated Client Report Exporter for IT Teams and MSPs.**

- **Live Zero-Upload Web Studio:** https://khietlabs.github.io/dmarcdesk/
- **Product Homepage:** https://khietlabs.github.io/

---

## Why DMARC Desk?

MSPs and infrastructure engineers managing **5–30 client domains** often sit on folders of raw DMARC aggregate XML/GZIP/ZIP files before moving a domain from `p=none` to `p=quarantine` or `p=reject`, without wanting to pay $14/domain/month for cloud SaaS subscriptions on low-volume domains or grant third-party mailbox access.

**KhietLabs DMARC Desk** runs 100% locally on your workstation (via the zero-upload browser workspace or the Python 3.12 batch CLI):

1. **True RFC 9989 Alignment vs. Raw Auth Separation:** Explicitly separates messages that pass `policy_evaluated` DMARC alignment from **3rd-party ESP traps** (e.g. SendGrid, Mailchimp, Freshdesk passing raw `auth_results` SPF/DKIM on their own bounce domain while failing DMARC `header_from` alignment).
2. **Exact Report-ID Deduplication & Conflict Detection:** Skips duplicate XML uploads without double-counting volume, while flagging reports that share `(org_name, report_id, domain)` with differing cryptographic payload digests.
3. **Two-Period Comparison (`Baseline A → Current B`):** Surfaces aligned pass-rate deltas, newly appeared sender IPs, and deterministic policy readiness verdicts (`READY_ENFORCE`, `FIX_ALIGNMENT`, `INVESTIGATE_FAILURES`, `LOW_VOLUME`).
4. **Hard Multi-Tenant Contamination Gate:** Maps multiple domains to each MSP client and verifies that **0 bytes** of Client B's domains appear anywhere inside Client A's exported `report.html`, `sources.csv`, or `manifest.json` ZIP bundle.
5. **XXE & Archive-Bomb Hardened:** Rejects XML `DOCTYPE` / `ENTITY` declarations, path traversal inside `.zip` archives, and oversized `.gz` expansion ratios.

---

## Quick Start (Python 3.12+ Batch CLI)

```bash
python src/dmarcdesk.py \
  --period-a ./reports-before \
  --period-b ./reports-after \
  --client-map ./clients.json \
  --license ./grant.json \
  --out ./client-deliverables
```

Run the test suite:

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

---

## Licensing

- **Free Tier:** Compare and export 1 client (up to 2 domains) locally with zero telemetry.
- **Pro Engineer License ($59):** Unlimited MSP clients & domains, batch per-client `.zip` deliverable generation, verified 100% offline via Ed25519 signature (`SubtleCrypto` in browser / `cryptography` in CLI). Contact `khietlabs@gmail.com` or visit https://khietlabs.github.io/.
