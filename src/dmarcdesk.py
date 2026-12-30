"""KhietLabs DMARC Desk v1.0.0 — Local-First Multi-Tenant DMARC Period Comparator & Client Pack Exporter.

Implements RFC 7489 / RFC 9989 / RFC 9990 aggregate XML ingestion (.xml, .gz, .zip) with:
- XXE / Entity-expansion rejection and Gzip/Zip decompression-bomb bounds
- True policy_evaluated alignment vs. raw auth_results SPF/DKIM separation
- Report-ID deduplication vs. payload-hash conflict detection
- Two-period (Baseline A vs. Current B) delta analysis & policy readiness verdicts
- Multi-tenant MSP client mapping with hard cross-tenant contamination assertion
- Offline Ed25519 Pro license verification (KhietLabs public key)
"""
from __future__ import annotations

import argparse
import base64
import csv
import datetime
import gzip
import hashlib
import html
import io
import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from typing import Iterable

VERSION = "1.0.0"
PUBLISHER_PUBLIC_HEX = "9b3a28ccb69db56baa301640fd9b691bbdb91ef96e3f58019df3c7dc3d1a0715"

MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
MAX_XML_BYTES = 16 * 1024 * 1024
MAX_EXPANSION_RATIO = 40
FREE_DOMAIN_LIMIT = 2


class SecurityError(ValueError):
    """Raised when input violates XXE, path traversal, or decompression-bomb limits."""


class TenantIsolationError(RuntimeError):
    """Raised if any foreign client domain leaks into another client's export bundle."""


class LicenseError(ValueError):
    """Raised when an offline Ed25519 license is invalid, expired, or exceeded."""


@dataclass(frozen=True)
class DmarcRow:
    source_ip: str
    count: int
    disposition: str
    eval_dkim: str
    eval_spf: str
    header_from: str
    envelope_from: str
    raw_dkim_pass: bool
    raw_spf_pass: bool
    raw_auth_domains: tuple[str, ...]

    @property
    def aligned_pass(self) -> bool:
        return self.eval_dkim == "pass" or self.eval_spf == "pass"

    @property
    def classification(self) -> str:
        if self.aligned_pass:
            return "aligned_pass"
        if self.raw_dkim_pass or self.raw_spf_pass:
            return "misaligned_raw_pass"
        return "hard_fail"


@dataclass(frozen=True)
class DmarcReport:
    source_name: str
    org_name: str
    report_id: str
    begin_ts: int
    end_ts: int
    policy_domain: str
    policy_p: str
    policy_sp: str
    policy_adkim: str
    policy_aspf: str
    policy_pct: int
    rows: tuple[DmarcRow, ...]
    digest: str

    @property
    def dedup_key(self) -> tuple[str, str, str]:
        return (self.org_name.strip().lower(), self.report_id.strip(), self.policy_domain.strip().lower())


def _safe_gunzip(raw: bytes, max_bytes: int = MAX_XML_BYTES) -> bytes:
    if len(raw) > MAX_ARCHIVE_BYTES:
        raise SecurityError("Compressed gzip exceeds maximum size limit")
    out = bytearray()
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
        while True:
            chunk = gz.read(65536)
            if not chunk:
                break
            out.extend(chunk)
            if len(out) > max_bytes:
                raise SecurityError("Uncompressed gzip payload exceeds maximum XML size limit")
            if len(raw) > 0 and (len(out) / max(len(raw), 1)) > MAX_EXPANSION_RATIO and len(out) > 1024 * 1024:
                raise SecurityError("Gzip expansion ratio exceeds bomb threshold")
    return bytes(out)


def parse_dmarc_xml(xml_bytes: bytes, source_name: str = "report.xml") -> DmarcReport:
    if len(xml_bytes) > MAX_XML_BYTES:
        raise SecurityError(f"{source_name}: XML exceeds {MAX_XML_BYTES} bytes")
    head_probe = xml_bytes[:8192].upper()
    if b"<!DOCTYPE" in head_probe or b"<!ENTITY" in head_probe:
        raise SecurityError(f"{source_name}: XML DOCTYPE / ENTITY declarations are forbidden (XXE guard)")

    try:
        root = ET.fromstring(xml_bytes.decode("utf-8-sig", errors="replace"))
    except ET.ParseError as exc:
        raise ValueError(f"{source_name}: Malformed DMARC XML ({exc})") from None

    def strip_ns(tag: str) -> str:
        return tag.split("}", 1)[-1] if "}" in tag else tag

    if strip_ns(root.tag) != "feedback":
        raise ValueError(f"{source_name}: Root element must be <feedback>")

    def find_child(parent: ET.Element | None, name: str) -> ET.Element | None:
        if parent is None:
            return None
        for ch in parent:
            if strip_ns(ch.tag) == name:
                return ch
        return None

    def find_text(parent: ET.Element | None, name: str, default: str = "") -> str:
        el = find_child(parent, name)
        return (el.text or "").strip() if el is not None else default

    meta = find_child(root, "report_metadata")
    pol = find_child(root, "policy_published")
    if meta is None or pol is None:
        raise ValueError(f"{source_name}: Missing report_metadata or policy_published")

    org_name = find_text(meta, "org_name", "unknown")
    report_id = find_text(meta, "report_id")
    policy_domain = find_text(pol, "domain").lower().rstrip(".")
    if not report_id or not policy_domain:
        raise ValueError(f"{source_name}: Missing report_id or policy_published/domain")

    dr = find_child(meta, "date_range")
    begin_ts = int(find_text(dr, "begin", "0") or 0)
    end_ts = int(find_text(dr, "end", "0") or 0)

    policy_p = find_text(pol, "p", "none").lower()
    policy_sp = find_text(pol, "sp", policy_p).lower()
    policy_adkim = find_text(pol, "adkim", "r").lower()
    policy_aspf = find_text(pol, "aspf", "r").lower()
    try:
        policy_pct = int(find_text(pol, "pct", "100") or 100)
    except ValueError:
        policy_pct = 100

    rows: list[DmarcRow] = []
    for child in root:
        if strip_ns(child.tag) != "record":
            continue
        row_el = find_child(child, "row")
        pe_el = find_child(row_el, "policy_evaluated")
        id_el = find_child(child, "identifiers")
        ar_el = find_child(child, "auth_results")

        source_ip = find_text(row_el, "source_ip", "0.0.0.0")
        count = max(0, int(find_text(row_el, "count", "0") or 0))
        if count == 0:
            continue
        disposition = find_text(pe_el, "disposition", "none").lower()
        eval_dkim = find_text(pe_el, "dkim", "fail").lower()
        eval_spf = find_text(pe_el, "spf", "fail").lower()
        header_from = find_text(id_el, "header_from", policy_domain).lower().rstrip(".")
        envelope_from = find_text(id_el, "envelope_from", "").lower().rstrip(".")

        raw_dkim_pass = False
        raw_spf_pass = False
        auth_domains: set[str] = set()
        if ar_el is not None:
            for ac in ar_el:
                kind = strip_ns(ac.tag)
                dom = find_text(ac, "domain").lower().rstrip(".")
                res = find_text(ac, "result").lower()
                if dom:
                    auth_domains.add(f"{kind}:{dom}={res}")
                if kind == "dkim" and res == "pass":
                    raw_dkim_pass = True
                elif kind == "spf" and res == "pass":
                    raw_spf_pass = True

        rows.append(
            DmarcRow(
                source_ip=source_ip,
                count=count,
                disposition=disposition,
                eval_dkim=eval_dkim,
                eval_spf=eval_spf,
                header_from=header_from,
                envelope_from=envelope_from,
                raw_dkim_pass=raw_dkim_pass,
                raw_spf_pass=raw_spf_pass,
                raw_auth_domains=tuple(sorted(auth_domains)),
            )
        )

    if not rows:
        raise ValueError(f"{source_name}: Report contains zero valid <record> entries")

    canonical_rows = sorted(
        (
            r.source_ip,
            r.count,
            r.disposition,
            r.eval_dkim,
            r.eval_spf,
            r.header_from,
            r.raw_dkim_pass,
            r.raw_spf_pass,
            r.raw_auth_domains,
        )
        for r in rows
    )
    digest_input = json.dumps(
        [org_name.lower(), report_id, policy_domain, begin_ts, end_ts, policy_p, canonical_rows],
        separators=(",", ":"),
    ).encode("utf-8")
    digest = hashlib.sha256(digest_input).hexdigest()

    return DmarcReport(
        source_name=source_name,
        org_name=org_name,
        report_id=report_id,
        begin_ts=begin_ts,
        end_ts=end_ts,
        policy_domain=policy_domain,
        policy_p=policy_p,
        policy_sp=policy_sp,
        policy_adkim=policy_adkim,
        policy_aspf=policy_aspf,
        policy_pct=policy_pct,
        rows=tuple(rows),
        digest=digest,
    )


def load_reports_from_paths(paths: Iterable[pathlib.Path]) -> list[DmarcReport]:
    loaded: list[DmarcReport] = []
    for p in sorted(paths):
        if p.is_dir():
            loaded.extend(load_reports_from_paths(x for x in p.rglob("*") if x.is_file()))
            continue
        lower = p.name.lower()
        if lower.endswith(".xml"):
            loaded.append(parse_dmarc_xml(p.read_bytes(), p.name))
        elif lower.endswith(".gz"):
            loaded.append(parse_dmarc_xml(_safe_gunzip(p.read_bytes()), p.name))
        elif lower.endswith(".zip"):
            raw_zip = p.read_bytes()
            if len(raw_zip) > MAX_ARCHIVE_BYTES:
                raise SecurityError(f"{p.name}: ZIP exceeds maximum archive limit")
            with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    if ".." in info.filename or info.filename.startswith(("/", "\\")):
                        raise SecurityError(f"{p.name}: Unsafe path inside ZIP ({info.filename})")
                    if info.file_size > MAX_XML_BYTES:
                        raise SecurityError(f"{p.name}/{info.filename}: Entry exceeds XML byte limit")
                    iname = info.filename.lower()
                    payload = zf.read(info)
                    if iname.endswith(".xml"):
                        loaded.append(parse_dmarc_xml(payload, f"{p.name}:{info.filename}"))
                    elif iname.endswith(".gz"):
                        loaded.append(parse_dmarc_xml(_safe_gunzip(payload), f"{p.name}:{info.filename}"))
    return loaded


@dataclass
class IngestBatch:
    accepted: list[DmarcReport] = field(default_factory=list)
    duplicates_skipped: list[str] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)


def deduplicate_reports(reports: Iterable[DmarcReport]) -> IngestBatch:
    batch = IngestBatch()
    seen: dict[tuple[str, str, str], DmarcReport] = {}
    for rep in reports:
        key = rep.dedup_key
        if key not in seen:
            seen[key] = rep
            batch.accepted.append(rep)
        else:
            prior = seen[key]
            if prior.digest == rep.digest:
                batch.duplicates_skipped.append(f"{rep.source_name} (duplicate of {prior.source_name}, id={rep.report_id})")
            else:
                batch.conflicts.append(
                    f"CONFLICT on report_id={rep.report_id} ({rep.org_name} / {rep.policy_domain}): "
                    f"{prior.source_name} vs {rep.source_name} have differing payloads"
                )
    return batch


def summarize_period(reports: Iterable[DmarcReport]) -> dict:
    total = 0
    aligned = 0
    misaligned = 0
    hard_fail = 0
    dkim_aligned = 0
    spf_aligned = 0
    sources: dict[str, dict] = {}
    policies: set[str] = set()

    for rep in reports:
        policies.add(rep.policy_p)
        for row in rep.rows:
            total += row.count
            if row.eval_dkim == "pass":
                dkim_aligned += row.count
            if row.eval_spf == "pass":
                spf_aligned += row.count
            cls = row.classification
            if cls == "aligned_pass":
                aligned += row.count
            elif cls == "misaligned_raw_pass":
                misaligned += row.count
            else:
                hard_fail += row.count

            s = sources.setdefault(
                row.source_ip,
                {
                    "source_ip": row.source_ip,
                    "total": 0,
                    "aligned_pass": 0,
                    "misaligned_raw_pass": 0,
                    "hard_fail": 0,
                    "header_froms": set(),
                    "auth_Footprints": set(),
                },
            )
            s["total"] += row.count
            s[cls] += row.count
            s["header_froms"].add(row.header_from)
            s["auth_Footprints"].update(row.raw_auth_domains)

    pass_rate = round((aligned / total) * 100.0, 2) if total > 0 else 0.0
    source_list = sorted(
        (
            {
                "source_ip": v["source_ip"],
                "total": v["total"],
                "aligned_pass": v["aligned_pass"],
                "misaligned_raw_pass": v["misaligned_raw_pass"],
                "hard_fail": v["hard_fail"],
                "header_from": ", ".join(sorted(v["header_froms"])),
                "auth_detail": "; ".join(sorted(v["auth_Footprints"])) or "none",
            }
            for v in sources.values()
        ),
        key=lambda x: (-x["misaligned_raw_pass"], -x["hard_fail"], -x["total"], x["source_ip"]),
    )
    return {
        "total_messages": total,
        "aligned_pass": aligned,
        "misaligned_raw_pass": misaligned,
        "hard_fail": hard_fail,
        "dkim_aligned": dkim_aligned,
        "spf_aligned": spf_aligned,
        "pass_rate_pct": pass_rate,
        "policies_seen": sorted(policies),
        "sources": source_list,
    }


def readiness_verdict(period_b: dict) -> tuple[str, str]:
    total = period_b["total_messages"]
    if total < 20:
        return ("LOW_VOLUME", "Insufficient volume (<20 messages) to safely tighten DMARC policy.")
    if period_b["misaligned_raw_pass"] > 0:
        return (
            "FIX_ALIGNMENT",
            f"{period_b['misaligned_raw_pass']} messages passed raw SPF/DKIM on a 3rd-party domain but FAILED DMARC alignment. Configure custom DKIM/Return-Path before enforcing p=quarantine/reject.",
        )
    if period_b["pass_rate_pct"] >= 98.0:
        return (
            "READY_ENFORCE",
            f"{period_b['pass_rate_pct']}% DMARC aligned pass with 0 unaligned 3rd-party senders. Ready to advance policy enforcement.",
        )
    return (
        "INVESTIGATE_FAILURES",
        f"Aligned pass rate is {period_b['pass_rate_pct']}% ({period_b['hard_fail']} unauthenticated messages). Verify unknown sender IPs before tightening policy.",
    )


def resolve_client(domain: str, client_map: dict[str, str]) -> str:
    d = domain.lower().rstrip(".")
    if d in client_map:
        return client_map[d]
    parts = d.split(".")
    for i in range(1, len(parts) - 1):
        parent = ".".join(parts[i:])
        if parent in client_map:
            return client_map[parent]
    return d


def compare_workspace(
    period_a_raw: Iterable[DmarcReport],
    period_b_raw: Iterable[DmarcReport],
    client_map: dict[str, str] | None = None,
) -> dict:
    cmap = {k.strip().lower().rstrip("."): v.strip() for k, v in (client_map or {}).items() if k.strip() and v.strip()}
    batch_a = deduplicate_reports(period_a_raw)
    batch_b = deduplicate_reports(period_b_raw)

    all_domains = sorted({r.policy_domain for r in (*batch_a.accepted, *batch_b.accepted)})
    client_domains: dict[str, set[str]] = {}
    for dom in all_domains:
        cname = resolve_client(dom, cmap)
        client_domains.setdefault(cname, set()).add(dom)

    clients_out = []
    for cname in sorted(client_domains):
        doms = sorted(client_domains[cname])
        reps_a = [r for r in batch_a.accepted if r.policy_domain in doms]
        reps_b = [r for r in batch_b.accepted if r.policy_domain in doms]
        sum_a = summarize_period(reps_a)
        sum_b = summarize_period(reps_b)
        ips_a = {s["source_ip"] for s in sum_a["sources"]}
        new_sources_b = [s for s in sum_b["sources"] if s["source_ip"] not in ips_a]
        code, explanation = readiness_verdict(sum_b)
        delta_pct = round(sum_b["pass_rate_pct"] - sum_a["pass_rate_pct"], 2) if sum_a["total_messages"] > 0 else 0.0

        domain_breakdown = []
        for d in doms:
            da = summarize_period([r for r in reps_a if r.policy_domain == d])
            db = summarize_period([r for r in reps_b if r.policy_domain == d])
            v_code, v_msg = readiness_verdict(db)
            domain_breakdown.append(
                {
                    "domain": d,
                    "period_a": da,
                    "period_b": db,
                    "delta_pct": round(db["pass_rate_pct"] - da["pass_rate_pct"], 2) if da["total_messages"] > 0 else 0.0,
                    "verdict": v_code,
                    "verdict_note": v_msg,
                }
            )

        clients_out.append(
            {
                "client": cname,
                "domains": doms,
                "period_a": sum_a,
                "period_b": sum_b,
                "delta_pass_rate_pct": delta_pct,
                "new_sources_in_b": new_sources_b,
                "verdict": code,
                "verdict_note": explanation,
                "domain_breakdown": domain_breakdown,
            }
        )

    return {
        "version": VERSION,
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_domains": len(all_domains),
        "total_clients": len(clients_out),
        "duplicates_skipped": batch_a.duplicates_skipped + batch_b.duplicates_skipped,
        "conflicts": batch_a.conflicts + batch_b.conflicts,
        "clients": clients_out,
    }


def verify_pro_license(license_path: pathlib.Path) -> dict:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise LicenseError("cryptography library required for Ed25519 license verification") from exc

    doc = json.loads(license_path.read_text(encoding="utf-8-sig"))
    if not isinstance(doc, dict) or set(doc.keys()) != {"grant", "signature"}:
        raise LicenseError("Malformed license structure")
    grant = doc["grant"]
    canonical = json.dumps(grant, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(PUBLISHER_PUBLIC_HEX))
    try:
        pub.verify(bytes.fromhex(doc["signature"]), canonical)
    except Exception:
        raise LicenseError("Invalid Ed25519 signature on license file") from None

    if grant.get("expires"):
        exp = datetime.date.fromisoformat(grant["expires"])
        today = datetime.datetime.now(datetime.timezone.utc).date()
        if today > exp:
            raise LicenseError(f"License expired on {exp.isoformat()}")
    return grant


def _render_client_html(client_entry: dict, generated_utc: str) -> str:
    c = html.escape(client_entry["client"])
    doms = ", ".join(html.escape(d) for d in client_entry["domains"])
    pa = client_entry["period_a"]
    pb = client_entry["period_b"]
    delta = client_entry["delta_pass_rate_pct"]
    delta_str = f"+{delta}%" if delta > 0 else f"{delta}%"
    verdict = html.escape(client_entry["verdict"])
    vnote = html.escape(client_entry["verdict_note"])

    badge_color = {
        "READY_ENFORCE": "#0d7a5f",
        "FIX_ALIGNMENT": "#d97706",
        "INVESTIGATE_FAILURES": "#dc2626",
        "LOW_VOLUME": "#475569",
    }.get(client_entry["verdict"], "#0d7a5f")

    rows_html = []
    new_ips = {s["source_ip"] for s in client_entry["new_sources_in_b"]}
    for s in pb["sources"]:
        is_new = " <span style='background:#fef3c7;color:#92400e;padding:2px 6px;border-radius:99px;font-size:11px;font-weight:700'>NEW</span>" if s["source_ip"] in new_ips else ""
        rows_html.append(
            f"<tr>"
            f"<td><code>{html.escape(s['source_ip'])}</code>{is_new}</td>"
            f"<td>{html.escape(s['header_from'])}</td>"
            f"<td style='text-align:right'>{s['total']}</td>"
            f"<td style='text-align:right;color:#0d7a5f;font-weight:700'>{s['aligned_pass']}</td>"
            f"<td style='text-align:right;color:#d97706;font-weight:700'>{s['misaligned_raw_pass']}</td>"
            f"<td style='text-align:right;color:#dc2626;font-weight:700'>{s['hard_fail']}</td>"
            f"<td><small>{html.escape(s['auth_detail'])}</small></td>"
            f"</tr>"
        )
    table_body = "\n".join(rows_html) or "<tr><td colspan='7'>No Period B sources recorded.</td></tr>"

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>DMARC Change Brief · {c}</title>
<style>
  body{{font:14.5px/1.55 "Segoe UI",system-ui,sans-serif;background:#f4f7f6;color:#0b262a;margin:0;padding:32px}}
  .sheet{{max-width:1040px;margin:auto;background:#fff;border:1px solid #cde0dc;border-radius:18px;padding:32px;box-shadow:0 10px 28px rgba(7,35,39,.06)}}
  .top{{display:flex;justify-content:space-between;align-items:flex-start;border-bottom:2px solid #10b981;padding-bottom:18px;margin-bottom:22px}}
  .kicker{{font-size:11px;font-weight:700;letter-spacing:.08em;color:#0d7a5f;text-transform:uppercase}}
  h1{{margin:4px 0;font-size:26px;letter-spacing:-.03em}}
  .badge{{display:inline-block;padding:6px 13px;border-radius:99px;color:#fff;font-weight:700;font-size:12.5px;background:{badge_color}}}
  .kpis{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:18px 0}}
  .kpi{{background:#f6faf9;border:1px solid #d5e6e2;border-radius:12px;padding:14px 16px}}
  .kpi strong{{display:block;font-size:23px;color:#0d7a5f}}
  .kpi span{{font-size:12.5px;color:#4b676c;font-weight:600}}
  .verdict-box{{background:#ecfdf5;border:1px solid #6ee7b7;border-radius:12px;padding:14px 18px;margin-bottom:22px}}
  table{{width:100%;border-collapse:collapse;font-size:13.5px}}
  th,td{{padding:9px 10px;border-bottom:1px solid #e2ecea;text-align:left}}
  th{{background:#f1f7f5;font-weight:700;color:#0f373d}}
  code{{font-family:Consolas,monospace;font-size:12.5px}}
  footer{{margin-top:24px;font-size:12px;color:#5c767a;display:flex;justify-content:space-between}}
</style></head><body>
<div class="sheet">
  <div class="top">
    <div>
      <div class="kicker">DMARC Alignment &amp; Change Brief</div>
      <h1>{c}</h1>
      <div>Domains in scope: <strong>{doms}</strong></div>
    </div>
    <span class="badge">{verdict}</span>
  </div>
  <div class="verdict-box"><strong>Assessment:</strong> {vnote}</div>
  <div class="kpis">
    <div class="kpi"><strong>{pa['pass_rate_pct']}% → {pb['pass_rate_pct']}%</strong><span>Aligned Pass Rate ({delta_str})</span></div>
    <div class="kpi"><strong>{pb['total_messages']}</strong><span>Period B Messages (vs {pa['total_messages']} in A)</span></div>
    <div class="kpi"><strong style="color:#d97706">{pb['misaligned_raw_pass']}</strong><span>Misaligned Raw-Pass (3rd-Party ESPs)</span></div>
    <div class="kpi"><strong style="color:#dc2626">{pb['hard_fail']}</strong><span>Unauthenticated Hard Failures</span></div>
  </div>
  <h2>Period B Sending Sources &amp; RFC 9989 Alignment Breakdown</h2>
  <table>
    <thead><tr><th>Source IP</th><th>Header-From</th><th style="text-align:right">Msgs</th><th style="text-align:right">DMARC Pass</th><th style="text-align:right">Raw Pass / Unaligned</th><th style="text-align:right">Hard Fail</th><th>Raw Auth Domains</th></tr></thead>
    <tbody>{table_body}</tbody>
  </table>
  <footer><span>Generated locally by KhietLabs DMARC Desk v{VERSION} (Zero Telemetry)</span><span>UTC: {html.escape(generated_utc)}</span></footer>
</div></body></html>
"""


def _render_client_csv(client_entry: dict) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["client", "source_ip", "header_from", "total_messages", "aligned_pass", "misaligned_raw_pass", "hard_fail", "is_new_in_period_b", "raw_auth_detail"])
    new_ips = {s["source_ip"] for s in client_entry["new_sources_in_b"]}
    for s in client_entry["period_b"]["sources"]:
        writer.writerow([
            client_entry["client"],
            s["source_ip"],
            s["header_from"],
            s["total"],
            s["aligned_pass"],
            s["misaligned_raw_pass"],
            s["hard_fail"],
            "yes" if s["source_ip"] in new_ips else "no",
            s["auth_detail"],
        ])
    return buf.getvalue()


def _assert_zero_cross_tenant_leak(
    client_name: str,
    own_domains: set[str],
    foreign_domains: set[str],
    blobs: dict[str, str],
) -> None:
    for fdom in foreign_domains:
        if any(od == fdom or od.endswith("." + fdom) or fdom.endswith("." + od) for od in own_domains):
            continue
        pattern = re.compile(r"(?<![a-z0-9.-])" + re.escape(fdom) + r"(?![a-z0-9.-])", re.IGNORECASE)
        for artifact_name, text in blobs.items():
            if pattern.search(text):
                raise TenantIsolationError(
                    f"Cross-tenant contamination blocked! Foreign domain '{fdom}' detected inside {client_name}/{artifact_name}"
                )


def export_client_zips(
    workspace: dict,
    out_dir: pathlib.Path,
    license_path: pathlib.Path | None = None,
) -> list[pathlib.Path]:
    if workspace["total_domains"] > FREE_DOMAIN_LIMIT or workspace["total_clients"] > 1:
        if license_path is None:
            raise LicenseError(
                f"Workspace has {workspace['total_clients']} clients / {workspace['total_domains']} domains "
                f"(Free tier covers 1 client / {FREE_DOMAIN_LIMIT} domains). Supply --license grant.json to unlock batch MSP export."
            )
        verify_pro_license(license_path)

    out_dir.mkdir(parents=True, exist_ok=True)
    all_domains: set[str] = {d for c in workspace["clients"] for d in c["domains"]}
    written: list[pathlib.Path] = []

    for c_entry in workspace["clients"]:
        cname = c_entry["client"]
        own = set(c_entry["domains"])
        foreign = all_domains - own

        html_doc = _render_client_html(c_entry, workspace["generated_utc"])
        csv_doc = _render_client_csv(c_entry)
        manifest_doc = json.dumps(
            {
                "client": cname,
                "domains": c_entry["domains"],
                "generated_utc": workspace["generated_utc"],
                "verdict": c_entry["verdict"],
                "verdict_note": c_entry["verdict_note"],
                "period_a_pass_rate_pct": c_entry["period_a"]["pass_rate_pct"],
                "period_b_pass_rate_pct": c_entry["period_b"]["pass_rate_pct"],
                "delta_pass_rate_pct": c_entry["delta_pass_rate_pct"],
            },
            ensure_ascii=False,
            indent=2,
        )

        _assert_zero_cross_tenant_leak(
            cname,
            own,
            foreign,
            {"report.html": html_doc, "sources.csv": csv_doc, "manifest.json": manifest_doc},
        )

        slug = re.sub(r"[^a-z0-9]+", "-", cname.lower()).strip("-") or "client"
        zpath = out_dir / f"{slug}-dmarc-brief.zip"
        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("report.html", html_doc.encode("utf-8"))
            zf.writestr("sources.csv", csv_doc.encode("utf-8"))
            zf.writestr("manifest.json", manifest_doc.encode("utf-8"))
        written.append(zpath)

    return written


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="KhietLabs DMARC Desk v1.0.0 — Local-First Multi-Tenant DMARC Comparator")
    ap.add_argument("--period-a", required=True, help="Directory or file (.xml/.gz/.zip) for Baseline Period A")
    ap.add_argument("--period-b", required=True, help="Directory or file (.xml/.gz/.zip) for Current Period B")
    ap.add_argument("--client-map", help="Optional JSON file mapping domain -> Client Name")
    ap.add_argument("--license", help="Path to Ed25519 signed Pro license JSON for multi-client MSP batch export")
    ap.add_argument("--out", required=True, help="Output directory for isolated per-client ZIP packs")
    args = ap.parse_args(argv)

    cmap = json.loads(pathlib.Path(args.client_map).read_text(encoding="utf-8-sig")) if args.client_map else {}
    reps_a = load_reports_from_paths([pathlib.Path(args.period_a)])
    reps_b = load_reports_from_paths([pathlib.Path(args.period_b)])
    ws = compare_workspace(reps_a, reps_b, cmap)
    lic = pathlib.Path(args.license) if args.license else None
    packs = export_client_zips(ws, pathlib.Path(args.out), lic)

    print(f"KhietLabs DMARC Desk v{VERSION} | Exported {len(packs)} isolated client bundle(s):")
    for p in packs:
        print(f"  - {p}")
    if ws["duplicates_skipped"]:
        print(f"Duplicates skipped: {len(ws['duplicates_skipped'])}")
    if ws["conflicts"]:
        print(f"Report conflicts flagged for review: {len(ws['conflicts'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
