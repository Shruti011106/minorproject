import hashlib
import http.server
import ipaddress
import math
import re
import socketserver
import sqlite3
import urllib.parse
from collections import Counter
from datetime import datetime
from email import policy
from email.parser import BytesParser

DB_PATH = "forensics_soc.db"
PORT = 8080

TRAINING_DATA = [
    ("Meeting agenda for tomorrow CS-508 minor project review in lab 2", "Safe"),
    ("Dear student, your semester timetable has been uploaded on the portal", "Safe"),
    ("Hi team, please find the attached notes from today's lecture", "Safe"),
    ("Flat 70% off weekend sale on electronics and fashion shop now", "Spam"),
    ("Limited time promotional offer buy one get one free newsletter", "Spam"),
    ("Urgent: your bank account will be suspended verify login password now", "Phishing"),
    ("Security alert: unauthorized sign-in attempt confirm your credentials immediately", "Phishing"),
    ("Your KYC is expired click link below to update ATM PIN and netbanking", "Phishing"),
    ("Congratulations you have won a lottery prize of 50 lakh send processing fee", "Fraudulent"),
    ("Claim your government cash reward immediately by transferring tax charges", "Fraudulent"),
]

STOPWORDS = {
    "the", "a", "an", "and", "or", "to", "for", "of", "in", "on", "is", "are",
    "your", "you", "with", "from", "at", "by", "this", "that", "be", "will",
}

SUSPICIOUS_TLDS = (".xyz", ".top", ".click", ".ru", ".tk", ".ml", ".ga", ".cf")
BRAND_KEYWORDS = ("sbi", "hdfc", "icici", "bank", "paypal", "kyc", "verify", "login", "secure", "prize", "lottery")


def tokenize(text: str):
    return [w for w in re.findall(r"[a-z0-9]+", text.lower()) if len(w) > 1 and w not in STOPWORDS]


class NaiveBayes:
    def __init__(self):
        self.class_docs = Counter()
        self.class_tokens = {}
        self.class_totals = Counter()
        self.vocab = set()

    def fit(self, rows):
        temp = {}
        for text, label in rows:
            self.class_docs[label] += 1
            temp.setdefault(label, Counter())
            for tok in tokenize(text):
                temp[label][tok] += 1
                self.vocab.add(tok)
        for label, counts in temp.items():
            self.class_tokens[label] = counts
            self.class_totals[label] = sum(counts.values())

    def predict(self, text: str):
        tokens = tokenize(text)
        total_docs = sum(self.class_docs.values())
        vocab_size = max(len(self.vocab), 1)
        scores = {}
        for label, doc_count in self.class_docs.items():
            lp = math.log(doc_count / total_docs)
            counts = self.class_tokens[label]
            denom = self.class_totals[label] + vocab_size
            for tok in tokens:
                lp += math.log((counts[tok] + 1) / denom)
            scores[label] = lp
        best = max(scores, key=scores.get)
        mx = scores[best]
        exps = {k: math.exp(v - mx) for k, v in scores.items()}
        conf = round((exps[best] / sum(exps.values())) * 100, 1)
        return best, conf


MODEL = NaiveBayes()
MODEL.fit(TRAINING_DATA)


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT,
            filename TEXT,
            sender TEXT,
            reply_to TEXT,
            subject TEXT,
            category TEXT,
            confidence REAL,
            risk_score INTEGER,
            risk_level TEXT,
            public_ips TEXT,
            geo_summary TEXT,
            auth_summary TEXT,
            urls TEXT,
            findings TEXT,
            sha256 TEXT
        )
        """
    )
    conn.commit()
    conn.close()


def is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_multicast)
    except ValueError:
        return False


def geo_lookup(ip_str: str):
    first = int(ip_str.split(".")[0])
    if ip_str.startswith("185.220."):
        return (ip_str, "Germany", "Frankfurt", "Tor / Proxy Relay", 50.11, 8.68)
    if first in (45, 91, 194):
        return (ip_str, "Netherlands", "Amsterdam", "Hosting/VPS Provider (Approximate)", 52.37, 4.9)
    if first in (103, 117, 122, 49):
        return (ip_str, "India", "Mumbai", "Regional Broadband Relay", 19.07, 72.87)
    if first in (142, 172, 209, 8):
        return (ip_str, "United States", "Mountain View", "Cloud Mail Relay", 37.39, -122.08)
    return (ip_str, "Unknown", "External Hop", "Public Relay", 20.59, 78.96)


def analyze_bytes(raw_bytes: bytes, filename: str) -> dict:
    sha256_hash = hashlib.sha256(raw_bytes).hexdigest()
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    sender = msg.get("From", "Unknown")
    reply_to = msg.get("Reply-To", "")
    subject = msg.get("Subject", "(No Subject)")
    auth = msg.get("Authentication-Results", "Not present")
    received = msg.get_all("Received", [])

    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain" and "attachment" not in str(part.get("Content-Disposition", "")):
                body += (part.get_content() or "") + "\n"
    else:
        body = msg.get_content() or ""

    category, confidence = MODEL.predict(f"{subject} {body}")

    all_ips = []
    for h in received:
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", h):
            if ip not in all_ips:
                all_ips.append(ip)
    pub_ips = [ip for ip in all_ips if is_public_ip(ip)]

    geo_entries = [geo_lookup(ip) for ip in pub_ips]
    if geo_entries:
        geo_text = " | ".join(f"{ip} -> {country} ({city}), ISP: {isp}" for ip, country, city, isp, _, _ in geo_entries)
    else:
        geo_text = "GeoLocation unavailable (no public IP)"

    findings = []
    score = 0
    if category == "Phishing":
        score += 45
        findings.append("AI detected phishing/credential-theft indicators.")
    elif category == "Fraudulent":
        score += 40
        findings.append("AI detected fraudulent/lottery/advance-fee indicators.")
    elif category == "Spam":
        score += 20
        findings.append("AI detected promotional spam indicators.")

    if reply_to and reply_to.lower() not in sender.lower():
        score += 20
        findings.append(f"Sender/Reply-To mismatch: replies go to {reply_to}")

    auth_l = auth.lower()
    if "spf=fail" in auth_l or "dmarc=fail" in auth_l or "dkim=fail" in auth_l:
        score += 25
        findings.append("Email authentication failure detected (SPF/DKIM/DMARC fail).")
    elif auth == "Not present":
        score += 10
        findings.append("Authentication-Results header missing.")

    urls = sorted(set(re.findall(r"https?://[^\s<>\"']+", body)))
    for u in urls:
        host = (urllib.parse.urlparse(u).hostname or "").lower()
        if u.startswith("http://"):
            score += 10
            findings.append(f"Insecure HTTP link found: {host}")
        if host.endswith(SUSPICIOUS_TLDS):
            score += 20
            findings.append(f"Suspicious TLD domain detected: {host}")
        if any(k in host for k in BRAND_KEYWORDS) and "-" in host:
            score += 15
            findings.append(f"Potential lookalike/brand-impersonation domain: {host}")

    score = min(score, 100)
    level = "High Risk" if score >= 65 else ("Medium Risk" if score >= 30 else "Low Risk")
    if not findings:
        findings.append("No major spoofing or phishing indicators found.")

    return {
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "filename": filename,
        "sender": sender,
        "reply_to": reply_to or "Same as From",
        "subject": subject,
        "category": category,
        "confidence": confidence,
        "risk_score": score,
        "risk_level": level,
        "public_ips": ", ".join(pub_ips) if pub_ips else "None",
        "geo_summary": geo_text,
        "auth_summary": auth,
        "urls": ", ".join(urls) if urls else "None",
        "findings": " || ".join(findings),
        "sha256": sha256_hash,
    }


def esc(val):
    return (
        str(val or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def render_page(rows, active=None, error=None):
    total_scans = len(rows)
    high_count = sum(1 for r in rows if r["risk_level"] == "High Risk")
    avg_risk = round(sum(r["risk_score"] for r in rows) / total_scans, 1) if total_scans else 0

    rows_html = ""
    for r in rows:
        is_active = active and active["id"] == r["id"]
        cls = " class='active-row'" if is_active else ""
        badge_cls = "high" if r["risk_level"] == "High Risk" else ("med" if r["risk_level"] == "Medium Risk" else "low")
        rows_html += (
            f"<tr{cls}>"
            f"<td>#{r['id']}</td>"
            f"<td><div class='fname'>{esc(r['filename'])}</div><div class='sub'>{esc(r['created_at'])}</div></td>"
            f"<td><span class='cat-pill'>{esc(r['category'])}</span> <span class='sub'>{r['confidence']}%</span></td>"
            f"<td><span class='badge {badge_cls}'>{r['risk_score']}/100 · {esc(r['risk_level'])}</span></td>"
            f"<td><a class='link-btn' href='/?id={r['id']}'>Inspect</a></td>"
            f"</tr>"
        )
    if not rows_html:
        rows_html = "<tr><td colspan='5' class='empty'>No emails scanned yet. Load a sample or paste an email above.</td></tr>"

    if active:
        score = active["risk_score"]
        angle = int(score * 3.6)
        ring_color = "#ef4444" if score >= 65 else ("#f59e0b" if score >= 30 else "#22c55e")
        risk_text_color = "#ef4444" if score >= 65 else ("#fcd34d" if score >= 30 else "#86efac")
        findings_li = "".join(f"<li>{esc(x)}</li>" for x in active["findings"].split(" || "))
        urls_list = [] if active["urls"] == "None" else active["urls"].split(", ")
        urls_html = "".join(f"<li><code>{esc(u)}</code></li>" for u in urls_list) or "<li>No URLs detected</li>"

        geo_lines = ""
        if active["public_ips"] != "None":
            for ip in active["public_ips"].split(", "):
                ip_s, country, city, isp, lat, lon = geo_lookup(ip.strip())
                geo_lines += (
                    f"<div class='geo-line'>{esc(ip_s)} -&gt; {esc(country)} ({esc(city)}), "
                    f"ISP: {esc(isp)} · ({lat}, {lon})</div>"
                )
        else:
            geo_lines = "<div class='geo-line'>GeoLocation unavailable (no public IP extracted from headers)</div>"

        report_html = (
            "<section class='panel report-panel' id='report'>"
            "<div class='report-top no-print'>"
            f"<div><div class='eyebrow'>FORENSIC CASE #{active['id']} · {esc(active['created_at'])}</div>"
            f"<h2>{esc(active['subject'])}</h2>"
            f"<div class='sub'>Source: <b>{esc(active['filename'])}</b> · Risk: <b style='color:{risk_text_color};'>{score}/100 ({esc(active['risk_level'])})</b></div></div>"
            "<div class='actions'>"
            "<button type='button' class='btn-ghost' onclick='copyHash()'>Copy SHA-256</button>"
            "<button type='button' class='btn-dark' onclick='window.print()'>Export PDF</button>"
            "</div></div>"
            "<div class='kpi-grid'>"
            f"<div class='kpi-box'><div class='gauge' style='background: conic-gradient({ring_color} {angle}deg, #1e293b {angle}deg);'><div class='gauge-inner'><span>{score}</span><small>/100</small></div></div><div><div class='kpi-label'>THREAT RISK SCORE</div><div class='kpi-val' style='color:{risk_text_color};'>{esc(active['risk_level'])}</div></div></div>"
            f"<div class='kpi-box'><div><div class='kpi-label'>AI CLASSIFICATION</div><div class='kpi-val'>{esc(active['category'])}</div><div class='sub'>Confidence: {active['confidence']}% (Naive Bayes)</div></div></div>"
            f"<div class='kpi-box'><div><div class='kpi-label'>AUTHENTICATION</div><div class='kpi-mono'>{esc(active['auth_summary'])}</div></div></div>"
            "</div>"
            "<div class='sec-block'>"
            "<div class='sec-title'>1. Email Header &amp; Authentication</div>"
            "<table class='kv-table'>"
            f"<tr><th>File</th><td>{esc(active['filename'])}</td></tr>"
            f"<tr><th>From</th><td>{esc(active['sender'])}</td></tr>"
            f"<tr><th>Reply-To</th><td>{esc(active['reply_to'])}</td></tr>"
            f"<tr><th>Subject</th><td>{esc(active['subject'])}</td></tr>"
            f"<tr><th>Auth Results</th><td class='mono'>{esc(active['auth_summary'])}</td></tr>"
            "</table></div>"
            "<div class='sec-block'>"
            "<div class='sec-title'>2. GeoLocation &amp; Routing Intelligence</div>"
            f"<div class='geo-box'>{geo_lines}</div></div>"
            "<div class='sec-block'>"
            "<div class='sec-title'>3. Forensic Evidence &amp; Risk Findings</div>"
            f"<ul class='bullet-list'>{findings_li}</ul></div>"
            "<div class='sec-block'>"
            "<div class='sec-title'>4. Extracted URLs (Unvisited / Safe Inspection)</div>"
            f"<ul class='bullet-list'>{urls_html}</ul></div>"
            "<div class='hash-box'>"
            "<div class='kpi-label'>5. TAMPER-EVIDENT EVIDENCE HASH (SHA-256)</div>"
            f"<code id='shaVal'>{esc(active['sha256'])}</code></div>"
            "</section>"
        )
    else:
        report_html = (
            "<section class='panel empty-report'>"
            "<h3>No Active Forensic Report</h3>"
            "<p class='sub'>Select a scan from history or analyze an email to view the risk gauge, hop telemetry, and SHA-256 proof.</p>"
            "</section>"
        )

    err_html = f"<div class='alert'>{esc(error)}</div>" if error else ""

    return (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<title>AegisMail SOC · CS-508 Forensic Intelligence</title><style>"
        ":root{--bg:#0b1120;--panel:#111827;--panel-2:#162033;--border:rgba(148,163,184,0.16);--text:#e2e8f0;--muted:#94a3b8;--accent:#38bdf8;--accent-2:#6366f1;}"
        "*{box-sizing:border-box}"
        "body{margin:0;font-family:'Segoe UI',system-ui,sans-serif;background:radial-gradient(circle at top left,#172554 0%,var(--bg) 45%);color:var(--text);min-height:100vh}"
        ".shell{max-width:1160px;margin:0 auto;padding:24px}"
        ".topbar{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:16px;padding:20px 24px;border-radius:16px;background:linear-gradient(135deg,rgba(30,41,59,0.92),rgba(15,23,42,0.96));border:1px solid var(--border);margin-bottom:20px}"
        ".brand-title{font-size:20px;font-weight:700}.brand-sub{font-size:13px;color:var(--muted);margin-top:2px}"
        ".stats{display:flex;gap:12px}.stat{background:rgba(15,23,42,0.7);border:1px solid var(--border);padding:10px 14px;border-radius:12px;min-width:108px}"
        ".stat strong{display:block;font-size:18px;color:#fff}.stat span{font-size:11px;color:var(--muted);text-transform:uppercase}"
        ".layout{display:grid;grid-template-columns:1.05fr 0.95fr;gap:20px;margin-bottom:20px}"
        "@media(max-width:900px){.layout,.kpi-grid{grid-template-columns:1fr!important}}"
        ".panel{background:rgba(17,24,39,0.92);border:1px solid var(--border);border-radius:16px;padding:20px}"
        "h2,h3{margin:0 0 10px;font-weight:650}.sub{color:var(--muted);font-size:13px}"
        ".eyebrow{font-size:11px;letter-spacing:1px;color:var(--accent);font-weight:700;text-transform:uppercase}"
        "label{display:block;font-size:13px;font-weight:600;margin:12px 0 6px;color:#cbd5e1}"
        "input[type=file],textarea{width:100%;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:10px;padding:10px;font-size:13px}"
        "textarea{font-family:ui-monospace,Consolas,monospace;resize:vertical}"
        ".btn-row{display:flex;flex-wrap:wrap;gap:10px;margin-top:14px}"
        "button,.link-btn{border:0;border-radius:10px;padding:10px 16px;font-weight:600;font-size:13px;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;gap:6px}"
        ".btn-primary{background:linear-gradient(135deg,var(--accent),var(--accent-2));color:#fff}"
        ".btn-soft{background:rgba(56,189,248,0.14);color:#7dd3fc;border:1px solid rgba(56,189,248,0.3)}"
        ".btn-dark{background:#fff;color:#0f172a}.btn-ghost{background:rgba(148,163,184,0.14);color:var(--text);border:1px solid var(--border)}"
        ".link-btn{background:rgba(99,102,241,0.18);color:#c7d2fe;padding:6px 12px;font-size:12px}"
        "table{width:100%;border-collapse:collapse;margin-top:8px}th,td{padding:10px 8px;border-bottom:1px solid var(--border);text-align:left;font-size:13px}"
        "th{color:var(--muted);font-size:11px;text-transform:uppercase}tr.active-row{background:rgba(56,189,248,0.08)}"
        ".fname{font-weight:600;color:#f8fafc}.cat-pill{background:rgba(148,163,184,0.16);padding:2px 8px;border-radius:999px;font-size:12px}"
        ".badge{padding:4px 10px;border-radius:999px;font-size:12px;font-weight:600}"
        ".badge.high{background:rgba(239,68,68,0.18);color:#fca5a5;border:1px solid rgba(239,68,68,0.4)}"
        ".badge.med{background:rgba(245,158,11,0.18);color:#fcd34d;border:1px solid rgba(245,158,11,0.4)}"
        ".badge.low{background:rgba(34,197,94,0.18);color:#86efac;border:1px solid rgba(34,197,94,0.4)}"
        ".report-top{display:flex;flex-wrap:wrap;justify-content:space-between;gap:12px;padding-bottom:16px;border-bottom:1px solid var(--border)}"
        ".kpi-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin:18px 0}"
        ".kpi-box{background:var(--panel-2);border:1px solid var(--border);border-radius:14px;padding:14px;display:flex;align-items:center;gap:14px}"
        ".gauge{width:68px;height:68px;border-radius:50%;display:grid;place-items:center;flex-shrink:0}"
        ".gauge-inner{width:52px;height:52px;border-radius:50%;background:var(--panel-2);display:flex;flex-direction:column;align-items:center;justify-content:center;line-height:1}"
        ".gauge-inner span{font-weight:700;font-size:16px}.gauge-inner small{font-size:10px;color:var(--muted)}"
        ".kpi-label{font-size:11px;text-transform:uppercase;letter-spacing:0.7px;color:var(--muted);font-weight:700}"
        ".kpi-val{font-size:20px;font-weight:700;margin-top:2px}.kpi-mono{font-family:ui-monospace,Consolas,monospace;font-size:12px;color:#cbd5e1;margin-top:4px;word-break:break-word}"
        ".sec-block{margin-top:16px}"
        ".sec-title{font-size:14px;font-weight:700;color:#7dd3fc;padding:7px 12px;border-left:3px solid var(--accent);background:rgba(15,23,42,0.75);border-radius:0 8px 8px 0;margin-bottom:8px}"
        ".kv-table{width:100%;border-collapse:collapse;border:1px solid var(--border)}"
        ".kv-table th{width:155px;background:rgba(15,23,42,0.85);color:#93c5fd;border:1px solid var(--border)}"
        ".kv-table td{background:rgba(15,23,42,0.55);color:#f8fafc;border:1px solid var(--border)}"
        ".geo-box{background:rgba(15,23,42,0.75);border:1px solid var(--border);border-left:3px solid var(--accent);border-radius:8px;padding:12px 14px;font-family:ui-monospace,Consolas,monospace;font-size:13px;color:#7dd3fc}"
        ".bullet-list{margin:6px 0 0;padding-left:20px;line-height:1.65;font-size:13.5px;color:#e2e8f0}"
        ".bullet-list code{color:#fde68a}"
        ".mono{font-family:ui-monospace,Consolas,monospace;font-size:12.5px}"
        ".hash-box{margin-top:16px;background:var(--bg);border:1px solid var(--border);border-radius:12px;padding:12px 14px}"
        ".hash-box code{display:block;margin-top:6px;font-size:12px;color:#86efac;word-break:break-all}"
        ".alert{background:rgba(239,68,68,0.18);border:1px solid rgba(239,68,68,0.55);color:#fecaca;padding:12px 16px;border-radius:12px;margin-bottom:16px}"
        ".empty,.empty-report{text-align:center;color:var(--muted);padding:24px}"
        "@media print{.no-print,.layout,.topbar{display:none!important}body{background:#0b1120;color:#e2e8f0}.shell{max-width:100%;padding:0}}"
        "</style></head><body><div class='shell'>"
        f"<header class='topbar'><div><div class='eyebrow'>BGIEM CSE · CS-508 Minor Project</div><div class='brand-title'>AegisMail SOC — Email Threat &amp; Forensic Intelligence</div><div class='brand-sub'>Zero-dependency Python prototype · AI triage, hop geolocation &amp; SHA-256 chain</div></div><div class='stats'><div class='stat'><span>Scans</span><strong>{total_scans}</strong></div><div class='stat'><span>High Risk</span><strong>{high_count}</strong></div><div class='stat'><span>Avg Risk</span><strong>{avg_risk}</strong></div></div></header>"
        f"{err_html}"
        "<div class='layout no-print'><section class='panel'><h3>Email Intake &amp; Triage</h3><div class='sub'>Upload an <code>.eml</code> file or load a quick demo sample.</div>"
        "<form method='POST' action='/analyze' enctype='multipart/form-data'><label>Upload .eml file</label><input type='file' name='eml_file' accept='.eml'><label>Or paste raw headers + body</label><textarea id='emailText' name='email_text' rows='6'></textarea>"
        "<div class='btn-row'><button type='submit' class='btn-primary'>Run Forensic Scan</button><button type='button' class='btn-soft' onclick='loadSample(\"phishing\")'>Load Phishing</button><button type='button' class='btn-soft' onclick='loadSample(\"fraud\")'>Load Fraud</button><button type='button' class='btn-soft' onclick='loadSample(\"safe\")'>Load Safe</button></div></form></section>"
        f"<section class='panel'><h3>Recent Case History (SQLite)</h3><table><thead><tr><th>ID</th><th>Case</th><th>AI Triage</th><th>Risk</th><th></th></tr></thead><tbody>{rows_html}</tbody></table></section></div>"
        f"{report_html}</div><script>"
        "const SAMPLES={phishing:'From: Bank Security <alert@secure-bank-kyc.xyz>\\nReply-To: support@attacker-mail.ru\\nTo: student@example.edu\\nSubject: Urgent: Your bank account will be suspended - verify password\\nAuthentication-Results: mx.example.edu; spf=fail; dkim=fail; dmarc=fail\\nReceived: from unknown (185.220.101.4) by mx.example.edu; Sun, 27 Dec 2026 19:50:00 +0530\\nContent-Type: text/plain; charset=\"utf-8\"\\n\\nVerify at http://secure-bank-login.xyz/verify',fraud:'From: National Prize Desk <claims@gov-lottery-reward.xyz>\\nReply-To: payout-agent@claim-funds.ru\\nTo: student@example.edu\\nSubject: Congratulations! You won 50 Lakh cash reward - claim now\\nAuthentication-Results: mx.example.edu; spf=fail; dkim=fail; dmarc=fail\\nReceived: from unknown (45.134.26.9) by mx.example.edu; Sun, 27 Dec 2026 21:20:00 +0530\\nContent-Type: text/plain; charset=\"utf-8\"\\n\\nCongratulations! You have won a lottery prize of 50 lakh rupees. Visit http://prize-claim-verify.xyz/form',safe:'From: CSE Department <cse@bgiem.ac.in>\\nTo: student@bgiem.ac.in\\nSubject: Minor Project I (CS-508) review schedule\\nAuthentication-Results: mx.bgiem.ac.in; spf=pass; dkim=pass; dmarc=pass\\nReceived: from mail.bgiem.ac.in (142.250.190.14) by mx.bgiem.ac.in; Sun, 27 Dec 2026 14:15:00 +0530\\nContent-Type: text/plain; charset=\"utf-8\"\\n\\nReview is Tuesday at 10:30 AM.'};"
        "function loadSample(k){document.getElementById('emailText').value=SAMPLES[k]||'';}"
        "function copyHash(){const el=document.getElementById('shaVal');if(el)navigator.clipboard?.writeText(el.textContent.trim());}"
        "</script></body></html>"
    )


def parse_multipart(body: bytes, content_type: str):
    m = re.search(r"boundary=([^\s;]+)", content_type)
    if not m:
        return {}, {}
    boundary = ("--" + m.group(1).strip('"')).encode("utf-8")
    parts = body.split(boundary)
    fields, files = {}, {}
    for part in parts[1:]:
        if part.startswith(b"--"):
            break
        part = part.lstrip(b"\r\n")
        if b"\r\n\r\n" not in part:
            continue
        headers_raw, content = part.split(b"\r\n\r\n", 1)
        content = content.rstrip(b"\r\n")
        headers_txt = headers_raw.decode("utf-8", errors="ignore")
        name_m = re.search(r'name="([^"]+)"', headers_txt)
        if not name_m:
            continue
        name = name_m.group(1)
        fn_m = re.search(r'filename="([^"]*)"', headers_txt)
        if fn_m and fn_m.group(1):
            files[name] = (fn_m.group(1), content)
        else:
            fields[name] = content.decode("utf-8", errors="ignore")
    return fields, files


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 15").fetchall()
        active = None
        if "id" in qs:
            try:
                rid = int(qs["id"][0])
                active = conn.execute("SELECT * FROM scans WHERE id = ?", (rid,)).fetchone()
            except ValueError:
                active = None
        elif rows:
            active = rows[0]
        conn.close()
        html = render_page(rows, active=active).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html)))
        self.end_headers()
        self.wfile.write(html)

    def do_POST(self):
        if self.path != "/analyze":
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        ctype = self.headers.get("Content-Type", "")
        fields, files = parse_multipart(body, ctype)

        raw_bytes = None
        filename = "pasted_email.eml"
        error = None

        if "eml_file" in files:
            filename, raw_bytes = files["eml_file"]
            if not filename.lower().endswith(".eml"):
                error = "Please upload a valid .eml file."
                raw_bytes = None
        elif fields.get("email_text", "").strip():
            raw_bytes = fields["email_text"].strip().encode("utf-8", errors="ignore")
        else:
            error = "Please upload a .eml file, paste email text, or click a sample button."

        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        active = None
        if raw_bytes is not None:
            res = analyze_bytes(raw_bytes, filename)
            cur = conn.execute(
                """
                INSERT INTO scans (
                    created_at, filename, sender, reply_to, subject,
                    category, confidence, risk_score, risk_level,
                    public_ips, geo_summary, auth_summary, urls, findings, sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    res["created_at"], res["filename"], res["sender"], res["reply_to"],
                    res["subject"], res["category"], res["confidence"], res["risk_score"],
                    res["risk_level"], res["public_ips"], res["geo_summary"],
                    res["auth_summary"], res["urls"], res["findings"], res["sha256"],
                ),
            )
            conn.commit()
            rid = cur.lastrowid
            self.send_response(302)
            self.send_header("Location", f"/?id={rid}")
            self.end_headers()
            conn.close()
            return

        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 15").fetchall()
        conn.close()
        html = render_page(rows, active=active, error=error).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html)))
        self.end_headers()
        self.wfile.write(html)


if __name__ == "__main__":
    init_db()
    print(f"Running AegisMail SOC prototype at http://127.0.0.1:{PORT}")
    with socketserver.TCPServer(("127.0.0.1", PORT), Handler) as httpd:
        httpd.serve_forever()