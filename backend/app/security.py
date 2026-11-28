"""Deterministic, explainable URL and source-code checks. No code is executed."""
from __future__ import annotations
import ipaddress, re
from urllib.parse import urlparse, unquote
from datetime import datetime, timezone

SHORTENERS = {"bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly"}
SUSPICIOUS_WORDS = {"login", "verify", "wallet", "password", "account", "secure", "update", "bank"}

def analyze_url(raw: str) -> dict:
    value = raw.strip()
    candidate = value if "://" in value else "https://" + value
    try:
        p = urlparse(candidate)
        host = (p.hostname or "").lower().rstrip(".")
        if not host or any(ch.isspace() for ch in host): raise ValueError()
    except Exception:
        return {"url": value[:2048], "hostname": None, "timestamp": datetime.now(timezone.utc).isoformat(), "risk_score": 0, "risk_category": "Informational", "indicators": [], "evidence": ["URL could not be parsed"], "confidence": "low", "recommended_action": "Do not open until the address is corrected", "analysis_method": "local heuristic rules", "classification": "unverified"}
    indicators, evidence, score = [], [], 0
    def flag(name, points, detail):
        nonlocal score
        indicators.append(name); evidence.append(detail); score += points
    if p.scheme.lower() != "https": flag("unencrypted_http", 25, "The URL uses HTTP rather than HTTPS.")
    try:
        ipaddress.ip_address(host); flag("ip_hostname", 25, "The hostname is an IP address rather than a DNS name.")
    except ValueError: pass
    if host.startswith("xn--") or ".xn--" in host: flag("punycode", 25, "The hostname contains an IDN punycode label; inspect for lookalike characters.")
    if host in SHORTENERS: flag("url_shortener", 15, "The hostname is a known URL-shortening service; the final destination is not resolved locally.")
    if host.count("-") >= 3: flag("hyphenated_host", 10, "The hostname contains several hyphens.")
    if len(host) > 45: flag("long_hostname", 10, "The hostname is unusually long.")
    if p.username or p.password: flag("userinfo_in_url", 35, "The URL embeds user-info before the hostname.")
    decoded = unquote((p.path + "?" + p.query).lower())
    hits = sorted(w for w in SUSPICIOUS_WORDS if w in decoded)
    if len(hits) >= 2: flag("credential_lure_terms", 15, "URL path/query contains multiple sensitive terms: " + ", ".join(hits))
    if re.search(r"(?:redirect|return|next|continue)=https?%?3a", p.query, re.I): flag("redirect_parameter", 15, "A redirect-like query parameter contains a URL.")
    if len(value) > 180: flag("very_long_url", 10, "The URL is unusually long.")
    score = min(100, score)
    category = "Critical" if score >= 75 else "High" if score >= 50 else "Medium" if score >= 25 else "Low" if score else "Informational"
    return {"url": value[:2048], "hostname": host, "timestamp": datetime.now(timezone.utc).isoformat(), "risk_score": score, "risk_category": category, "indicators": indicators, "evidence": evidence or ["No configured local heuristic matched. This is not proof that the site is safe."], "confidence": "medium" if indicators else "low", "recommended_action": "Block or leave the page" if score >= 75 else "Warn and verify the destination" if score >= 40 else "Proceed cautiously; heuristic checks are not reputation verification", "analysis_method": "local heuristic rules; no external reputation lookup", "classification": "heuristic" if indicators else "no_match"}

RULES = [
 ("hardcoded_secret", "Hardcoded secret", "CWE-798", "high", re.compile(r"(?i)(?:password|secret|api[_-]?key|token)\s*=\s*['\"][^'\"]{6,}['\"]"), "Move credentials to a secret manager or environment variable and rotate exposed values."),
 ("sql_concat", "SQL string concatenation", "CWE-89", "critical", re.compile(r"(?i)(?:SELECT|INSERT|UPDATE|DELETE)[^\n]*\+|execute\(\s*f['\"]"), "Use parameterized SQL queries."),
 ("eval_exec", "Dynamic evaluation", "CWE-95", "critical", re.compile(r"\b(?:eval|exec)\s*\("), "Remove dynamic evaluation; parse data with a safe parser and allow-list."),
 ("unsafe_pickle", "Unsafe pickle deserialization", "CWE-502", "critical", re.compile(r"pickle\.loads?\s*\("), "Do not deserialize untrusted pickle data; use a data-only format."),
 ("yaml_unsafe", "Potentially unsafe YAML loader", "CWE-20", "high", re.compile(r"yaml\.load\s*\("), "Use yaml.safe_load and validate the resulting schema."),
 ("shell_true", "Subprocess shell=True", "CWE-78", "high", re.compile(r"shell\s*=\s*True"), "Pass an argument list and avoid shell=True."),
 ("os_system", "os.system call", "CWE-78", "high", re.compile(r"os\.system\s*\("), "Use subprocess with a fixed executable and argument list."),
 ("weak_hash", "Weak cryptographic hash", "CWE-328", "medium", re.compile(r"hashlib\.(?:md5|sha1)\s*\("), "Use SHA-256 for integrity; use Argon2/bcrypt/scrypt for passwords."),
 ("tls_verify_false", "TLS certificate verification disabled", "CWE-295", "high", re.compile(r"verify\s*=\s*False"), "Enable certificate verification and configure a trusted CA bundle."),
 ("debug_enabled", "Debug mode enabled", "CWE-489", "medium", re.compile(r"\bDEBUG\s*=\s*True|debug\s*=\s*True"), "Disable debug mode outside local development."),
 ("xss_sink", "Potential unsafe HTML sink", "CWE-79", "high", re.compile(r"innerHTML\s*=|document\.write\s*\("), "Prefer textContent or a vetted HTML sanitizer."),
 ("cors_wildcard", "Wildcard CORS origin", "CWE-942", "medium", re.compile(r"Access-Control-Allow-Origin.{0,8}['\"]\*['\"]"), "Restrict CORS to explicitly trusted origins."),
]

def scan_source(name: str, content: str) -> list[dict]:
    findings=[]
    ext=name.rsplit('.',1)[-1].lower() if '.' in name else ''
    if ext not in {'py','js','jsx','ts','tsx','sql','html'}: return findings
    for line_no, line in enumerate(content.splitlines(), 1):
        for rid,title,cwe,severity,pattern,fix in RULES:
            if pattern.search(line):
                findings.append({"rule_id":rid,"title":title,"cwe":cwe,"severity":severity,"file":name,"line":line_no,"evidence":line.strip()[:300],"remediation":fix,"status":"open","confidence":"medium","analysis_method":"local regex rule"})
    return findings
