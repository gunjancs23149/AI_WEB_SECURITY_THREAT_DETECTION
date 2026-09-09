"""
url_analyzer.py
---------------
URL-based website security analyzer.

This module:
  1. Parses the submitted URL (scheme, domain, path, query params, fragments).
  2. Runs the existing Bi-LSTM + GRU model via predict() on the URL string.
  3. Runs a rule-based loophole checker covering:
       - Open redirects
       - Path traversal / directory traversal
       - Exposed admin/debug/sensitive endpoints
       - IDOR (Insecure Direct Object Reference) patterns
       - Sensitive data in query parameters
       - Weak authentication bypass patterns
       - Command injection in URL parameters
       - SSRF (Server-Side Request Forgery) indicators
       - XXE / SSTI injection via URL
  4. Generates security improvement suggestions when no threat is found.
  5. Returns a merged result dict compatible with the existing result shape.
"""

import re
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse, parse_qs, unquote

# ---------------------------------------------------------------------------
# Rule-based Loophole Detection Patterns
# ---------------------------------------------------------------------------

# Each entry: (compiled_regex, title, severity, description, category)
_LOOPHOLE_RAW: List[Tuple[str, str, str, str, str]] = [

    # ── Open Redirect ──
    (
        r"[?&](redirect|next|url|goto|return|return_url|forward|to|dest|destination|continue|redir|ref|callback|success_url|failure_url|target|link|out|back)=\s*(https?:|//|javascript:|\/\/)",
        "Open Redirect",
        "High",
        "URL contains an open redirect parameter. An attacker can redirect users to a malicious site by crafting a URL with an external destination.",
        "Open Redirect",
    ),
    (
        r"[?&](redirect|next|url|goto|return|forward|to|dest|continue|redir|ref)\s*=\s*https?://(?!localhost)",
        "Open Redirect — External URL",
        "High",
        "Redirect parameter points to an external URL, enabling open redirect attacks for phishing.",
        "Open Redirect",
    ),

    # ── Path Traversal ──
    (
        r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e\/|\.%2e\/|%2e\.\/|%252e%252e|\.%2f){1,}",
        "Path Traversal",
        "Critical",
        "Directory traversal sequences detected. An attacker may be attempting to access files outside the web root (e.g., /etc/passwd).",
        "Path Traversal",
    ),
    (
        r"[?&][^=]+=\.{2,}[\/\\]",
        "Path Traversal via Parameter",
        "Critical",
        "A query parameter contains directory traversal sequences that could allow access to sensitive server files.",
        "Path Traversal",
    ),
    (
        r"(etc/passwd|etc/shadow|etc/hosts|windows/win\.ini|boot\.ini|proc/self/environ)",
        "Sensitive File Access",
        "Critical",
        "URL contains a reference to a known sensitive system file — likely a path traversal exploit attempt.",
        "Path Traversal",
    ),

    # ── Exposed Sensitive Endpoints ──
    (
        r"(/\.env|/\.git/|/\.htpasswd|/\.htaccess|/web\.config|/\.DS_Store)",
        "Exposed Configuration File",
        "Critical",
        "The URL targets a sensitive configuration file (.env, .git, .htpasswd, etc.) that should never be publicly accessible.",
        "Exposed Endpoint",
    ),
    (
        r"(/phpinfo\.php|/adminer\.php|/phpmyadmin|/myadmin|/pma/|/dbadmin)",
        "Exposed Database Admin Panel",
        "Critical",
        "URL points to a database administration interface. Publicly exposed admin panels are high-value attack targets.",
        "Exposed Endpoint",
    ),
    (
        r"(/wp-admin/|/wp-login\.php|/xmlrpc\.php|/wp-content/uploads/)",
        "Exposed WordPress Admin",
        "High",
        "WordPress administration endpoints are publicly accessible, which increases the attack surface for brute force and exploitation.",
        "Exposed Endpoint",
    ),
    (
        r"(/actuator/|/actuator/(env|heapdump|beans|mappings|info|health|trace|httptrace|loggers|metrics))",
        "Exposed Spring Boot Actuator",
        "Critical",
        "Spring Boot Actuator endpoints are publicly reachable. /actuator/env and /actuator/heapdump can leak secrets and memory dumps.",
        "Exposed Endpoint",
    ),
    (
        r"(/server-status|/server-info|/nginx_status|/status\.php)",
        "Exposed Server Status Page",
        "Medium",
        "Server status or diagnostics page is publicly exposed, leaking server version, active connections, and configuration details.",
        "Exposed Endpoint",
    ),
    (
        r"(/swagger-ui|/api-docs|/openapi\.json|/swagger\.json|/v2/api-docs|/graphql$)",
        "Exposed API Documentation",
        "Medium",
        "API documentation or schema endpoint is publicly accessible. This reveals all API endpoints to potential attackers.",
        "Exposed Endpoint",
    ),
    (
        r"(\.(sql|db|sqlite|bak|backup|dump|log|tar|gz|zip|7z|rar)$)",
        "Exposed Backup or Database File",
        "Critical",
        "URL appears to directly access a database, backup, or archive file. These files often contain sensitive data.",
        "Exposed Endpoint",
    ),
    (
        r"(/(test|debug|trace|install|setup)\.php|/install/|/setup/)",
        "Exposed Debug/Install Script",
        "High",
        "Debug, test, or installation scripts are publicly accessible and should be removed from production environments.",
        "Exposed Endpoint",
    ),

    # ── IDOR (Insecure Direct Object Reference) ──
    (
        r"[?&](uid|user_id|userid|account_id|accountid|emp_id|employee_id|customer_id|order_id|invoice_id|doc_id|file_id|report_id|id)=\d+",
        "Potential IDOR",
        "Medium",
        "URL contains a numeric object ID parameter. Without proper authorization checks, an attacker can iterate IDs to access other users' data.",
        "IDOR",
    ),
    (
        r"/api/(v\d+/)?(user|account|order|invoice|report|admin|employee|customer|payment)/\d+",
        "REST IDOR Pattern",
        "Medium",
        "RESTful URL contains a numeric resource ID. Ensure proper ownership verification is enforced server-side to prevent IDOR.",
        "IDOR",
    ),

    # ── Sensitive Data in URL Parameters ──
    (
        r"[?&](password|passwd|pwd|secret|api_key|apikey|private_key|access_token|auth_token|session_token|client_secret)=\S+",
        "Sensitive Data in URL",
        "High",
        "Sensitive credentials or tokens are passed in URL query parameters, which can be logged in server logs, browser history, and referrer headers.",
        "Sensitive Param",
    ),
    (
        r"[?&]token=eyJ[A-Za-z0-9._-]+",
        "JWT Token in URL",
        "High",
        "A JWT token is exposed in the URL. Tokens in URLs are stored in logs and browser history, creating a credential leak risk.",
        "Sensitive Param",
    ),

    # ── Command Injection / Code Execution via URL ──
    (
        r"[?&](cmd|command|exec|execute|run|shell|system|ping|eval|code|script)=",
        "Potential Command Injection Parameter",
        "Critical",
        "URL contains a parameter name commonly associated with command execution or code injection attacks.",
        "Command Injection",
    ),
    (
        r"[?&][^=]+=.*[;|&`$()]{1}(ls|cat|whoami|id|uname|wget|curl|bash|sh|python|perl|ruby)",
        "Command Injection Payload",
        "Critical",
        "URL parameter contains shell command sequences — a strong indicator of command injection exploitation attempt.",
        "Command Injection",
    ),

    # ── SSRF (Server-Side Request Forgery) ──
    (
        r"[?&](url|src|href|link|fetch|load|target|endpoint|webhook|callback)=https?://(localhost|127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)",
        "SSRF — Internal Network Target",
        "Critical",
        "URL parameter targets an internal network address, indicating a potential Server-Side Request Forgery (SSRF) attack.",
        "SSRF",
    ),
    (
        r"[?&](url|src|href|link|fetch|load|webhook|callback)=https?://",
        "SSRF — External URL in Parameter",
        "Medium",
        "URL parameter contains an external URL. Ensure the server validates and restricts allowed destinations to prevent SSRF.",
        "SSRF",
    ),

    # ── Weak Auth Bypass ──
    (
        r"[?&](admin|is_admin|superuser|root|bypass|auth|authenticated|privileged)=(1|true|yes|granted|enabled)",
        "Authentication Bypass Parameter",
        "Critical",
        "URL contains a parameter attempting to bypass authentication or elevate privileges via a query string value.",
        "Auth Bypass",
    ),
    (
        r"[?&](role|group|permission|access_level)=(admin|root|superuser|god|owner|administrator)",
        "Privilege Escalation Parameter",
        "Critical",
        "URL contains a privilege escalation attempt via a role/permission parameter set to an elevated value.",
        "Auth Bypass",
    ),

    # ── XXE / SSTI in URL ──
    (
        r"[?&][^=]+=.*<!DOCTYPE|<!ENTITY|php://filter|php://input|data://|expect://|zip://|glob://|phar://",
        "XXE / PHP Wrapper Injection",
        "Critical",
        "URL parameter contains XML entity injection or PHP stream wrapper patterns, indicating XXE or file inclusion attack.",
        "Injection",
    ),
    (
        r"[?&][^=]+=.*(\{\{|\{%|<\?php|\$\{|\{#)",
        "Server-Side Template Injection (SSTI)",
        "Critical",
        "URL parameter contains template engine syntax. This may allow SSTI, potentially leading to remote code execution.",
        "Injection",
    ),
]

# Pre-compile all loophole patterns once at import time
LOOPHOLE_PATTERNS = [
    (re.compile(pat, re.IGNORECASE | re.DOTALL), title, severity, desc, category)
    for pat, title, severity, desc, category in _LOOPHOLE_RAW
]


# ---------------------------------------------------------------------------
# Security Improvement Suggestion Engine
# ---------------------------------------------------------------------------

def _generate_suggestions(url: str, parsed) -> List[Dict[str, str]]:
    """
    Generate proactive security improvement suggestions for a clean URL.
    These are advisory — not attacks, just hardening guidance.
    """
    suggestions = []
    path = (parsed.path or "").lower()
    params = parse_qs(parsed.query or "")
    scheme = (parsed.scheme or "").lower()
    netloc = (parsed.netloc or "").lower()
    param_names = [k.lower() for k in params.keys()]

    # 1. HTTP instead of HTTPS
    if scheme == "http":
        suggestions.append({
            "title": "Upgrade to HTTPS",
            "severity": "High",
            "description": (
                "This URL uses plain HTTP. Migrate to HTTPS to encrypt traffic in transit, "
                "prevent eavesdropping, and satisfy modern browser security requirements. "
                "Obtain a free TLS certificate from Let's Encrypt."
            ),
        })

    # 2. Sensitive param names in query string (but not credentials — those are flagged as loophole)
    mild_sensitive = {"token", "session", "key", "access", "auth"}
    found_mild = mild_sensitive & set(param_names)
    if found_mild:
        suggestions.append({
            "title": "Avoid Passing Tokens in URL Query Parameters",
            "severity": "Medium",
            "description": (
                f"Parameter(s) {', '.join(found_mild)} found in the URL. "
                "Tokens and session identifiers in URLs get stored in server logs, browser history, "
                "and Referer headers. Use HTTP headers (e.g., Authorization) or cookies with "
                "HttpOnly + Secure flags instead."
            ),
        })

    # 3. Admin / sensitive paths (not outright exposed files, but advisory)
    admin_paths = ["/admin", "/administrator", "/manage", "/control", "/backend", "/superuser"]
    for ap in admin_paths:
        if path.startswith(ap) or f"{ap}/" in path:
            suggestions.append({
                "title": "Restrict Administrative Paths",
                "severity": "Medium",
                "description": (
                    f"The path '{parsed.path}' resembles an administrative endpoint. "
                    "Restrict access to admin panels using IP allowlisting, VPN requirements, "
                    "or multi-factor authentication. Consider renaming the path to reduce discoverability."
                ),
            })
            break

    # 4. No API versioning
    if path.startswith("/api/") and not re.search(r"/api/v\d+/", path):
        suggestions.append({
            "title": "Add API Versioning",
            "severity": "Low",
            "description": (
                "This API URL lacks explicit versioning (e.g., /api/v1/). "
                "Versioned APIs allow gradual deprecation, backward compatibility, and "
                "safer rollouts of breaking changes without disrupting existing clients."
            ),
        })

    # 5. Long query strings (potential data leakage in logs)
    if len(parsed.query or "") > 200:
        suggestions.append({
            "title": "Shorten Query Strings — Use POST for Large Payloads",
            "severity": "Low",
            "description": (
                "This URL contains a very long query string. Long URLs are logged in full "
                "by web servers and proxies. Consider using POST requests with a JSON body "
                "for large payloads to reduce log exposure and avoid URL length limits."
            ),
        })

    # 6. No content security indicators
    if not any(p in param_names for p in ["csrf_token", "csrftoken", "_token", "nonce", "state"]):
        if any(m in path for m in ["/submit", "/transfer", "/update", "/delete", "/create", "/pay", "/send"]):
            suggestions.append({
                "title": "Implement CSRF Protection on State-Changing Endpoints",
                "severity": "Medium",
                "description": (
                    f"The endpoint '{parsed.path}' appears to perform a state-changing operation "
                    "but no CSRF token is visible in the URL. Ensure that POST/PUT/DELETE requests "
                    "include a validated CSRF token (e.g., SameSite cookies or CSRF header)."
                ),
            })

    # 7. Bare IP address
    if re.match(r"^\d+\.\d+\.\d+\.\d+", netloc):
        suggestions.append({
            "title": "Use a Domain Name Instead of a Bare IP Address",
            "severity": "Low",
            "description": (
                "The URL uses a raw IP address instead of a domain name. Bare IPs cannot use "
                "SNI-based TLS certificates properly, are harder to rotate without breaking clients, "
                "and look suspicious to users. Consider using a proper domain with a CDN or WAF."
            ),
        })

    # 8. Default/generic endpoint names
    generic_paths = ["/login", "/signup", "/register", "/upload", "/search"]
    for gp in generic_paths:
        if path == gp or path == gp + "/":
            suggestions.append({
                "title": "Consider Renaming High-Value Endpoints",
                "severity": "Low",
                "description": (
                    f"The endpoint '{gp}' uses a predictable, well-known name. "
                    "Automated scanners and bots routinely probe common paths like /login, /admin, /upload. "
                    "While security-through-obscurity is not a primary defense, using less predictable "
                    "paths reduces automated attack traffic."
                ),
            })
            break

    # 9. Fragment-only suggestion
    if not suggestions:
        suggestions.append({
            "title": "Enable Security Headers on This URL's Server",
            "severity": "Low",
            "description": (
                "No obvious vulnerabilities detected in the URL structure. To further harden the endpoint, "
                "ensure the server sets: Content-Security-Policy, X-Frame-Options: DENY, "
                "X-Content-Type-Options: nosniff, Strict-Transport-Security (HSTS), "
                "and Referrer-Policy: no-referrer-when-downgrade."
            ),
        })

    return suggestions


# ---------------------------------------------------------------------------
# Loophole Rule Checker
# ---------------------------------------------------------------------------

def detect_loopholes(url: str, decoded_url: str) -> Dict[str, Any]:
    """
    Scan a URL against all loophole detection patterns.

    Returns:
        {
            "loopholes_detected": bool,
            "loopholes": [
                {"title": str, "severity": str, "description": str, "category": str, "matched": str},
                ...
            ]
        }
    """
    matches = []
    seen_titles = set()

    for regex, title, severity, desc, category in LOOPHOLE_PATTERNS:
        # Search both the raw and URL-decoded versions
        m = regex.search(url) or regex.search(decoded_url)
        if m and title not in seen_titles:
            seen_titles.add(title)
            matches.append({
                "title": title,
                "severity": severity,
                "description": desc,
                "category": category,
                "matched": m.group(0)[:120],
            })

    # Sort: Critical > High > Medium > Low
    sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    matches.sort(key=lambda m: sev_order.get(m["severity"], 4))

    return {
        "loopholes_detected": len(matches) > 0,
        "loopholes": matches,
    }


# ---------------------------------------------------------------------------
# Threat Info
# ---------------------------------------------------------------------------

THREAT_INFO = {
    "Normal": "No malicious pattern detected. The URL appears structurally safe.",
    "SQLi": "SQL Injection pattern detected — an attacker may be attempting to manipulate the database through the URL.",
    "XSS": "Cross-Site Scripting pattern detected — malicious scripts may be injected via URL parameters.",
    "Phishing": "Phishing indicators detected — this URL resembles a deceptive or fake login/verification link.",
    "CSRF": "Cross-Site Request Forgery pattern detected — a forged request may be acting on behalf of a legitimate user.",
    "DDoS": "Traffic pattern consistent with a Denial-of-Service / flood attack.",
    "Loophole": "Website vulnerability pattern detected — this URL exploits a security loophole such as open redirect, path traversal, or exposed admin endpoint.",
}


# ---------------------------------------------------------------------------
# Main Orchestrator — analyze_url()
# ---------------------------------------------------------------------------

def analyze_url(url: str, predict_fn) -> Dict[str, Any]:
    """
    Full URL security analysis pipeline:
      1. Validate and parse the URL.
      2. Run Bi-LSTM + GRU model via predict_fn on the URL string.
      3. Run rule-based loophole detection.
      4. Merge both signals.
      5. Generate improvement suggestions when no threat is found.

    Args:
        url:        The full URL string to analyze.
        predict_fn: The existing predict() function from app.py.

    Returns:
        A result dict with all findings, scores, loopholes, and suggestions.
    """
    url = url.strip()
    if not url:
        return {"error": "Please enter a URL to analyze."}

    # Add a scheme if missing so urlparse works correctly
    if not re.match(r"https?://", url, re.IGNORECASE):
        url_for_parse = "http://" + url
    else:
        url_for_parse = url

    try:
        parsed = urlparse(url_for_parse)
    except Exception:
        parsed = urlparse("")

    # URL-decode for pattern matching (catches %2e%2e%2f style evasions)
    try:
        decoded_url = unquote(unquote(url))  # double-decode for double-encoded evasions
    except Exception:
        decoded_url = url

    # ── Step 1: ML model classification ──
    model_result = predict_fn(url)
    model_label = model_result.get("label", "Normal")
    model_confidence = model_result.get("confidence", 0.0)
    model_is_malicious = model_result.get("is_malicious", False)

    # ── Step 2: Rule-based loophole detection ──
    loophole_result = detect_loopholes(url, decoded_url)
    loopholes_detected = loophole_result["loopholes_detected"]
    loopholes = loophole_result["loopholes"]

    # ── Step 3: Determine overall verdict ──
    is_malicious = model_is_malicious or loopholes_detected

    # ── Step 4: Determine final label ──
    if model_is_malicious:
        label = model_label
    elif loopholes_detected:
        label = "Loophole"
    else:
        label = "Normal"

    # ── Step 5: Determine overall confidence ──
    if model_is_malicious:
        overall_confidence = model_confidence
    elif loopholes_detected:
        overall_confidence = 100.0  # Rule-based detections are deterministic
    else:
        overall_confidence = model_confidence

    # ── Step 6: Build description ──
    descriptions = []
    if model_is_malicious:
        descriptions.append(THREAT_INFO.get(model_label, model_result.get("description", "")))
    if loopholes_detected:
        cats = list(dict.fromkeys(lh["category"] for lh in loopholes))
        descriptions.append(
            f"Loophole(s) detected: {len(loopholes)} issue(s) across {', '.join(cats)}."
        )
    if not descriptions:
        descriptions.append(THREAT_INFO["Normal"])

    # ── Step 7: Suggestions (shown for clean URLs) ──
    if not is_malicious:
        suggestions = _generate_suggestions(url_for_parse, parsed)
    else:
        suggestions = []

    # ── Build signals summary ──
    signals = []
    if model_is_malicious:
        signals.append(f"Model: {model_label} ({model_confidence:.1f}%) — THREAT")
    else:
        signals.append(f"Model: {model_label} ({model_confidence:.1f}%) — safe")

    if loopholes_detected:
        signals.append(f"Loophole Rules: {len(loopholes)} issue(s) found")
    else:
        signals.append("Loophole Rules: no issues detected")

    return {
        # Standard fields
        "label": label,
        "confidence": round(overall_confidence, 2),
        "is_malicious": is_malicious,
        "description": " | ".join(descriptions),
        "all_scores": model_result.get("all_scores", []),
        "decision_reason": model_result.get("decision_reason", ""),

        # URL-specific fields
        "url": url,
        "url_scheme": parsed.scheme or "http",
        "url_domain": parsed.netloc or "",
        "url_path": parsed.path or "",
        "url_query": parsed.query or "",

        # Signals
        "signals": signals,
        "model_verdict": {
            "label": model_label,
            "confidence": model_confidence,
            "is_malicious": model_is_malicious,
            "decision_reason": model_result.get("decision_reason", ""),
        },

        # Loophole results
        "loopholes_detected": loopholes_detected,
        "loophole_count": len(loopholes),
        "loopholes": loopholes,

        # Improvement suggestions (only for clean URLs)
        "suggestions": suggestions,
    }
