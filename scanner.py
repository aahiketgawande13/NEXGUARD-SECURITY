"""NEXGUARD Security scanning engine.

Only bounded, non-destructive checks are performed. No exploit payloads,
credential attacks, destructive requests, or access-control bypass attempts.
"""
from __future__ import annotations
import ipaddress, json, re, socket, ssl, time, secrets
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse, urldefrag, parse_qs, parse_qsl, urlencode, urlunsplit
import requests
from bs4 import BeautifulSoup

UA = "NEXGUARD-Ultimate-Authorized-Assessment/1.0"
MAX_PAGES = 35
MAX_REQUESTS = 100
MAX_DURATION = 90
MAX_RESPONSE_BYTES = 1_200_000
TIMEOUT = 5
ALLOWED_PORTS = {80, 443, 8080, 8443}
HEADERS = {
    "Strict-Transport-Security": ("High", "Enable HSTS after confirming all subdomains and resources are HTTPS."),
    "Content-Security-Policy": ("High", "Deploy a restrictive Content-Security-Policy and remove unsafe allowances where practical."),
    "X-Content-Type-Options": ("Low", "Set X-Content-Type-Options: nosniff."),
    "Referrer-Policy": ("Low", "Set an appropriate Referrer-Policy such as strict-origin-when-cross-origin."),
    "Permissions-Policy": ("Low", "Disable browser capabilities that the application does not require."),
    "X-Frame-Options": ("Medium", "Set frame-ancestors in CSP or X-Frame-Options to control framing."),
}

class ScanError(ValueError): pass

def normalize_target(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw: raise ScanError("Please enter a target URL.")
    if re.match(r"^[a-z][a-z0-9+.-]*://", raw, re.I) and not re.match(r"^https?://", raw, re.I):
        raise ScanError("Only HTTP and HTTPS targets are supported.")
    if not re.match(r"^https?://", raw, re.I): raw = "https://" + raw
    p = urlparse(raw)
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
        raise ScanError("Enter a valid HTTP or HTTPS URL without embedded credentials.")
    try: port = p.port
    except ValueError: raise ScanError("Invalid target port.")
    if port and port not in ALLOWED_PORTS: raise ScanError("Only ports 80, 443, 8080 and 8443 are allowed.")
    if p.fragment: raw = raw.split("#", 1)[0]
    return raw.rstrip("/")

def _public_addresses(host: str, port: int):
    try:
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScanError("Target hostname could not be resolved.") from exc
    ips = {ipaddress.ip_address(item[4][0]) for item in records}
    if not ips or any(not ip.is_global for ip in ips):
        raise ScanError("Private, local, loopback, link-local and reserved network targets are blocked.")
    return ips

def validate_target_url(url: str, expected_host: str | None = None):
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname: raise ScanError("Invalid URL encountered during scan.")
    if expected_host and p.hostname.lower().rstrip(".") != expected_host.lower().rstrip("."):
        raise ScanError("Cross-host requests are blocked.")
    port = p.port or (443 if p.scheme == "https" else 80)
    if port not in ALLOWED_PORTS: raise ScanError("Non-standard target port blocked.")
    _public_addresses(p.hostname, port)

def _request(url, method="GET", headers=None, expected_host=None, timeout=TIMEOUT):
    validate_target_url(url, expected_host)
    merged = {"User-Agent": UA, "Accept": "text/html,application/json,text/plain,*/*", "Connection": "close"}
    if headers: merged.update(headers)
    # Redirects are deliberately disabled: each requested URL is independently scoped.
    resp = requests.request(method, url, headers=merged, timeout=timeout, allow_redirects=False,
                            verify=True, stream=True)
    # Bound memory and parsing cost for unexpectedly large responses.
    body = bytearray()
    try:
        for chunk in resp.iter_content(chunk_size=65536):
            if not chunk: continue
            remaining = MAX_RESPONSE_BYTES - len(body)
            if remaining <= 0: break
            body.extend(chunk[:remaining])
            if len(body) >= MAX_RESPONSE_BYTES: break
        resp._content = bytes(body)
        resp._content_consumed = True
    finally:
        resp.close()
    return resp

def _finding(out, title, severity, category, detail, evidence, fix, confidence="Observed", cwe=""):
    out.append({"title": title, "severity": severity, "category": category, "detail": detail,
                "evidence": str(evidence)[:700], "fix": fix, "confidence": confidence, "cwe": cwe})

def _cookie_findings(out, response):
    # Parse raw Set-Cookie headers rather than relying on requests' CookieJar attributes.
    try: raw_headers = response.raw.headers.getlist("Set-Cookie")
    except Exception: raw_headers = response.headers.get("Set-Cookie", "").split(",")
    for raw in raw_headers[:15]:
        parts = [x.strip() for x in raw.split(";")]
        if not parts or "=" not in parts[0]: continue
        name = parts[0].split("=", 1)[0][:80]
        attrs = {x.split("=", 1)[0].strip().lower() for x in parts[1:] if x}
        missing = [x for x, key in (("Secure", "secure"), ("HttpOnly", "httponly"), ("SameSite", "samesite")) if key not in attrs]
        if missing:
            sev = "High" if name.lower() in ("session", "sessionid", "connect.sid", "phpsessid", "auth", "token") else "Medium"
            _finding(out, "Cookie missing recommended attributes", sev, "Session / Cookie Security",
                     "A Set-Cookie response appears to omit one or more browser protections.",
                     f"{name}: missing {', '.join(missing)}", "Set Secure on HTTPS cookies, HttpOnly for session identifiers, and an appropriate SameSite policy.", "Observed", "CWE-614 / CWE-1004")

def _tls_audit(host, port, out):
    if port != 443: return None
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as sock:
                cert = sock.getpeercert(); cipher = sock.cipher()
        expiry = cert.get("notAfter")
        days_left = None
        if expiry:
            dt = datetime.strptime(expiry, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (dt - datetime.now(timezone.utc)).days
            if days_left < 0:
                _finding(out, "TLS certificate expired", "High", "TLS / Transport", "The presented TLS certificate is expired.", expiry, "Renew the certificate and verify automated renewal.", "Observed", "CWE-295")
            elif days_left <= 21:
                _finding(out, "TLS certificate nearing expiry", "Medium", "TLS / Transport", "The certificate expires within 21 days.", f"{expiry} ({days_left} days)", "Renew the certificate before expiry and monitor renewal status.")
        if cipher and cipher[1] and cipher[1].upper().startswith(("RC4", "3DES", "DES", "NULL", "EXP")):
            _finding(out, "Potentially weak negotiated TLS cipher", "High", "TLS / Transport", "The TLS connection negotiated a cipher with a legacy or weak name.", str(cipher), "Disable legacy ciphers and prefer modern TLS 1.2/1.3 suites.", "Observed")
        return {"protocol": sock.version(), "cipher": cipher[0] if cipher else "Unknown", "certificate_expiry": expiry, "days_until_expiry": days_left}
    except Exception as exc:
        _finding(out, "TLS inspection unavailable", "Info", "TLS / Transport", "The scanner could not retrieve TLS metadata using a verified TLS connection.", str(exc), "Check certificate chain, hostname and TLS reachability.", "Informational")
        return None

def _csp_review(value, out):
    if not value: return
    low = value.lower()
    if "unsafe-inline" in low:
        _finding(out, "CSP allows unsafe-inline", "Medium", "Content Security Policy", "The Content-Security-Policy contains unsafe-inline, which can reduce script/style protections.", value[:400], "Prefer nonces or hashes and remove unsafe-inline where possible.", "Observed", "CWE-693")
    if "unsafe-eval" in low:
        _finding(out, "CSP allows unsafe-eval", "Medium", "Content Security Policy", "The policy permits eval-like script execution.", value[:400], "Remove unsafe-eval and refactor code that depends on eval.", "Observed", "CWE-693")
    if "default-src" not in low and "script-src" not in low:
        _finding(out, "CSP lacks common resource directives", "Low", "Content Security Policy", "A CSP exists but no default-src or script-src directive was observed.", value[:400], "Define a restrictive default-src and explicit resource directives.", "Heuristic")

def _osv_lookup(packages, out):
    """Optional public OSV matching for exact package/version fingerprints only."""
    matches = []; errors = []
    for ecosystem, name, version, source in packages[:8]:
        try:
            resp = requests.post("https://api.osv.dev/v1/query", json={"package":{"ecosystem":ecosystem,"name":name},"version":version}, timeout=3)
            if resp.status_code != 200: continue
            vulns = resp.json().get("vulns", [])
            for vuln in vulns[:8]:
                aliases = vuln.get("aliases", [])
                item = {"package":name,"version":version,"ecosystem":ecosystem,"id":vuln.get("id"),"aliases":aliases[:5],"summary":vuln.get("summary", "Known advisory matched by OSV"),"source":source}
                matches.append(item)
                _finding(out, f"Known dependency advisory: {vuln.get('id','OSV advisory')}", "High", "Dependency / CVE Intelligence",
                         f"OSV returned a vulnerability record matching the observed {ecosystem} package version. Validate applicability and patched-version ranges.",
                         f"{name}@{version}; {', '.join(aliases[:4])}", "Upgrade to a fixed version and review the advisory's affected ranges.", "External database match; applicability requires validation", "CWE-1104")
        except Exception as exc: errors.append(str(exc)[:120])
    return {"matches":matches,"checked":min(len(packages),15),"provider":"OSV.dev","status":"completed" if not errors else "partial/offline"}

def _nvd_lookup(packages, out):
    """Optional NVD keyword candidates. Results are candidates, not proof of affected version."""
    candidates=[]; errors=[]
    for ecosystem, name, version, source in packages[:4]:
        try:
            resp=requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                             params={"keywordSearch": f"{name} {version}", "resultsPerPage": 8}, timeout=6,
                             headers={"User-Agent": UA})
            if resp.status_code != 200:
                errors.append(f"NVD HTTP {resp.status_code}"); continue
            for row in resp.json().get("vulnerabilities", [])[:8]:
                cve=row.get("cve", {}); desc=next((x.get("value","") for x in cve.get("descriptions",[]) if x.get("lang")=="en"),"")
                metrics=cve.get("metrics",{}); score=None; severity="Unknown"
                for key in ("cvssMetricV31","cvssMetricV30","cvssMetricV2"):
                    if metrics.get(key):
                        cv=metrics[key][0].get("cvssData",{}); score=cv.get("baseScore"); severity=cv.get("baseSeverity",severity); break
                item={"id":cve.get("id"),"package":name,"version":version,"severity":severity,"score":score,"description":desc[:500],"source":source}
                candidates.append(item)
                _finding(out, f"NVD candidate match: {cve.get('id','CVE record')}", "Medium", "Dependency / CVE Intelligence",
                         "NVD keyword search returned a candidate for the observed package/version. Keyword matches can be false positives; verify CPE and affected-version ranges before treating as applicable.",
                         f"{name}@{version}; {cve.get('id','')}; CVSS={score}", "Verify the product, CPE and affected-version range in the NVD record, then upgrade to a confirmed fixed release.", "Candidate match; manual applicability validation required", "CWE-1104")
        except Exception as exc: errors.append(str(exc)[:120])
        time.sleep(0.7)
    return {"matches":candidates,"checked":min(len(packages),4),"provider":"NVD API 2.0","status":"completed" if not errors else "partial/offline","errors":errors[:3]}


def _safe_input_canaries(urls, root_host, findings):
    """Replace existing query values with inert markers; never inject executable payloads."""
    tested=0; reflected=0
    for original in urls[:5]:
        parsed=urlparse(original); pairs=parse_qsl(parsed.query, keep_blank_values=True)
        if not pairs: continue
        marker="NEXGUARD_CANARY_" + secrets.token_hex(5)
        changed=[(k, marker if i==0 else v) for i,(k,v) in enumerate(pairs)]
        probe=urlunsplit((parsed.scheme,parsed.netloc,parsed.path,urlencode(changed),""))
        try:
            response=_request(probe, expected_host=root_host, timeout=4); tested+=1
            if marker in response.text:
                reflected+=1
                _finding(findings,"Reflected input canary observed","Info","Input Handling / XSS Triage",
                         "An inert unique marker supplied in an existing query parameter appeared in the response. This is not proof of XSS; browser-context encoding and CSP must be reviewed.",
                         f"{parsed.path} parameter {pairs[0][0]} reflected a non-executable marker.",
                         "Apply context-aware output encoding and validate input. Confirm in an authorized browser-based DAST workflow before classifying as XSS.","Observed reflection only","CWE-79")
        except Exception: pass
    return {"tested_urls":tested,"reflections":reflected,"method":"inert marker only; no executable payloads"}



def _advanced_safe_audit(target, root_host, parameterized_urls, forms, discovered_urls, findings, options, response_headers=None):
    """Non-destructive triage for advanced classes; no exploit payloads or state-changing requests."""
    from urllib.parse import parse_qsl
    request_budget = max(0, min(5, int(options.get("request_budget", 0))))
    requests_sent = 0
    response_headers = response_headers or {}
    result = {
        "blind_sqli": {"status": "candidate_triage_only", "tested": False, "note": "Parameter and error-disclosure triage only; no timing or SQL payloads."},
        "stored_xss": {"status": "surface_triage_only", "tested": False, "note": "Input forms inventoried; no form submission or stored payload."},
        "ssrf": {"status": "sink_candidate_triage", "tested": False, "note": "URL-like parameter names identified; no internal requests or callbacks."},
        "xxe": {"status": "xml_surface_triage", "tested": False, "note": "XML/SOAP surface candidates identified; no external entity payloads."},
        "rce": {"status": "exposure_triage", "tested": False, "note": "Debug/admin/management route candidates only; no command execution."},
        "idor_bola": {"status": "requires_user_supplied_test_object", "tested": False, "note": "Read-only check runs only when an authorized low-privilege test cookie and known restricted object URL are supplied."},
        "privilege_escalation": {"status": "requires_user_supplied_admin_route", "tested": False, "note": "Read-only access check runs only when a low-privilege test cookie and known admin-only URL are supplied."},
        "authenticated_multi_role": {"status": "single_low_privilege_session_only", "tested": False, "note": "No credentials are stored; one temporary cookie can be used for a user-designated restricted GET route."},
        "brute_force": {"status": "safe_lockout_review_only", "tested": False, "note": "Login forms and rate-limit signals are inventoried; no password attempts are made."},
        "race_conditions": {"status": "state_change_surface_triage", "tested": False, "note": "State-changing forms are inventoried; no concurrent mutations are sent."},
        "request_smuggling": {"status": "proxy_surface_triage", "tested": False, "note": "Proxy and cache headers are observed; malformed HTTP framing is not sent."},
        "cache_poisoning": {"status": "benign_cache_variance_check", "tested": False, "note": "Only a harmless unique query parameter is used; no cache-poisoning payload is sent."},
    }

    urls = list(parameterized_urls)[:30]
    param_names = set()
    for u in urls:
        for key, _ in parse_qsl(urlparse(u).query, keep_blank_values=True):
            param_names.add(key.lower())
    ssrf_names = sorted(x for x in param_names if any(k in x for k in ("url", "uri", "path", "redirect", "callback", "webhook", "image", "fetch", "src", "host")))
    sql_names = sorted(x for x in param_names if any(k in x for k in ("id", "search", "query", "filter", "sort", "order", "name", "category")))
    if ssrf_names:
        result["ssrf"]["candidates"] = ssrf_names[:30]
        _finding(findings, "Potential server-side URL input parameters", "Info", "SSRF Triage",
                 "URL-like query parameter names were discovered. This is an attack-surface indicator only; no server-side request was triggered.",
                 ", ".join(ssrf_names[:20]), "Review server-side URL fetches. Enforce strict destination allowlists, resolve and re-check addresses, and block private/reserved ranges.", "Heuristic; not an SSRF confirmation", "CWE-918")
    if sql_names:
        result["blind_sqli"]["candidate_parameters"] = sql_names[:30]
        result["blind_sqli"]["candidate_urls"] = urls[:10]
    text_forms = [f for f in forms if f.get("method") == "POST" and not f.get("password")]
    result["stored_xss"]["candidate_forms"] = len(text_forms)
    result["stored_xss"]["note"] = "Text-capable POST forms inventoried; no data was submitted. Confirmation requires a disposable authorized test account and a safe test workflow."
    xml_candidates = sorted(u for u in discovered_urls if any(x in urlparse(u).path.lower() for x in (".xml", "soap", "xmlrpc")))[:20]
    result["xxe"]["candidates"] = xml_candidates
    if xml_candidates:
        _finding(findings, "XML/SOAP endpoint candidate discovered", "Info", "XXE Triage",
                 "A route name suggests an XML or SOAP surface. No XML body or external entity was submitted.",
                 ", ".join(xml_candidates[:5]), "If XML parsing is required, disable DTDs and external entity resolution and use hardened parser settings.", "Surface discovery only", "CWE-611")
    sensitive_routes = sorted(u for u in discovered_urls if re.search(r"/(admin|debug|console|actuator|manage|phpinfo|server-status)(/|$|\?)", urlparse(u).path.lower()))[:20]
    result["rce"]["candidates"] = sensitive_routes
    result["privilege_escalation"]["candidate_routes"] = sensitive_routes
    if sensitive_routes:
        _finding(findings, "Administrative or diagnostic route candidate", "Info", "Management Surface",
                 "A route name commonly associated with administration or diagnostics was discovered. Route naming alone is not evidence of exposure or RCE.",
                 ", ".join(sensitive_routes[:5]), "Restrict management endpoints with strong authentication, network controls and least privilege; disable unused diagnostic consoles.", "Heuristic", "CWE-489")
    id_params = sorted(x for x in param_names if x in ("id", "user_id", "account_id", "order_id", "invoice_id", "document_id", "customer_id"))
    id_paths = sorted(u for u in discovered_urls if re.search(r"/(users?|accounts?|orders?|invoices?|documents?)/[0-9a-f-]{3,}(?:/|$)", urlparse(u).path.lower()))[:20]
    result["idor_bola"]["candidates"] = {"parameter_names": id_params, "object_routes": id_paths}
    login_forms = [f for f in forms if f.get("password")]
    result["brute_force"]["login_forms"] = len(login_forms)
    rate_headers = {k: response_headers.get(k, "") for k in response_headers if k.lower().startswith(("ratelimit-", "x-ratelimit-")) or k.lower() == "retry-after"}
    result["brute_force"]["rate_limit_headers_observed"] = rate_headers
    result["brute_force"]["note"] = "Login form presence and visible rate-limit headers are inventoried. No login attempts are made; absence of these headers does not prove absence of server-side throttling."
    state_forms = [f for f in forms if f.get("method") in ("POST", "PUT", "DELETE", "PATCH")]
    result["race_conditions"]["state_changing_forms"] = len(state_forms)
    proxy_headers = {k: response_headers.get(k, "") for k in ("Via", "Server", "X-Cache", "CF-Cache-Status", "X-Served-By", "Transfer-Encoding") if response_headers.get(k)}
    result["request_smuggling"]["observed_proxy_headers"] = proxy_headers
    result["request_smuggling"]["note"] = "Proxy/transfer headers are inventoried only. This scan does not send ambiguous Content-Length/Transfer-Encoding requests; parser consistency requires a dedicated controlled lab test."

    # Optional user-supplied read-only authorization checks. Cookies are used in-memory only and never written to scan results.
    root_origin = urlparse(target)
    root_port = root_origin.port or (443 if root_origin.scheme == "https" else 80)
    def validate_same_origin(candidate):
        validate_target_url(candidate, root_host)
        cp = urlparse(candidate)
        candidate_port = cp.port or (443 if cp.scheme == "https" else 80)
        if cp.scheme != root_origin.scheme or candidate_port != root_port:
            raise ScanError("Optional authenticated checks must use the exact same scheme, host and port as the scan target.")

    low_cookie = (options.get("low_priv_cookie") or "").strip()[:4000]
    high_cookie = (options.get("high_priv_cookie") or "").strip()[:4000]
    access_url = (options.get("privileged_url") or "").strip()
    if low_cookie and access_url and options.get("access_test_authorized"):
        try:
            needed = 2 if high_cookie else 1
            if request_budget < needed:
                raise ScanError("Not enough remaining request budget for the selected role check.")
            validate_same_origin(access_url)
            low_response = _request(access_url, headers={"Cookie": low_cookie}, expected_host=root_host, timeout=4)
            requests_sent += 1; request_budget -= 1
            low_ok = 200 <= low_response.status_code < 300
            if high_cookie:
                high_response = _request(access_url, headers={"Cookie": high_cookie}, expected_host=root_host, timeout=4)
                requests_sent += 1; request_budget -= 1
                high_ok = 200 <= high_response.status_code < 300
                result["authenticated_multi_role"].update({"tested": True, "status": "two_role_comparison", "low_privilege_http": low_response.status_code, "high_privilege_http": high_response.status_code})
                if high_ok and low_ok:
                    status = "potential_access_control_issue"
                elif high_ok and not low_ok:
                    status = "expected_role_separation_observed"
                else:
                    status = "inconclusive_high_privilege_session_not_confirmed"
                result["privilege_escalation"].update({"tested": True, "status": status, "low_privilege_http": low_response.status_code, "high_privilege_http": high_response.status_code})
            else:
                result["privilege_escalation"].update({"tested": True, "status": "potential_access_control_issue" if low_ok else "no_access_observed", "http_status": low_response.status_code})
                result["authenticated_multi_role"].update({"tested": True, "status": "single_session_checked", "http_status": low_response.status_code})
            if low_ok and (not high_cookie or high_ok):
                _finding(findings, "Low-privilege session reached a user-designated restricted route", "High", "Authorization / Privilege Review",
                         "A read-only GET using the supplied low-privilege test cookie returned a 2xx response for a route the operator marked as restricted. Where supplied, the high-privilege session was also checked. Confirm that the response contains protected data and that the route is truly restricted.",
                         f"{urlparse(access_url).path} returned HTTP {low_response.status_code} for the low-privilege session", "Enforce server-side role and object authorization on every request; do not rely on hidden UI controls.", "User-configured access test; manual confirmation required", "CWE-862")
        except Exception as exc:
            result["privilege_escalation"].update({"tested": True, "status": "test_error", "note": str(exc)[:180]})

    idor_url = (options.get("idor_test_url") or "").strip()
    idor_cookie = (options.get("idor_test_cookie") or low_cookie).strip()[:4000]
    idor_owner_cookie = (options.get("idor_owner_cookie") or high_cookie).strip()[:4000]
    if idor_url and idor_cookie and options.get("idor_test_authorized"):
        try:
            needed = 2 if idor_owner_cookie else 1
            if request_budget < needed:
                raise ScanError("Not enough remaining request budget for the selected object check.")
            validate_same_origin(idor_url)
            response = _request(idor_url, headers={"Cookie": idor_cookie}, expected_host=root_host, timeout=4)
            requests_sent += 1; request_budget -= 1
            ok = 200 <= response.status_code < 300
            owner_ok = None
            if idor_owner_cookie:
                owner_response = _request(idor_url, headers={"Cookie": idor_owner_cookie}, expected_host=root_host, timeout=4)
                requests_sent += 1; request_budget -= 1
                owner_ok = 200 <= owner_response.status_code < 300
            potential = ok and (owner_ok is not False)
            result["idor_bola"].update({"tested": True, "status": "potential_object_access" if potential else "no_access_observed" if not ok else "owner_session_not_confirmed", "low_privilege_http": response.status_code, "owner_http": owner_response.status_code if idor_owner_cookie else None})
            if potential:
                _finding(findings, "Test session accessed a user-designated restricted object URL", "High", "Authorization / IDOR-BOLA Review",
                         "A read-only GET with the supplied test cookie returned 2xx for an object URL the operator marked as belonging to another test identity. Where supplied, the owner session was also checked. Confirm returned object identity and ownership before classifying as IDOR/BOLA.",
                         f"{urlparse(idor_url).path} returned HTTP {response.status_code} for the low-privilege session", "Authorize every object read against the authenticated principal and tenant; use opaque identifiers only as defense-in-depth.", "User-configured access test; manual confirmation required", "CWE-639")
        except Exception as exc:
            result["idor_bola"].update({"tested": True, "status": "test_error", "note": str(exc)[:180]})

    # Harmless cache variance observation: one GET with a unique, inert query parameter.
    if urls and request_budget > 0:
        try:
            base = urls[0]
            parsed = urlparse(base)
            marker = "nexguard_probe_" + secrets.token_hex(4)
            probe = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query + ("&" if parsed.query else "") + "nexguard_cache_probe=" + marker, ""))
            validate_same_origin(probe)
            response = _request(probe, expected_host=root_host, timeout=4)
            requests_sent += 1; request_budget -= 1
            cache_headers = {k: response.headers.get(k, "") for k in ("Cache-Control", "Age", "Vary", "X-Cache", "CF-Cache-Status", "Via")}
            result["cache_poisoning"].update({"tested": True, "status": "cache_headers_observed", "headers": cache_headers})
        except Exception as exc:
            result["cache_poisoning"].update({"tested": True, "status": "test_error", "note": str(exc)[:160]})
    result["requests_sent"] = requests_sent
    return result

def scan_site(target, options=None, progress_callback=None):
    options = options or {}
    def progress(value, stage):
        if callable(progress_callback):
            try: progress_callback(int(value), str(stage))
            except Exception: pass
    progress(3, "Validating target and preparing scan")
    target = normalize_target(target)
    tp = urlparse(target); root_host = tp.hostname.lower().rstrip(".")
    root_port = tp.port or (443 if tp.scheme == "https" else 80)
    findings=[]; queue=[target]; visited=set(); apis=set(); jsfiles=set(); forms=[]; parameters=set(); technologies=set(); packages=[]
    request_count=0; links_count=0; discovered_urls=set([target]); first_response=None; tls_info=None; robots_info="Not checked"; sitemap_count=0; parameterized_urls=set()
    started=time.time()
    while queue and len(visited)<MAX_PAGES and request_count<MAX_REQUESTS and time.time()-started<MAX_DURATION:
        url=urldefrag(queue.pop(0))[0]
        if url in visited: continue
        p=urlparse(url)
        if p.hostname.lower().rstrip(".")!=root_host or (p.port or (443 if p.scheme=="https" else 80))!=root_port: continue
        visited.add(url)
        progress(min(58, 8 + int(50 * len(visited) / MAX_PAGES)), f"Crawling page {len(visited)} of up to {MAX_PAGES}")
        try:
            r=_request(url, expected_host=root_host); request_count+=1
        except Exception as exc:
            if len(visited)==1: _finding(findings,"Target fetch failed","Info","Connectivity","The scanner could not retrieve the starting URL with safe request settings.",str(exc),"Check DNS, reachability, certificate chain and permitted port.","Informational")
            continue
        if first_response is None: first_response=r
        ctype=r.headers.get("Content-Type","").lower()
        if len(visited)==1:
            if p.scheme=="http": _finding(findings,"Cleartext HTTP URL","High","Transport Security","The submitted starting URL uses HTTP rather than HTTPS.",url,"Serve the application over HTTPS and redirect HTTP to HTTPS.","Observed","CWE-319")
            for header,(severity,fix) in HEADERS.items():
                if header.lower() not in {h.lower() for h in r.headers}:
                    _finding(findings,"Missing "+header,severity,"Security Headers",f"The initial response did not include {header}.",f"HTTP {r.status_code}",fix,"Observed","CWE-693")
            server=r.headers.get("Server")
            if server: _finding(findings,"Server banner disclosure","Low","Information Disclosure","A Server response header is present.",server,"Suppress unnecessary server and version details.","Observed","CWE-200")
            powered=r.headers.get("X-Powered-By")
            if powered: _finding(findings,"Technology banner disclosure","Low","Information Disclosure","X-Powered-By reveals implementation details.",powered,"Remove or minimize X-Powered-By.","Observed","CWE-200")
            _cookie_findings(findings,r)
            _csp_review(r.headers.get("Content-Security-Policy"),findings)
            if r.headers.get("X-Frame-Options","").lower() not in ("deny","sameorigin") and "frame-ancestors" not in r.headers.get("Content-Security-Policy","").lower():
                _finding(findings,"Clickjacking protection not evident","Medium","Browser Security","Neither a restrictive X-Frame-Options value nor CSP frame-ancestors was observed.",f"X-Frame-Options={r.headers.get('X-Frame-Options','(missing)')}","Set frame-ancestors in CSP or X-Frame-Options.","Observed","CWE-1021")
            if "application/json" in ctype:
                try:
                    data=r.json()
                    if isinstance(data,dict) and any(k.lower() in ("stack","traceback","exception","debug") for k in data):
                        _finding(findings,"Possible verbose API error details","Medium","Information Disclosure","JSON contains keys commonly associated with diagnostic output.",list(data.keys())[:20],"Return generic client errors and keep diagnostic traces in protected logs.","Heuristic","CWE-209")
                except Exception: pass
        acao=r.headers.get("Access-Control-Allow-Origin","")
        if acao=="*" and r.headers.get("Access-Control-Allow-Credentials","").lower()=="true":
            _finding(findings,"Potentially unsafe CORS combination","High","API / CORS","Wildcard origin and credential allowance were both observed.","ACAO=*; credentials=true","Use an explicit origin allowlist; never combine wildcard origin with credential allowance.","Observed","CWE-942")
        if any(x in p.path.lower() for x in ("account","profile","dashboard","admin")) and "public" in r.headers.get("Cache-Control","").lower():
            _finding(findings,"Potentially cacheable sensitive route","Medium","Caching","A route name suggests user-specific content but Cache-Control includes public.",f"{p.path}: {r.headers.get('Cache-Control')}","Review authenticated responses and use private/no-store for sensitive data.","Heuristic","CWE-524")
        if "text/html" not in ctype: continue
        body_sample=r.text[:900000]
        db_error_patterns=(r"SQL syntax.*MySQL",r"Warning: mysql_",r"PostgreSQL.*ERROR",r"ORA-\d{4,5}",r"SQLite/JDBCDriver",r"sqlite3\.OperationalError",r"Unclosed quotation mark after the character string")
        for pattern in db_error_patterns:
            if re.search(pattern, body_sample, re.I):
                _finding(findings,"Possible database error detail disclosure","Medium","Input Handling / SQL Error Disclosure",
                         "A database-specific error signature was visible in a response. This indicates error disclosure, not confirmed SQL injection.",
                         re.search(pattern, body_sample, re.I).group(0)[:180],
                         "Return generic client-facing errors and keep database diagnostics in protected server logs.","Heuristic","CWE-209")
                break
        soup=BeautifulSoup(body_sample,"html.parser")
        # Detect mixed content on HTTPS pages.
        if p.scheme=="https":
            for tag in soup.find_all(["script","img","iframe","link"]):
                attr="href" if tag.name=="link" else "src"; val=tag.get(attr,"")
                if val.startswith("http://"):
                    _finding(findings,"Mixed content reference","Medium","Transport Security","An HTTPS page references an HTTP resource.",val,"Load all active and passive resources over HTTPS or remove the insecure reference.","Observed","CWE-319")
        for form in soup.find_all("form"):
            method=(form.get("method") or "get").lower(); action=urljoin(url,form.get("action") or url)
            inputs=form.find_all(["input","textarea","select"]); names=[(x.get("name") or "").lower() for x in inputs]
            forms.append({"page":url,"method":method.upper(),"action":action,"fields":len(inputs),"password":any(x.get("type","").lower()=="password" for x in inputs)})
            if method=="post" and not any(any(t in n for t in ("csrf","token","nonce")) for n in names):
                _finding(findings,"No obvious CSRF token field","Medium","CSRF / Forms","A POST form has no field name that obviously resembles a CSRF token. Server middleware may still protect it.",f"{url} → {action}","Verify server-side CSRF protection with framework middleware or anti-CSRF tokens.","Heuristic","CWE-352")
            if any(x.get("type","").lower()=="password" for x in inputs) and method!="post":
                _finding(findings,"Password form does not use POST","High","Authentication","A password input appears in a form using GET or an unspecified method.",f"{url}; method={method}","Submit credentials using POST over HTTPS and never place secrets in query strings.","Observed","CWE-598")
            if any(x.get("type","").lower()=="file" for x in inputs):
                _finding(findings,"File upload form discovered","Info","File Upload","A file upload control was found; server-side validation cannot be confirmed passively.",url,"Validate content, size, extension and storage location server-side; store uploads outside executable web roots.","Informational")
        for script in soup.find_all("script",src=True):
            src=urljoin(url,script["src"]); sp=urlparse(src)
            if sp.hostname and sp.hostname.lower().rstrip(".")==root_host:
                jsfiles.add(src)
                if sp.path.endswith(".js") and not script.get("integrity"):
                    _finding(findings,"Script without Subresource Integrity","Info","Third-party / Script Integrity","A same-host script tag does not declare an integrity attribute; this is not inherently vulnerable for same-origin assets.",src,"Use SRI for immutable third-party scripts where supported; keep first-party deployment integrity controls.","Informational")
            elif sp.scheme in ("http","https") and not script.get("integrity"):
                _finding(findings,"External script without SRI","Low","Third-party / Script Integrity","A third-party script is loaded without an integrity attribute.",src,"Pin trusted third-party assets with Subresource Integrity and crossorigin where practical.","Observed","CWE-353")
        for a in soup.find_all("a",href=True):
            nxt=urldefrag(urljoin(url,a["href"]))[0]; np=urlparse(nxt)
            if np.hostname and np.hostname.lower().rstrip(".")==root_host and np.scheme in ("http","https"):
                if np.query:
                    parameterized_urls.add(nxt)
                    for key in parse_qs(np.query): parameters.add(key[:100])
                if np.path.lower().endswith((".js",".mjs")): jsfiles.add(nxt)
                if any(k in np.path.lower() for k in ("/api/","/graphql","/swagger","/openapi")): apis.add(nxt)
                discovered_urls.add(nxt)
                if nxt not in visited and len(queue)<MAX_PAGES*5 and not re.search(r"\.(png|jpg|jpeg|gif|svg|pdf|zip|mp4|css|woff2?)(\?|$)",np.path,re.I):
                    queue.append(nxt); links_count+=1
        for tag in soup.find_all(["script","link"]):
            src=tag.get("src") or tag.get("href") or ""
            m=re.search(r"(jquery|react|vue|angular|next|nuxt|bootstrap)[/@_-]?([0-9]+(?:\.[0-9]+){1,2})?",src,re.I)
            if m: technologies.add(m.group(0)[:100])
        # Recognize package names/versions only when explicit versioned CDN URLs are present.
        for src in [x.get("src","") for x in soup.find_all("script",src=True)] + [x.get("href","") for x in soup.find_all("link",href=True)]:
            m=re.search(r"(?:/npm/|/)(jquery|bootstrap|lodash|axios|react|vue|angular)(?:@|/)(\d+\.\d+(?:\.\d+)?)",src,re.I)
            if m:
                name=m.group(1).lower(); ver=m.group(2)
                eco="npm"; packages.append((eco,name,ver,src))
    progress(62, "Checking standard discovery endpoints")
    # Safe conventional discovery endpoints, same host only, exact bounded list.
    for path in ("/robots.txt","/sitemap.xml","/openapi.json","/swagger.json","/api-docs","/graphql","/.well-known/security.txt"):
        if request_count>=MAX_REQUESTS or time.time()-started>=MAX_DURATION: break
        u=urljoin(target+"/",path.lstrip("/"))
        try:
            rr=_request(u,expected_host=root_host); request_count+=1
            if rr.status_code==200:
                if path=="/robots.txt":
                    robots_info="Available"; _finding(findings,"Robots.txt discovered","Info","Surface Discovery","A robots.txt file is publicly available; disallowed paths are not automatically vulnerabilities.",rr.text[:350],"Review entries to ensure they do not disclose sensitive route names.","Informational")
                elif path=="/sitemap.xml":
                    sitemap_count=len(BeautifulSoup(rr.text[:500000],"xml").find_all("loc")); _finding(findings,"Sitemap discovered","Info","Surface Discovery","A sitemap is publicly accessible.",f"{sitemap_count} URL entries detected","Ensure the sitemap contains only intended public URLs.","Informational")
                elif path in ("/openapi.json","/swagger.json","/api-docs","/graphql"):
                    _finding(findings,"Public API discovery endpoint","Info","API Discovery","A conventional API documentation or GraphQL path returned HTTP 200; exposure may be intentional.",f"{path} returned HTTP 200","Confirm the endpoint is intended to be public and does not reveal internal schemas or sensitive data.","Observed")
                elif path=="/.well-known/security.txt":
                    _finding(findings,"security.txt discovered","Info","Security Contact","A security contact policy file is available.",rr.text[:350],"Keep contact and disclosure instructions current.","Informational")
        except Exception: pass
    # OPTIONS is a non-destructive capability observation.
    if request_count<MAX_REQUESTS:
        try:
            opt=_request(target,method="OPTIONS",expected_host=root_host); request_count+=1
            allow=opt.headers.get("Allow") or opt.headers.get("Access-Control-Allow-Methods")
            if allow: _finding(findings,"HTTP methods advertised","Info","HTTP Methods","The server advertised allowed methods in an OPTIONS response.",allow,"Disable methods not required by the application; verify write methods require authorization.","Informational")
        except Exception: pass
    progress(72, "Inspecting TLS and transport security")
    if tp.scheme=="https": tls_info=_tls_audit(root_host,root_port,findings)
    # Optional CVE intelligence: only exact version fingerprints from public asset URLs; no source-code scraping.
    osv={"matches":[],"checked":0,"provider":"OSV.dev","status":"disabled"}
    nvd={"matches":[],"checked":0,"provider":"NVD API 2.0","status":"disabled"}
    if options.get("osv_enabled") and packages:
        osv=_osv_lookup(packages,findings)
        nvd=_nvd_lookup(packages,findings)
    canary=_safe_input_canaries(sorted(parameterized_urls)[:max(0, min(5, MAX_REQUESTS-request_count))],root_host,findings) if options.get("canary_enabled") and request_count<MAX_REQUESTS and time.time()-started<MAX_DURATION else {"tested_urls":0,"reflections":0,"method":"not requested or request budget exhausted"}
    request_count += canary.get("tested_urls",0)
    progress(80, "Running selected intelligence and optional tools")
    integrations={"status":"not_requested"}
    if any(options.get(k) for k in ("nmap_enabled","nuclei_enabled","zap_enabled")):
        from integrations import run_integrations
        integrations=run_integrations(target,options)
        for item in integrations.get("nuclei",{}).get("findings",[]):
            _finding(findings,"Nuclei: "+item.get("name","Template match"),item.get("severity","Info"),"External Tool / Nuclei",
                     "A configured safe Nuclei template reported a match. Review the template and response evidence before treating it as a vulnerability.",
                     item.get("matched_at",""),"Review the template details and remediate the identified misconfiguration.","Tool-reported; validate manually")
        for item in integrations.get("zap",{}).get("alerts",[]):
            sev=item.get("risk","Informational").split()[0].title()
            if sev not in ("High","Medium","Low","Informational","Critical"): sev="Info"
            _finding(findings,"OWASP ZAP: "+item.get("name","Baseline alert"),"Info" if sev=="Informational" else sev,"External Tool / OWASP ZAP",
                     item.get("description","ZAP baseline passive alert"),item.get("url",""),"Review the ZAP alert and apply the recommended remediation.","Tool-reported; validate manually")
    progress(92, "Reviewing advanced security observations")
    advanced_options = dict(options)
    advanced_options["request_budget"] = max(0, MAX_REQUESTS - request_count)
    advanced_audit = _advanced_safe_audit(target, root_host, parameterized_urls, forms, discovered_urls, findings, advanced_options, first_response.headers if first_response is not None else {})
    request_count += advanced_audit.get("requests_sent", 0)
    if not findings: _finding(findings,"No obvious passive issues detected","Info","Summary","The selected bounded checks did not identify obvious issues. This does not prove the application is secure.",f"Inspected {len(visited)} pages.","Perform authenticated testing, code review and specialized security testing.","Informational")
    weights={"Critical":10,"High":8,"Medium":5,"Low":2,"Info":0}
    score=max(0,min(100,100-sum(weights.get(x["severity"],0) for x in findings)*2))
    grade="A" if score>=90 else "B" if score>=80 else "C" if score>=65 else "D" if score>=45 else "F"
    progress(98, "Preparing findings and report")
    return {"engine":"NEXGUARD Security 1.0 Security Assessment Suite","findings":findings,"pages":len(visited),"requests":request_count,"forms":len(forms),"form_inventory":forms[:100],"links":links_count,
            "api_candidates":sorted(apis)[:60],"js_files":sorted(jsfiles)[:60],"technologies":sorted(technologies)[:40],"parameter_names":sorted(parameters)[:100],
            "tls":tls_info,"robots":robots_info,"sitemap_entries":sitemap_count,"dependency_intelligence":osv,"nvd_intelligence":nvd,"input_canary":canary,"integrations":integrations,
            "advanced_audit": advanced_audit,
            "coverage": {"active_sqli":"error_disclosure_triage_only_no_injection_payloads","active_xss":"inert_reflection_canary_only_no_browser_execution","blind_sqli":"parameter_candidate_triage_only_no_timing_payloads","stored_xss":"form_inventory_only_no_submission","ssrf":"URL_parameter_candidate_triage_only_no_callback_or_internal_request","xxe":"XML_surface_discovery_only_no_entity_payload","rce":"management_route_triage_only_no_command_execution","idor_bola":"optional_operator_designated_read_only_object_access_check; requires test cookie and known restricted object URL","privilege_escalation":"optional_operator_designated_read_only_restricted_route_check; requires test cookie","authenticated_multi_role":"optional low/high test-cookie comparison on one operator-designated GET route; not a full authenticated crawler","brute_force":"login_surface_and_rate_limit_review_only_no_password_attempts","port_scanning":"optional_nmap_top_20_tcp_or_full_tcp_if_explicitly_enabled","nvd_cve":"OSV exact-version + NVD keyword candidates; not full CPE/SBOM correlation","race_conditions":"state-changing form inventory only; no concurrent mutations","request_smuggling":"proxy/header surface triage only; no malformed framing","cache_poisoning":"benign unique-query cache-header observation only"},
            "score":score,"grade":grade,"finished":datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),"duration_seconds":round(time.time()-started,2),
            "scope":"Bounded passive and non-destructive checks plus optional OWASP ZAP baseline, safe-tag Nuclei and Nmap discovery. Advanced modules provide safe surface triage and optional operator-designated read-only authorization checks; no exploit payloads, credential attacks or destructive tests.",
            "limits":{"max_pages":MAX_PAGES,"max_requests":MAX_REQUESTS,"max_duration_seconds":MAX_DURATION,"max_response_bytes":MAX_RESPONSE_BYTES,"same_host_only":True,"redirects_followed":False}}
