"""Optional, bounded integrations for authorized NEXGUARD assessments.

External tools are never downloaded or installed automatically. Only narrowly
scoped, non-destructive profiles are invoked. High-impact exploit templates,
credential attacks and exploit validation are deliberately excluded.
"""
from __future__ import annotations
import json, os, shutil, socket, subprocess, xml.etree.ElementTree as ET
from urllib.parse import urlparse


def tool_status():
    return {
        "nmap": {"available": bool(shutil.which("nmap")), "mode": "Top-20 TCP by default; optional full TCP range with explicit network authorization"},
        "nuclei": {"available": bool(shutil.which("nuclei")), "mode": "Safe misconfiguration/header/TLS/technology tags only"},
        "zap": {"available": bool(shutil.which("zap-baseline.py")), "mode": "OWASP ZAP baseline passive scan"},
    }


def _run(cmd, timeout=75):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           check=False, env={**os.environ, "NO_COLOR": "1"})
        return p.returncode, (p.stdout or "")[-150000:], (p.stderr or "")[-12000:]
    except subprocess.TimeoutExpired:
        return 124, "", "Tool execution reached the configured timeout."
    except Exception as exc:
        return 127, "", str(exc)[:1000]


def run_nmap(host: str, resolved_ip: str, full_scan: bool = False):
    binary = shutil.which("nmap")
    if not binary:
        return {"status": "not_installed", "summary": "Nmap is not installed on this host.", "ports": []}
    # Only the submitted hostname is passed; no user-controlled flags or port ranges.
    port_args = ["-p-"] if full_scan else ["--top-ports", "20"]
    timeout = 210 if full_scan else 75
    host_timeout = "180s" if full_scan else "60s"
    timing = "-T2" if full_scan else "-T2"
    code, stdout, stderr = _run([binary, "-sT", "-sV", "--version-light", *port_args,
                                 timing, "-Pn", "-n", "--host-timeout", host_timeout, "-oX", "-", resolved_ip], timeout)
    ports = []
    try:
        root = ET.fromstring(stdout)
        for port in root.findall(".//port"):
            state = port.find("state"); service = port.find("service")
            ports.append({"port": port.get("portid"), "protocol": port.get("protocol"),
                           "state": state.get("state") if state is not None else "unknown",
                           "service": service.get("name") if service is not None else "unknown",
                           "product": service.get("product") if service is not None else "",
                           "version": service.get("version") if service is not None else ""})
    except Exception:
        pass
    return {"status": "completed" if code in (0, 1) and stdout else ("timeout" if code == 124 else "error"),
            "summary": f"Nmap {'full TCP 1-65535' if full_scan else 'top-20 TCP'} connect/service scan against validated address {resolved_ip}; exit code {code}.",
            "ports": ports[:40], "diagnostic": stderr[-1000:]}


def run_nuclei(target: str):
    binary = shutil.which("nuclei")
    if not binary:
        return {"status": "not_installed", "summary": "Nuclei is not installed on this host.", "findings": []}
    cmd = [binary, "-u", target, "-tags", "misconfig,headers,ssl,tech", "-severity", "info,low,medium,high",
           "-jsonl", "-silent", "-no-interactsh", "-disable-redirects", "-rl", "2", "-c", "2", "-timeout", "5",
           "-retries", "0", "-disable-update-check"]
    code, stdout, stderr = _run(cmd, 75)
    results = []
    for line in stdout.splitlines()[:250]:
        try:
            item = json.loads(line)
            info = item.get("info") or {}
            results.append({"name": info.get("name") or item.get("template-id", "Nuclei match"),
                            "severity": info.get("severity", "info").title(),
                            "matched_at": item.get("matched-at", ""),
                            "template_id": item.get("template-id", ""),
                            "type": item.get("type", "")})
        except Exception:
            continue
    return {"status": "completed" if code == 0 else ("timeout" if code == 124 else "partial"),
            "summary": "Nuclei ran only the configured safe misconfiguration, header, TLS and technology tags.",
            "findings": results, "diagnostic": stderr[-1000:]}


def run_zap_baseline(target: str):
    binary = shutil.which("zap-baseline.py")
    if not binary:
        return {"status": "not_installed", "summary": "OWASP ZAP baseline script is not installed on this host.", "alerts": []}
    import tempfile
    report_path = None
    try:
        with tempfile.TemporaryDirectory(prefix="nexguard-zap-") as tmp:
            report_path = os.path.join(tmp, "zap-report.json")
            cmd = [binary, "-t", target, "-m", "2", "-I", "-J", report_path]
            code, stdout, stderr = _run(cmd, 150)
            alerts = []
            if os.path.isfile(report_path):
                try:
                    with open(report_path, "r", encoding="utf-8") as f: data = json.load(f)
                    for site in data.get("site", [])[:10]:
                        for alert in site.get("alerts", [])[:150]:
                            alerts.append({"name": alert.get("name", "ZAP alert"),
                                           "risk": alert.get("riskdesc", "Informational"),
                                           "confidence": alert.get("confidence", ""),
                                           "url": alert.get("instances", [{}])[0].get("uri", "") if alert.get("instances") else "",
                                           "description": alert.get("desc", "")[:500]})
                except Exception:
                    pass
            return {"status": "completed" if code in (0, 1, 2) and (stdout or os.path.exists(report_path)) else ("timeout" if code == 124 else "partial"),
                    "summary": "OWASP ZAP baseline (spider plus passive rules); no active attack scan requested.",
                    "alerts": alerts[:250], "diagnostic": stderr[-1000:]}
    except Exception as exc:
        return {"status": "error", "summary": str(exc)[:500], "alerts": []}


def run_integrations(target: str, options: dict | None = None):
    options = options or {}
    from scanner import validate_target_url, _public_addresses
    parsed = urlparse(target); host = parsed.hostname
    validate_target_url(target)
    out = {"tool_status": tool_status(), "nmap": {"status": "not_requested", "ports": []},
           "nuclei": {"status": "not_requested", "findings": []},
           "zap": {"status": "not_requested", "alerts": []}}
    if options.get("nmap_enabled"):
        try:
            validate_target_url(target)
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            ip = sorted(str(x) for x in _public_addresses(host, port))[0]
            out["nmap"] = run_nmap(host, ip, full_scan=bool(options.get("nmap_full_enabled")))
        except Exception as exc:
            out["nmap"] = {"status": "blocked", "summary": str(exc)[:300], "ports": []}
    if options.get("nuclei_enabled"):
        out["nuclei"] = run_nuclei(target)
    if options.get("zap_enabled"):
        out["zap"] = run_zap_baseline(target)
    return out
