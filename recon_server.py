import asyncio
import ipaddress
import json
import shutil
import socket
from datetime import datetime, timezone
from pathlib import Path

from mcp.server.fastmcp import FastMCP

BASE = Path(__file__).parent
SCOPE_FILE = BASE / "scope.json"
AUDIT_FILE = BASE / "audit.jsonl"
MAX_OUTPUT = 20_000
TIMEOUT_S = 600

mcp = FastMCP("recon")

NMAP_PROFILES = {
    "quick":    ["-T4", "-F"],
    "service":  ["-T4", "-sV", "--top-ports", "1000"],
    "full_tcp": ["-T4", "-p-"],
    "scripts":  ["-T4", "-sV", "-sC"],
}

HTTPX_BIN = "httpx-toolkit"
HTTPX_PORTS = "80,443,3000,5000,8000,8008,8080,8081,8180,8443,8888,9000,9090"

# Each profile maps to the nuclei severities it runs.
NUCLEI_PROFILES = {
    "critical": "critical",
    "high":     "high,critical",
    "medium":   "medium,high,critical",
    "all":      "info,low,medium,high,critical,unknown",
}

# The scope gate only sees the target, so anything that would make nuclei contact other
# hosts, guess passwords or disrupt the target has to be switched off here.
NUCLEI_SAFETY_ARGS = [
    "-no-interactsh",          # no callbacks through a public out-of-band server
    "-disable-redirects",      # a redirect could lead out of scope
    "-disable-update-check",
    "-exclude-type", "dns,whois,headless,code,file",
    "-exclude-tags", ",".join([
        "dos", "fuzz", "fuzzing", "intrusive",
        "default-login", "bruteforce", "brute-force", "authenticated",  # credential guessing
        "token", "token-spray", "osint", "proxy",                       # contact third parties
    ]),
    # These contact third parties too, but carry none of the tags above.
    "-exclude-id", "intercom-identity-misconfiguration,azure-domain-tenant,google-gemini-key-exposure",
]


def load_scope() -> tuple[list[ipaddress._BaseNetwork], set[str]]:
    data = json.loads(SCOPE_FILE.read_text())
    nets = [ipaddress.ip_network(c, strict=False) for c in data.get("cidrs", [])]
    hosts = {h.lower() for h in data.get("hosts", [])}
    return nets, hosts


def check_scope(target: str) -> tuple[bool, str]:
    nets, hosts = load_scope()
    target = target.strip().lower()

    if not target or target.startswith("-") or any(c in target for c in " /;|&$`"):
        return False, "target must be a single hostname or IP"

    try:
        ip = ipaddress.ip_address(target)
        ips = [ip]
    except ValueError:
        if target not in hosts:
            return False, f"hostname {target!r} is not listed in scope.json"
        try:
            ips = {ipaddress.ip_address(ai[4][0]) for ai in socket.getaddrinfo(target, None)}
        except socket.gaierror:
            return False, f"could not resolve {target!r}"

    for ip in ips:
        if not any(ip in n for n in nets):
            return False, f"{ip} is outside the allowed CIDRs"
    return True, "in scope"


def audit(tool: str, args: dict, allowed: bool, reason: str) -> None:
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "tool": tool, "args": args, "allowed": allowed, "reason": reason,
    }
    with AUDIT_FILE.open("a") as f:
        f.write(json.dumps(entry) + "\n")


async def run(cmd: list[str]) -> str:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )
    chunks: list[bytes] = []

    async def collect() -> None:
        while chunk := await proc.stdout.read(65536):
            chunks.append(chunk)
        await proc.wait()

    timed_out = False
    try:
        await asyncio.wait_for(collect(), timeout=TIMEOUT_S)
    except asyncio.TimeoutError:
        timed_out = True
    finally:
        # Also reached if the client cancels the call: never leave a scan running.
        if proc.returncode is None:
            proc.kill()
            await proc.wait()

    text = b"".join(chunks).decode(errors="replace")
    if len(text) > MAX_OUTPUT:
        text = text[:MAX_OUTPUT] + f"\n[truncated, {len(text) - MAX_OUTPUT} chars omitted]"
    if timed_out:
        text += f"\n[timed out after {TIMEOUT_S}s, output may be incomplete]"
    elif proc.returncode:
        text += f"\n[{cmd[0]} exited with code {proc.returncode}]"
    return text


@mcp.tool()
def list_scope() -> str:
    """Show which CIDRs and hostnames are authorized for testing. Call this before scanning."""
    return SCOPE_FILE.read_text()


@mcp.tool()
async def nmap_scan(target: str, profile: str = "quick") -> str:
    """Run an nmap scan against ONE in-scope host.

    profile: one of 'quick' (top 100 ports), 'service' (version detection, top 1000),
             'full_tcp' (all 65535 TCP ports, slow), 'scripts' (default NSE scripts).
    Start with 'quick', then go deeper only on hosts that look interesting.
    """
    args = {"target": target, "profile": profile}
    if profile not in NMAP_PROFILES:
        audit("nmap_scan", args, False, "bad profile")
        return f"Unknown profile. Choose from: {list(NMAP_PROFILES)}"

    ok, reason = check_scope(target)
    audit("nmap_scan", args, ok, reason)
    if not ok:
        return f"BLOCKED: {reason}. Only targets in scope.json may be scanned."

    if not shutil.which("nmap"):
        return "nmap is not installed on this machine."
    return await run(["nmap", *NMAP_PROFILES[profile], target])


@mcp.tool()
async def httpx_probe(target: str) -> str:
    """Probe ONE in-scope host for web services on common HTTP(S) ports.

    target: a bare hostname or IP, not a URL.
    Reports the URL, status code, page title, server header, redirect location and
    detected technologies for each web service found. Redirects are not followed.
    Run this before web tools like ffuf or nuclei to see what is actually serving pages.
    """
    args = {"target": target}
    ok, reason = check_scope(target)
    audit("httpx_probe", args, ok, reason)
    if not ok:
        return f"BLOCKED: {reason}. Only targets in scope.json may be probed."

    if not shutil.which(HTTPX_BIN):
        return f"{HTTPX_BIN} is not installed. Try: sudo apt install httpx-toolkit"
    out = await run([
        HTTPX_BIN, "-u", target.strip(), "-ports", HTTPX_PORTS,
        "-status-code", "-title", "-web-server", "-tech-detect", "-location",
        "-silent", "-no-color", "-disable-update-check",
    ])
    return out if out.strip() else f"No web services found on ports {HTTPX_PORTS}."


@mcp.tool()
async def nuclei_scan(target: str, profile: str = "high") -> str:
    """Check ONE in-scope host for known vulnerabilities and misconfigurations with nuclei.

    target: a bare hostname or IP, not a URL. Common web ports are checked automatically.
    profile: the severities to check, one of 'critical', 'high' (high and critical),
             'medium' (medium and up), 'all' (every severity, including informational).
    This sends real vulnerability checks and takes several minutes, so run nmap_scan and
    httpx_probe first. Broader profiles take longer. Findings are leads to verify by hand,
    not proof, and an empty result does not mean the host is secure.
    """
    args = {"target": target, "profile": profile}
    if profile not in NUCLEI_PROFILES:
        audit("nuclei_scan", args, False, "bad profile")
        return f"Unknown profile. Choose from: {list(NUCLEI_PROFILES)}"

    ok, reason = check_scope(target)
    audit("nuclei_scan", args, ok, reason)
    if not ok:
        return f"BLOCKED: {reason}. Only targets in scope.json may be scanned."

    if not shutil.which("nuclei"):
        return "nuclei is not installed. Try: sudo apt install nuclei && nuclei -update-templates"

    # Given a bare host, nuclei only looks for web services on 80 and 443, so list the others too.
    host = target.strip()
    url_host = f"[{host}]" if ":" in host else host
    inputs = [host] + [f"{url_host}:{port}" for port in HTTPX_PORTS.split(",")]
    out = await run([
        "nuclei", "-target", ",".join(inputs), "-severity", NUCLEI_PROFILES[profile],
        *NUCLEI_SAFETY_ARGS, "-silent", "-no-color", "-omit-raw",
    ])
    if "no templates provided" in out:
        return "nuclei has no templates to run. Install them with: nuclei -update-templates"
    return out if out.strip() else f"nuclei finished with no findings (profile: {profile})."


if __name__ == "__main__":
    mcp.run()
