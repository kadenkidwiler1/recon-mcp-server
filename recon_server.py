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
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=TIMEOUT_S)
    except asyncio.TimeoutError:
        proc.kill()
        return f"[timed out after {TIMEOUT_S}s]"
    text = out.decode(errors="replace")
    if len(text) > MAX_OUTPUT:
        text = text[:MAX_OUTPUT] + f"\n[truncated, {len(text) - MAX_OUTPUT} chars omitted]"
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


if __name__ == "__main__":
    mcp.run()
