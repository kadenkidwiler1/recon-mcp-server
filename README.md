# Recon MCP Server

A scoped reconnaissance server built on the [Model Context Protocol (MCP)](https://modelcontextprotocol.io). It gives an AI client such as Claude Desktop or Claude Code a small set of network reconnaissance and vulnerability scanning tools for authorized lab and training environments.

The safety controls are enforced in the server code. They do not rely on the model's judgment.

> [!WARNING]
> **This project is for training and education only.** Use it only on systems you own or have explicit written permission to test. See [Legal & Safety Disclaimer](#legal--safety-disclaimer).

---

## Table of Contents

- [Features](#features)
- [Safety Controls](#safety-controls)
- [Available Tools](#available-tools)
- [Requirements](#requirements)
- [Installation](#installation)
- [Configuration](#configuration)
  - [Defining Scope](#defining-scope)
  - [Connecting to Claude Code](#connecting-to-claude-code)
  - [Connecting to Claude Desktop](#connecting-to-claude-desktop)
  - [Tunable Settings](#tunable-settings)
- [Usage](#usage)
- [Audit Log](#audit-log)
- [Project Structure](#project-structure)
- [Extending the Server](#extending-the-server)
- [Troubleshooting](#troubleshooting)
- [Legal & Safety Disclaimer](#legal--safety-disclaimer)

---

## Features

- Exposes `nmap`, ProjectDiscovery `httpx` and ProjectDiscovery `nuclei` to MCP-compatible AI clients.
- Allows scans only against targets listed in a scope file.
- Offers fixed scan profiles; the model can never pass its own command-line flags.
- Runs commands without a shell, so target strings cannot inject commands.
- Writes every tool call, allowed or blocked, to an append-only audit log.
- Truncates output and enforces timeouts to keep the model's context small.

## Safety Controls

| Control | Description |
| --- | --- |
| **Scope gate** | Every target must be a single hostname or IP. A hostname must be listed in `scope.json`, and every IP it resolves to must fall inside an allowed CIDR. |
| **Fixed profiles** | The model picks a profile name (for example `quick`). The server maps that name to a predefined set of arguments. |
| **No shell** | Commands run through `asyncio.create_subprocess_exec` with an argument list. Characters such as `;`, `|`, `&`, `$` and backticks are rejected outright. |
| **Audit trail** | Each call is appended to `audit.jsonl` with a UTC timestamp, its arguments, the decision and the reason. |
| **Resource limits** | Each command times out after 600 seconds, and output returned to the model is capped at 20,000 characters. Output collected before a timeout is still returned. |
| **Restricted nuclei checks** | Template categories that guess credentials, disrupt the target or contact third-party hosts are excluded. See [nuclei Profiles](#nuclei-profiles). |

## Available Tools

| Tool | Arguments | Description |
| --- | --- | --- |
| `list_scope` | none | Returns the contents of `scope.json` so the model knows what it is authorized to test. |
| `nmap_scan` | `target`, `profile` (default `quick`) | Runs an nmap scan against one in-scope host. |
| `httpx_probe` | `target` | Probes one in-scope host for web services on common HTTP(S) ports. |
| `nuclei_scan` | `target`, `profile` (default `high`) | Checks one in-scope host for known vulnerabilities and misconfigurations. |

### nmap Profiles

| Profile | nmap Arguments | Purpose |
| --- | --- | --- |
| `quick` | `-T4 -F` | Top 100 ports |
| `service` | `-T4 -sV --top-ports 1000` | Version detection on the top 1,000 ports |
| `full_tcp` | `-T4 -p-` | All 65,535 TCP ports (slow) |
| `scripts` | `-T4 -sV -sC` | Default NSE scripts with version detection |

### httpx Probe

`httpx_probe` checks ports `80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8180, 8443, 8888, 9000, 9090`. For each web service it reports the URL, status code, page title, server header, redirect location and detected technologies. It does not follow redirects.

### nuclei Profiles

| Profile | Severities Checked |
| --- | --- |
| `critical` | Critical |
| `high` | High and critical |
| `medium` | Medium, high and critical |
| `all` | Every severity, including informational and unknown |

`nuclei_scan` takes a bare hostname or IP, not a URL. It checks the web ports listed under [httpx Probe](#httpx-probe) as well as the non-web services that nuclei has templates for, such as FTP and SMB. Against a Metasploitable 2 VM, `high` took about 3 minutes and `all` about 8. A scan that reaches the 10-minute limit returns the findings collected so far.

> [!WARNING]
> nuclei is more active than the other tools. Some templates confirm a vulnerability by sending a real exploit probe to the target. Run it only against systems you are authorized to test for vulnerabilities, not just to scan.

The scope gate checks the target, but nuclei templates can contain their own requests. The server therefore always runs nuclei with these restrictions:

| Restriction | Reason |
| --- | --- |
| No `dos`, `fuzz` or `intrusive` templates | They can disrupt or change the target. |
| No `default-login`, `bruteforce` or `authenticated` templates | They try to log in with guessed or default credentials. |
| No `token`, `token-spray`, `osint` or `proxy` templates | They contact third-party hosts. Some send any secret they find to the service that issued it. |
| No DNS, WHOIS, headless, code or file templates | They query outside services or run on the scanning machine. |
| No out-of-band callbacks (Interactsh) | Callbacks go through a public server outside the scope. |
| No redirects | A redirect could lead to an out-of-scope host. |

These restrictions mostly rely on the tags template authors assign, so they reduce the risk but are not a guarantee. For strict isolation, run the server on a network that cannot reach out-of-scope hosts. The restrictions also mean the scan misses some issues, such as default passwords.

Findings are leads to verify by hand. An empty result does not mean the host is secure.

## Requirements

- Python 3.10 or later (developed on Python 3.13)
- [nmap](https://nmap.org/)
- [ProjectDiscovery httpx](https://github.com/projectdiscovery/httpx), installed as `httpx-toolkit` on Kali Linux
- [ProjectDiscovery nuclei](https://github.com/projectdiscovery/nuclei) v3 and its templates
- An MCP-compatible client, such as [Claude Code](https://claude.com/claude-code) or Claude Desktop



## Installation

1. **Clone the repository**

   ```bash
   git clone https://github.com/<your-username>/recon-mcp-server.git
   cd recon-mcp-server
   ```

2. **Install the system tools**

   Debian, Ubuntu or Kali:

   ```bash
   sudo apt update
   sudo apt install nmap httpx-toolkit nuclei
   ```

   The `httpx-toolkit` and `nuclei` packages come from Kali. On other distributions, install them from the ProjectDiscovery releases.

   macOS (Homebrew):

   ```bash
   brew install nmap httpx nuclei
   ```

   On macOS the binary is named `httpx`, so change `HTTPX_BIN` in `recon_server.py` to `"httpx"`.

   Then download the nuclei templates. Run this as the same user that runs the MCP client, and repeat it whenever you want newer checks:

   ```bash
   nuclei -update-templates
   ```

3. **Create a virtual environment and install the Python dependencies**

   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```

## Configuration

### Defining Scope

The server reads its authorized targets from `scope.json` in the project directory. The file is excluded from version control, so create it from the provided example:

```bash
cp scope.example.json scope.json
```

Then edit it to match your lab:

```json
{
  "cidrs": ["192.168.56.0/24"],
  "hosts": ["target.lab"]
}
```

| Key | Type | Description |
| --- | --- | --- |
| `cidrs` | array of strings | Networks that may be scanned. Use `/32` to allow a single IPv4 host. |
| `hosts` | array of strings | Hostnames that may be scanned. Every address a hostname resolves to must also fall inside one of the `cidrs`. |

The server reloads `scope.json` on every call, so changes take effect without a restart.

> [!IMPORTANT]
> Keep the scope as narrow as possible. Host-only or internal virtual networks (for example a VirtualBox host-only adapter on `192.168.56.0/24`) are recommended for lab work.

### Connecting to Claude Code

Register the server with the Python interpreter from your virtual environment. Use absolute paths:

```bash
claude mcp add recon -- /absolute/path/to/recon-mcp-server/venv/bin/python /absolute/path/to/recon-mcp-server/recon_server.py
```

Check that it is connected:

```bash
claude mcp list
```

### Connecting to Claude Desktop

Add the server to `claude_desktop_config.json`:

- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "recon": {
      "command": "/absolute/path/to/recon-mcp-server/venv/bin/python",
      "args": ["/absolute/path/to/recon-mcp-server/recon_server.py"]
    }
  }
}
```

Restart Claude Desktop after saving the file.

### Tunable Settings

These constants are defined at the top of `recon_server.py`:

| Constant | Default | Description |
| --- | --- | --- |
| `MAX_OUTPUT` | `20000` | Maximum number of characters of tool output returned to the model |
| `TIMEOUT_S` | `600` | Maximum runtime of a single command, in seconds |
| `NMAP_PROFILES` | see above | Mapping of profile names to nmap arguments |
| `HTTPX_BIN` | `httpx-toolkit` | Name of the ProjectDiscovery httpx binary |
| `HTTPX_PORTS` | see above | Comma-separated web ports checked by `httpx_probe` and `nuclei_scan` |
| `NUCLEI_PROFILES` | see above | Mapping of profile names to nuclei severities |
| `NUCLEI_SAFETY_ARGS` | see above | Restrictions applied to every nuclei scan. Review the effect on scope before loosening them. |

## Usage

The MCP client normally starts the server for you over stdio. To run it by hand, for example to check for import errors:

```bash
source venv/bin/activate
python recon_server.py
```

To inspect the tools interactively with the MCP Inspector:

```bash
mcp dev recon_server.py
```

Example prompts once the server is connected:

- "List the authorized scope, then run a quick scan on each host."
- "Run a service scan on 192.168.56.101 and summarize the open ports."
- "Probe 192.168.56.101 for web services and tell me what technologies they run."
- "Run a nuclei scan on 192.168.56.101 and explain the critical findings."

Restart the client, or reconnect the server with `/mcp` in Claude Code, after updating `recon_server.py`. A running server keeps using the old code.

A request for an out-of-scope target is refused:

```text
BLOCKED: 8.8.8.8 is outside the allowed CIDRs. Only targets in scope.json may be scanned.
```

## Audit Log

Every tool call is appended to `audit.jsonl` in the project directory, one JSON object per line:

```json
{"ts": "2026-01-01T12:00:00.000000+00:00", "tool": "nmap_scan", "args": {"target": "192.168.56.101", "profile": "quick"}, "allowed": true, "reason": "in scope"}
```

| Field | Description |
| --- | --- |
| `ts` | UTC timestamp in ISO 8601 format |
| `tool` | Name of the tool that was called |
| `args` | Arguments supplied by the model |
| `allowed` | Whether the call passed the safety checks |
| `reason` | Why the call was allowed or blocked |

The audit log is excluded from version control because it records the targets you tested.

## Project Structure

```text
recon-mcp-server/
├── recon_server.py       # MCP server and tool definitions
├── scope.example.json    # Template for scope.json
├── requirements.txt      # Python dependencies
├── DISCLAIMER.md         # Legal and safety disclaimer
├── .gitignore
└── README.md
```

Files created at runtime and kept out of version control:

```text
├── scope.json            # Your local scope (copied from scope.example.json)
└── audit.jsonl           # Audit log of every tool call
```

## Extending the Server

New tools should follow the same pattern as the existing ones:

1. Accept only simple arguments, such as a target and a profile or wordlist **name**.
2. Call `check_scope()` on the target.
3. Map the user's choice to a fixed list of arguments.
4. Call `audit()` with the decision.
5. Run the command through `run()`, never through a shell.

The tool's docstring and type hints become the description and schema the model reads. Write them as clear instructions.

If the tool can contact hosts other than its target, as nuclei templates can, turn that behavior off in the fixed arguments. `check_scope()` cannot see it.

A candidate addition is directory enumeration with `ffuf` (mapping wordlist names to fixed paths). It takes a URL, so it would need URL parsing before the host is checked against the scope.

## Troubleshooting

| Symptom | Likely Cause and Fix |
| --- | --- |
| `FileNotFoundError: scope.json` | Create it with `cp scope.example.json scope.json`. |
| `nmap is not installed on this machine.` | Install nmap and make sure it is on the `PATH` of the process that launches the server. |
| `httpx-toolkit is not installed.` | Install it, or set `HTTPX_BIN` to the name of your httpx binary. |
| `nuclei is not installed.` | Install it and make sure it is on the `PATH` of the process that launches the server. |
| `nuclei has no templates to run.` | Run `nuclei -update-templates` as the user that runs the MCP client. |
| `[timed out after 600s, output may be incomplete]` | Use a narrower profile, or raise `TIMEOUT_S`. |
| The client gives up before a scan finishes | The client has its own tool timeout. Raise it if the client allows, or use a narrower profile. |
| `nuclei_scan` is missing from the client's tool list | The client is running the old server code. Restart it or reconnect the server. |
| `BLOCKED: hostname ... is not listed in scope.json` | Add the hostname to `hosts` in `scope.json`. |
| `BLOCKED: ... is outside the allowed CIDRs` | The target, or an address the hostname resolves to, is outside every entry in `cidrs`. |
| Some nmap scans fail or return limited data | Certain scan types need root privileges. Run the client with the privileges your lab requires, or stick to the unprivileged profiles. |
| The client cannot see the server | Use absolute paths in the client configuration and point to the virtual environment's Python interpreter. |

## Legal & Safety Disclaimer

**This software is for educational and authorized training purposes only.**

- Use it only against systems you own, or systems you have **explicit, written authorization** to test, such as your own home lab, intentionally vulnerable virtual machines, or a sanctioned training range.
- Unauthorized scanning or probing of computer systems may be illegal in your jurisdiction, for example under the U.S. Computer Fraud and Abuse Act (CFAA), the UK Computer Misuse Act, or equivalent laws elsewhere. It may also breach the acceptable-use policy of your network provider, school or employer.
- The scope controls in this project reduce the risk of mistakes. They do **not** replace authorization, and they do not guarantee that a scan stays within legal or contractual limits.
- **Do not use this project for malicious activity.** This includes attacking, disrupting or gaining unauthorized access to any system.
- The authors and contributors accept **no liability** for misuse of this software or for any damage it causes. You are solely responsible for how you use it.

By using this software you agree to these terms. See [DISCLAIMER.md](DISCLAIMER.md) for the full text.
