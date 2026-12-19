# Lessons Learned

This document records what went wrong as I attempted to build this project. I made sure to keep track of my mistakes and include them to not only help others set up the server, but show my chain of thought and ultimately what I learned from the process.

Each issue follows the same format:

- **Symptom:** what I saw
- **Cause:** what was actually wrong
- **How I worked through it:** the steps I took to find the cause
- **Fix:** what solved it, and why it worked
- **Takeaway:** what I'd do differently next time

---

## Contents

- [Key Takeaways](#key-takeaways)
- [Lab Environment](#lab-environment)
- **Networking**
  - [1. The DHCP server wasn't enabled](#1-the-dhcp-server-wasnt-enabled)
  - [2. The VMs were on different host-only networks (root cause)](#2-the-vms-were-on-different-host-only-networks-root-cause)
  - [3. A misleading test: pinging the Windows host](#3-a-misleading-test-pinging-the-windows-host)
  - [4. Changing the adapter type (probably unnecessary)](#4-changing-the-adapter-type-probably-unnecessary)
  - [5. Kali kept losing its internet connection](#5-kali-kept-losing-its-internet-connection)
- **Python and the MCP server**
  - [6. Kali blocks system-wide pip installs](#6-kali-blocks-system-wide-pip-installs)
  - [7. MCP SDK 2.0 broke the server](#7-mcp-sdk-20-broke-the-server)
  - [8. Syntax and path mistakes in scope.json](#8-syntax-and-path-mistakes-in-scopejson)
  - [9. A leftover Vim swap file](#9-a-leftover-vim-swap-file)
- **Working with Claude Code**
  - [10. The model declined to write a vulnerability report](#10-the-model-declined-to-write-a-vulnerability-report)
  - [11. Adding the httpx tool](#11-adding-the-httpx-tool)
  - [12. Adding the nuclei tool](#12-adding-the-nuclei-tool)
- [What Doesn't Carry Over Between Machines](#what-doesnt-carry-over-between-machines)
- [Scoping Decisions](#scoping-decisions)

---

## Key Takeaways


1. **Check which network a VM is attached to before anything else.** My biggest problem (issue 2) looked like a dozen different failures. The real cause was one wrong dropdown choice.
2. **Make fixes permanent.** A fix I only typed into a terminal came back after every reboot (issues 2 and 5).
3. **When a tool gives you a vague error, run the underlying program by hand.** "Connection closed" only told me the server crashed. Running it directly showed me why (issue 7).
4. **Pin your dependencies.** An unpinned install picked up a new major version of a library and broke my code (issue 7).
5. **Give an AI agent the same context you'd give a human tester.** Scope and rules of engagement belong in writing before the work starts (issue 10).
6. **Let the agent write code, but review the guardrails yourself** (issue 11).

---

## Lab Environment

The final, working setup is one Windows host running VirtualBox with two VMs:

| VM | Role | Adapter 1 | Adapter 2 | IP address |
|---|---|---|---|---|
| Kali Linux | Attacker; runs Claude Code | NAT (internet and API access) | Host-only | 192.168.56.102 |
| Metasploitable 2 | Target | Host-only | none | 192.168.56.101 |

Both host-only adapters are attached to the **same** VirtualBox host-only network: `192.168.56.0/24`, with DHCP enabled. Metasploitable has no internet access by design.

**Why both VMs are on one machine:** Running them on two different computers would have needed bridged networking. That would put a deliberately vulnerable machine on my home network, next to every other device in the house. A host-only network keeps the target isolated.

---

## Networking

### 1. The DHCP server wasn't enabled

**Symptom**
Metasploitable's `eth0` had only an IPv6 link-local address and no IPv4 address. Running `dhclient` returned `No DHCPOFFERS received`.

**Cause**
I had created the host-only network, but I never applied the DHCP server setting in VirtualBox. Nothing on that network was handing out addresses.

**How I worked through it**
"No DHCPOFFERS" means the VM asked for an address and nobody answered. That pointed me at whatever was supposed to be answering, which is VirtualBox's built-in DHCP server.

**Fix**
In VirtualBox: **File → Tools → Network Manager → Host-only Networks → DHCP Server** tab, check **Enable Server**, then click **Apply**.

**Takeaway**
This was a real problem, but it wasn't the whole problem. The VMs still couldn't reach each other afterward (see issue 2). Fixing one thing and getting a *different* error doesn't mean you're done.

---

### 2. The VMs were on different host-only networks (root cause)

**Symptom**
This one looked like several unrelated problems over time:

- A static IP I set with `ifconfig` worked until I rebooted, then disappeared.
- Pings from Kali failed with `Network is unreachable`, and later with `Destination host unreachable`.
- After I reran `dhclient`, Metasploitable got **192.168.176.4**, a completely different subnet from Kali's `192.168.56.102`.

**Cause**
VirtualBox had **two** host-only networks:

- `VirtualBox Host-Only Ethernet Adapter` (192.168.56.1)
- `VirtualBox Host-Only Ethernet Adapter #2` (192.168.176.1)

Kali was on the first one and Metasploitable was on the second. In the dropdown the two names look almost identical, and I had picked the wrong one.

**How I worked through it**
1. The `192.168.176.x` address was the clue. It didn't match anything I had set up on purpose.
2. On the Windows host I ran `ipconfig /all` to find which interface owned the `192.168.176.x` range.
3. That interface's Description said it was a **VirtualBox host-only adapter**, not my physical network card.
4. That ruled out the worst case, which would have been Metasploitable bridged onto my home network and getting an address from my router.
5. With two host-only networks confirmed, I compared the network each VM was attached to and found the mismatch.

**Fix**
I set Metasploitable's Adapter 1 to the exact same host-only network as Kali's Adapter 2. On the next boot, DHCP assigned `192.168.56.101` automatically. I didn't need a static IP at all.

**Why the earlier symptoms make sense now**

| Symptom | What it actually meant |
|---|---|
| Static IP vanished after reboot | `ifconfig` only changes the running system. Nothing saved the address to the boot configuration. |
| `Network is unreachable` | Kali had no route to that subnet at all, because it had no address on it yet. |
| `Destination host unreachable` | Kali had a route and sent an ARP request ("who has this IP?"), but nothing answered. Metasploitable was on a different virtual switch and never saw the request. |
| Metasploitable got a `192.168.176.x` address | It received a lease from the network it was actually attached to. |

**Takeaway**
When two VMs can't talk to each other, check which network each one is attached to **before** changing IPs, routes, or drivers. `Destination host unreachable` points to a layer 2 or wrong-segment problem, not an IP configuration problem.

---

### 3. A misleading test: pinging the Windows host

**Symptom**
Pinging the host at `192.168.56.1` from Kali hung with no replies.

**Cause**
Windows Firewall blocks inbound ICMP (ping) by default. The host was there; it just doesn't answer pings.

**How I worked through it**
I first read the failed ping as a sign the network was broken. Once I learned about the default firewall rule, I realized the test couldn't tell me anything either way.

**Takeaway**
On a Windows host, test connectivity **VM-to-VM**, not VM-to-host.

---

### 4. Changing the adapter type (probably unnecessary)

**What I did**
While troubleshooting, I changed Metasploitable's adapter type from **Intel PRO/1000** to **PCnet-FAST III**, because older Linux kernels sometimes work better with it.

**Was it needed?**
Probably not. The real fix was issue 2. I'm including this so nobody copies the change thinking it's required.

**Takeaway**
Adapter *types* don't need to match between VMs. Only the network they're *attached to* has to match.

---

### 5. Kali kept losing its internet connection

**Symptom**
- `curl` reported `Could not resolve host`.
- Claude Code showed "auto update failed" and said it couldn't reach the API server.
- The problem came back after reboots.

**Cause**
Kali's NAT interface (`eth0`) wasn't connecting automatically at boot. Without it, Kali had no DNS and no route to the internet, so it couldn't reach the API.

**How I worked through it**
1. "Could not resolve host" told me DNS was failing, which usually means the machine has no working connection at all.
2. My first instinct was to run `dhclient`, but current Kali doesn't include it. Kali manages networking with **NetworkManager**, so the right tool is `nmcli`.
3. `nmcli device status` showed `eth0` as disconnected.

**Fix**
To get back online right away:

```bash
nmcli device status
sudo nmcli device connect eth0
ping -c 3 8.8.8.8
```

To make it permanent:

```bash
sudo nmcli connection modify "<connection name>" connection.autoconnect yes
```

`nmcli device connect` brings the interface up once. Setting `autoconnect yes` saves that choice in the connection profile, so NetworkManager connects it on every boot.

**Takeaway**
A fix you only apply by hand will come back after the next reboot. Once something works, make it permanent. (This is the same lesson as the static IP in issue 2.)

---

## Python and the MCP server

### 6. Kali blocks system-wide pip installs

**Symptom**
`pip install` refused to install packages into the system Python.

**Cause**
Kali marks its system Python as externally managed, so pip can't overwrite packages the operating system depends on.

**Fix**
I created a virtual environment for the project and installed packages into it:

```bash
cd ~/recon-mcp-server
python3 -m venv venv
venv/bin/pip install -r requirements.txt
```

When registering the server with Claude Code, I pointed it at `venv/bin/python` instead of plain `python3`. Otherwise Claude Code would start the system Python, which can't see the MCP library installed in the venv.

**Takeaway**
A virtual environment only helps if the program that launches your code actually uses the venv's Python.

---

### 7. MCP SDK 2.0 broke the server

**Symptom**
Running `/mcp` in Claude Code showed the server as failed, with only the message `CONNECTION_CLOSED`.

**Cause**
pip had installed the newest version of the MCP SDK (2.x). In 2.x, `mcp.server.fastmcp` no longer exists because FastMCP was renamed to MCPServer. My code was written against 1.x, so the import failed and the server crashed on startup.

**How I worked through it**
1. "Connection closed" only meant the server process had exited. It didn't say why.
2. I ran the server by hand to see its output directly:
   ```bash
   venv/bin/python recon_server.py
   ```
3. That printed the real traceback, which pointed straight at the missing `mcp.server.fastmcp` module.

**Fix**
I pinned the SDK below version 2 and recorded the pin in `requirements.txt` so a fresh clone gets a working version:

```bash
venv/bin/pip install "mcp[cli]<2"
```

**Takeaways**
- When an MCP client only says "connection closed," run the server directly to see the traceback.
- Pin your dependencies. An unpinned install gives you whatever was released most recently.
- **Future improvement:** migrate the server to the 2.x SDK.

---

### 8. Syntax and path mistakes in scope.json

**Symptoms**
1. A missing closing `]` made the parser treat `"hosts"` as another item in the `cidrs` list, so the error pointed somewhere confusing.
2. The validator failed with `FileNotFoundError`, because my terminal wasn't in the project folder and the relative path didn't resolve.

**How I worked through it**
I couldn't spot the error by eye. Mousepad's red syntax highlighting flagged the wrong spot, so I switched to a real validator, and ran it from the project folder.

**Fix**
Validate the file before running anything:

```bash
cd ~/recon-mcp-server
python3 -m json.tool scope.json
```

It either prints the formatted file or tells you exactly where the syntax breaks.

**Takeaways**
- Trust the validator over the editor's colors.
- JSON requires double quotes. Indentation doesn't matter.
- `scope.json` is what keeps the tools pointed at the right targets, so it's worth checking every time it changes.

---

### 9. A leftover Vim swap file

**Symptom**
Opening `recon_server.py` in Vim showed a "swap file already exists" warning, and parts of the file seemed to be missing.

**Cause**
An earlier Vim session had crashed and left `.recon_server.py.swp` behind. I also had the file open in Vim while Claude Code was editing it, so two programs were working on the same file.

**How I worked through it**
Before deleting anything, I wanted to know whether my latest code was actually saved. I quit Vim without saving and searched the real file for the newest function:

```bash
grep -n "httpx_probe" recon_server.py
```

It was there, so the swap file was safe to remove.

**Fix**
I deleted the leftover `.recon_server.py.swp`.

**Takeaways**
- The `.gitignore` excludes `*.swp` files so swap files never get committed.
- Don't keep a file open in an editor while an AI agent is editing it.

---

## Working with Claude Code

### 10. The model declined to write a vulnerability report

**Symptom**
When I asked Claude Code to write up my findings as a vulnerability report, it declined.

**Cause**
Without any context, the request looked like "write a vulnerability report about this IP address." The model had no way to know the address was a VM I own, running an intentionally vulnerable image, on an isolated network.

**Fix**
I added a `CLAUDE.md` file to the project folder. It explains that:

- the target is an owned, intentionally vulnerable VM,
- it sits on an isolated host-only network, and
- scope is enforced by `scope.json`.

Claude Code reads `CLAUDE.md` at the start of every session, so that context is there before I ask for anything.

**Takeaway**
This matches how real engagements work. Scope and rules of engagement are written down before testing starts, not explained afterward.

---

### 11. Adding the httpx tool

**Gotchas**
- **Name collision:** "httpx" is also the name of a popular Python HTTP library. The tool I wanted is ProjectDiscovery's httpx command-line tool, which Kali packages as `httpx-toolkit`. The server keeps the binary name in a single `HTTPX_BIN` setting, so on systems where it's installed as plain `httpx` (macOS, for example) it's a one-line change.
- **Reviewing agent-written code:** Claude Code wrote the new tool itself. The important step was my review afterward. I checked that:
  - the new function still calls `check_scope`, `audit`, and `run`, the same guardrails every other tool uses, and
  - the function is defined only once in the file. In Python, a second definition with the same name silently replaces the first.

**Takeaway**
It's fine to let an agent extend the server, as long as you confirm afterward that the guardrails are still in place.

---

### 12. Adding the nuclei tool

Claude Code also wrote this tool, and tested it against the Metasploitable VM.

**Gotchas**
- **The scope gate isn't enough on its own:** `check_scope` only checks the target. nuclei templates carry their own requests, and some contact other hosts. For example, the token templates send any secret they find to the service that issued it. The server excludes those templates and turns off redirects and out-of-band callbacks.
- **A severity filter doesn't mean "recon only":** The first test run, limited to high and critical findings, guessed FTP, VNC, PostgreSQL and Tomcat passwords. Templates that guess credentials are now excluded.
- **A bare IP misses web services:** Given only an IP address, nuclei looks for websites on ports 80 and 443. It would have skipped Tomcat on port 8180, so the server passes it the same port list that `httpx_probe` uses.
- **Templates are a separate download:** Without them, nuclei exits with an error. The server detects this and says to run `nuclei -update-templates`.
- **A timeout used to discard everything:** The shared `run()` function returned nothing but a timeout message. It now returns the output collected so far, and it stops the scan if the client cancels the call.

**Takeaway**
Before putting a new tool behind the scope gate, find out what it contacts besides its target.

---

## What Doesn't Carry Over Between Machines

These are intentionally left out of the repository and must be recreated on each new machine:

| Item | How to recreate it |
|---|---|
| `venv/` | Rebuild it from `requirements.txt` (see issue 6). |
| Claude Code MCP registration | Run `claude mcp add ...`, pointing at the venv's Python. |
| Git credentials | Set up on each machine. |
| `audit.jsonl` | Created automatically. It's a local log of what was run, not project source. |
| `scope.json` | Update it if your lab uses different IP addresses. |
| nuclei templates | Run `nuclei -update-templates`. |

---

## Scoping Decisions

**Recon tools first**
I held off on tools that actively attack a target, such as Metasploit, hydra, and sqlmap. Keeping the server to reconnaissance for now lets me prove the scope gate and audit log work on lower-risk tools before anything more dangerous goes behind them.

**nuclei, with restrictions**
nuclei sits between reconnaissance and attack: some of its checks send a real exploit probe to confirm a vulnerability. I added it with the templates that guess credentials, disrupt the target or contact third parties excluded (see issue 12).

**No Aircrack-ng**
Aircrack-ng works on wireless radio traffic, not IP addresses, so the scope gate has nothing to check against. It also needs a physical wireless adapter in monitor mode, which a VM on a host-only network doesn't have.
