# NetShield — User Guide

*A plain-language guide. No technical background needed.*

## What is NetShield?

NetShield is a tool that helps you check how secure your home or office
network is. Think of it like a home inspector, but for your Wi-Fi and the
devices connected to it, instead of your plumbing and wiring.

It answers questions like:
- What devices are connected to my network right now?
- Is my Wi-Fi using strong encryption, or something outdated and easy to
  break into?
- Is this password I'm about to use actually any good?
- Are any of my devices running services that are commonly abused by
  attackers?

**Important:** NetShield is for checking networks and devices **you own or
have permission to check**. It's a defensive tool — it looks for problems
so you can fix them, not a tool for breaking into other people's networks.

## Before you start

You don't need to know anything technical to use NetShield. Just open the
app and click through the menu on the left. Each screen below explains
itself as you use it, but here's what to expect from each one.

## The screens, one by one

### Network Discovery

This screen shows you what's connected to your network right now — your
own computer's connection details, and, once you run a scan, every other
device it can find, like printers, phones, smart TVs, and other computers.

**What you'll see automatically (no setup needed):**
- Your computer's network adapter (Wi-Fi or wired), its address on the
  network, and which "gateway" (usually your router) it talks to.
- A list of Wi-Fi networks your computer can currently see, with a signal
  strength percentage and whether each one is password-protected.

**To find other devices, click "Run Discovery Scan."** This needs two
things set up the first time:

1. **Install Nmap** — the actual scanning tool this feature relies on.
   Download it from https://nmap.org/download.html and install it with
   the default options. After installing, close and reopen any command
   prompt windows you have open (this step matters — Windows won't
   recognize the new program in windows that were already open).
2. **Start the helper program.** Open a command prompt, go to the
   `python-engine` folder inside the NetShield project, and run:
   ```
   pip install -r requirements.txt
   uvicorn main:app --port 8765
   ```
   Leave that window open the whole time you're using the app.

Then click "Run Discovery Scan." It will take anywhere from a few seconds
to a minute or two, depending on how many devices are on your network.
When it finishes, you'll see the devices listed right there, and the
Dashboard will update too.

**Why it matters:** if you see a device you don't recognize on your
network, that's worth investigating — it could be a neighbor piggybacking
on an open Wi-Fi network, or something less innocent.

### Wi-Fi Security Audit

This screen looks at the Wi-Fi networks your computer can see and tells
you, in plain terms, how secure each one is.

**What the findings mean:**
- **"Open network"** — anyone nearby can see everything sent over that
  Wi-Fi, including passwords typed on websites that aren't using their own
  encryption. Treat open Wi-Fi (coffee shops, airports) as public; avoid
  logging into anything sensitive on it.
- **"WEP"** — an old, broken form of Wi-Fi encryption. If this is *your*
  network, it can be cracked by an attacker in minutes. Change your
  router's security setting to WPA2 or WPA3 as soon as possible.
- **"TKIP"** — an outdated encryption method still sometimes paired with
  WPA. Not broken, but due for retirement — switch to WPA2/WPA3 with AES
  when you can.
- **"WPA2"** — good, modern protection. Fine for everyday use.
- **"WPA3"** — the current best option, if your router and devices support
  it.

**One honest limitation:** this screen can't currently detect whether
"WPS" (a quick-setup feature some routers have) is turned on, because that
needs a different kind of network hardware access than this version of the
app has. We've noted this rather than guessing.

### Password Security Lab

Type a password into the box (any password — nothing you type here is
saved, logged, or sent anywhere, it only exists on your screen while
you're looking at it) and the screen will instantly tell you:

- A strength score and rating (Very Weak → Very Strong)
- Specific problems with it (too short, too predictable, a commonly-used
  password, etc.)
- Suggestions to make it stronger

**Tip:** length beats complexity. A longer, memorable phrase
(`correct-horse-battery-staple-2026`) is usually stronger and easier to
remember than a short password stuffed with symbols (`P@ss1!`).

### Vulnerability Scanner

After you've run a Network Discovery scan, click **Analyze Latest Scan**
here. It looks at what was found — which devices have which "doors"
(technically: network ports) open — and flags ones that are commonly
targeted by attackers, like:

- **Telnet** — an old remote-access method that sends everything,
  including passwords, with no protection at all.
- **Exposed remote desktop (RDP)** — a common target for break-in
  attempts if left open to the whole internet.
- **Databases with no password by default** (like Redis or MongoDB) — if
  one of these is open on your network and still has its factory
  settings, anyone who finds it can read or delete your data.

Each finding comes with a plain-English explanation and a suggested fix.
These are **educated warnings, not guarantees** — the scanner is telling
you "this is worth checking," not "this is definitely broken." It says so
on every finding so you know how much weight to give it.

### Traffic Analysis

Shows what kind of network traffic is actually flowing on your network
over a short capture window (20 seconds by default) — which protocols are
in use, which devices are talking to each other the most, what domain
names are being looked up, and whether any *unencrypted* traffic was
seen.

**What you'll see:**
- **Protocol Breakdown** — a count of packets by type (TCP, DNS, TLS,
  etc.)
- **Top Talkers** — which pairs of devices exchanged the most traffic
- **DNS Queries Observed** — domain names that were looked up during the
  capture (not the content of what was loaded from them)
- **Unencrypted Protocol Findings** — flags traffic using old, unencrypted
  protocols (plain HTTP, FTP, Telnet) that an eavesdropper on the network
  could read

**What it never does:** this only ever looks at packet *metadata* —
addresses, protocol names, sizes, and DNS lookups. It never reads or
stores the actual content of your traffic, so it will never show you (or
log) passwords, messages, or anything you typed into a website.

**Setup needed:** this feature needs Wireshark installed (specifically
its command-line tool, TShark) and the app running as Administrator —
see the README for exact steps. Without these, you'll see a clear message
explaining what's missing rather than a confusing error.

### Screens still being built

Some items in the left-hand menu (Ethical Hacking Lab, Traffic Analysis,
CVE Intelligence, Reports, and others) aren't functional yet. Clicking
them shows a clear "not yet implemented" message rather than fake or
placeholder data — so you'll never be shown a result that isn't real.

## Is it safe to use?

- NetShield only scans networks and address ranges you've configured it to
  scan (your own private network by default) — it refuses to scan public
  internet addresses.
- Nothing you type into the Password Security Lab is ever saved.
- Scan results are stored only on your own computer, in a local database
  file — nothing is sent to the internet or to any outside company.

## Getting help

If something in the app doesn't make sense, or a screen shows an error,
that's useful information — it means something in your network setup is
worth a closer look, or it's a rough edge in an early version of the
software. Either way, it's better to see an honest error message than a
confident-looking wrong answer.

## Scan Comparison (0.4.0)
Run Network Discovery at least twice, open **Scan Comparison**, choose a "before" and an "after" scan and press Compare.
It lists new and missing devices, newly open and closed ports, changed services, new and resolved port-based findings,
and the score before and after. Use it after a fix to confirm the port is really closed. CVE (NVD) matches are not part of
the comparison because they depend on when NVD was queried.

## Export to Excel (0.4.0)
**Reports > Export to Excel** saves a workbook with Summary, Devices and Findings sheets for the latest completed scan.
Text that came from the network is stored as plain text, never as a formula.

## Device monitoring: when is a device "missing"? (0.4.0)
A device is reported missing only after **two consecutive** checks without a reply (phones and IoT devices often sleep through
one scan). A device that was reported missing and answers again is reported as **returned**, not as new.

## One score, and what counts (0.5.0)
Every screen shows the same score, calculated from the findings of the latest scan's network. Open and acknowledged findings count;
fixed, accepted-risk and false-positive findings do not. CVE matches found only by keyword search are listed but **not scored**
(they are leads to verify); exact-CPE matches and known-exploited CVEs are scored in full.

## Findings screen (0.5.0)
Select a finding and use **Acknowledge** (you are handling it), **Accept risk** or **False positive** (both need a written reason, which is kept),
**Mark fixed** or **Reopen**. A finding that a later scan no longer detects is marked fixed automatically, and reopened if it returns.
Tick *Show closed* to see fixed / accepted / false-positive items. Every change is written to the audit log.

## Audit Logs and Security Events: export and clear (0.5.0)
**Export CSV** saves every entry. **Clear...** asks first: *Yes* saves a CSV copy then deletes, *No* deletes without a copy, *Cancel* keeps everything.
Clearing the audit log adds one entry saying it was cleared and by whom. (This is a local, single-user log: it is a record for you, not tamper-proof evidence.)

## Data retention (0.5.0)
Scans older than `ScanRetentionDays` (default 180) are removed when the app starts; the two newest scans of each network are always kept.
Edit `%AppData%\NetShield\settings.json` (set 0 to keep everything). Audit logs are never removed automatically.

## Configuration (0.6.0)
- **Authorized ranges**: if any are listed, only those subnets can be scanned (any private subnet otherwise).
- **Excluded hosts**: addresses or ranges that are never scanned (the router, a fragile printer...). Applies to Network Discovery, the Lab and Monitoring.
- **Scan intensity**: *quick* (faster, shallower version detection), *standard* (default), *thorough* (tries hardest to identify versions; slower). Applies from the next scan.
- **Keep scans for (days)**: older scans are removed at startup (the two newest per network always stay; 0 keeps everything).
- **Missed checks before a device is gone** (1-10): used the next time Device Monitoring is started.
- **Organization / assessor name**: printed on the HTML report cover, the PDF and the Excel summary.
Press **Save** after changing the general settings; the range and exclusion lists save as you add or remove entries.

## Export to PDF (0.6.0)
**Reports > Export to PDF** creates the same report as the HTML one, using the Microsoft Edge WebView2 runtime that Windows already ships.
If the runtime is missing the screen says so; **Generate Report** (HTML) can still be printed to PDF from any browser.

## Report logo and layout (0.7.0)
Configuration > **Report logo** takes a PNG, JPEG or GIF up to 512 KB (SVG is refused). It appears on the cover of the HTML and PDF reports.
The findings table shows a short **Basis** label (Heuristic, NVD CPE match, NVD keyword match) with one explanation underneath.

## About "tcpwrapped" and "port number only" findings (0.7.0)
Some devices (phone hotspots, firewalls) answer on a port and drop the connection immediately; Nmap calls that *tcpwrapped*. NetShield records it as an
Informational observation instead of claiming a specific service is exposed. When Nmap only **guessed** the service from the port number, the finding says so.
Run Network Discovery again after upgrading: older scans do not carry this information.

## NetShield Agent
A separate command-line tool for assessing a single machine; see `documentation/AGENT_QUICKSTART.md`.

## NVD API key (0.8.0)
Configuration > **NVD API Key**: paste a free key from nvd.nist.gov and press **Save key**. It is stored encrypted for your Windows account (not as text) and lets the CVE lookup
check many more services per run. **Remove key** deletes it. The box is emptied after saving; the screen only ever says whether a key is saved.

## This PC Security (0.10.1)
Press **Run This PC Check** to see this computer's own security state: firewall per profile, SMBv1, Remote Desktop, UAC, LLMNR, auto sign-in, Defender, updates, plus risky listening ports. It uses the same engine and score as the NetShield Agent, changes nothing, and **Save Report** writes an HTML or JSON file. Run NetShield as Administrator for the most complete reading.
Network Discovery and the Dashboard look at what the *network* can see, so their score can differ from this one by design.

## Cancel, System Check and small windows (0.10.2)
- **Cancel** appears next to Run on Network Discovery, Port and Service Scanner and Traffic Analysis while they run. It stops Nmap/TShark, and the console shows CANCELLED.
- **System Check** (sidebar) lists what NetShield needs (Administrator rights, Python 3, Nmap, TShark, Npcap, the scan engine) and what to do for anything missing.
- On a small window, pages scroll instead of cutting things off. After a run the console shrinks to one line with the result: press **Details** for the full log or **Dismiss** to close it.
- **CVE leads:** a lookup by product name only (no version known) gives *leads*, listed for you to investigate but never counted as findings or exported.

## The activity console (0.9.0, redesigned in 0.10.1)
Whenever something is running (a scan, a CVE lookup, a capture, a report export, a monitoring check, the engine starting) a console at the bottom of the window shows its state, what it is
running on, the elapsed clock, how long it **usually** takes on this PC (learned from your own earlier runs; the first time you only see elapsed time), a progress bar and a live log of what
really happened (started, each reported stage, and a heartbeat every 15 seconds). If a run takes much longer than usual it says so. Several operations at once show "+N more running". The tips are true statements about the product, not progress.

## Leaving a page while something runs (0.10.1)
Network Discovery, Port and Service Scanner, Vulnerability Scanner, Traffic Analysis, Ethical Hacking Lab, CVE Intelligence and Reports keep their state when you open another page. A running scan keeps running,
the page shows a "running" banner when you come back, and the result is there when it finishes. The Password Security Lab is cleared when you leave it, on purpose.

## The scan engine (0.10.1)
NetShield starts its Python engine by itself when it opens (it needs Python 3 and the engine requirements) and stops it when it closes. If it cannot, the log says why and you can start it by hand as before.
