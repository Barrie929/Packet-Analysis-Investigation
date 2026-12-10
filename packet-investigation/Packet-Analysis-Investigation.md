# Packet Analysis Investigation: DNS, TCP, Retransmissions and a NetSupport RAT PCAP

> **Lab project.** Parts 1–3 use traffic I generated on my own lab machine. Every capture was sanitized before publishing: my real IP was replaced with `10.0.0.10`, and all MAC addresses were replaced with random ones. Part 4 uses a **public training PCAP** from malware-traffic-analysis.net. Malicious indicators are written **defanged** (for example `93.152.209[.]36`).

**Tags:** #wireshark #packet-analysis #tcp #dns #soc #threat-hunting #home-lab

---

## Goal

Practice the core skill of a SOC analyst: **reading packet evidence and stating exactly what it proves and what it does not prove.**

| Part | Skill shown |
|---|---|
| 1. DNS | Matching queries to responses, measuring resolver response time, reading an NXDOMAIN |
| 2. TCP handshake | Three-way handshake, sequence and acknowledgment numbers, TCP options, RTT, connection teardown |
| 3. Retransmissions | Creating packet loss on purpose, then finding it in the capture, including loss that Wireshark **cannot** see |
| 4. Suspicious connections | Investigating a real malware infection: finding the infected host and user, the C2 beacon, and the infection chain |

---

## Lab setup

| Item | Details |
|---|---|
| Analysis machine | Kali Linux (Wi-Fi interface `wlan0`) |
| Tools | Wireshark 4.6.10, tshark, dig, curl, `tc` / netem, editcap, tcprewrite, capinfos |
| DNS resolver | Cloudflare `1.1.1.2` (public resolver) |
| Test server | `example.com` (`104.20.23.154`) over plain HTTP, port 80 |
| Public PCAP | malware-traffic-analysis.net, *2026-11-10 "The Lucky Turkey"* (NetSupport RAT) |
| Rule | Analyze the PCAP only. Nothing was exported, extracted or run from the malware capture. |

```
 Parts 1–3 (my lab)                           Part 4 (public PCAP)

 [Kali 10.0.0.10] --DNS--> [1.1.1.2]          [DESKTOP-5OMVI3L 10.11.10.147]
        |                                          |   (AD domain THELUCKYTURKEY)
        +--HTTP:80--> [104.20.23.154]              +--> DC 10.11.10.10
        (netem drops 25% outgoing in Part 3)       +--> internet (downloads + C2)
```

Prep step: I forced all lab traffic to **IPv4 only** (`dig -4`, `curl -4`). My Wi-Fi had public IPv6 addresses that identify my home connection, and keeping IPv6 out made the captures easier to sanitize.

---

## Part 1: DNS

### Steps

```bash
# Terminal 1: capture DNS to/from the resolver only
tshark -i wlan0 -f "host 1.1.1.2 and udp port 53" -w part1-dns.pcapng

# Terminal 2: three lookups
dig -4 @1.1.1.2 example.com A
dig -4 @1.1.1.2 example.com AAAA
dig -4 @1.1.1.2 nosuchdomain-lab-7731.com      # a domain that does not exist

# Keep only my lab queries (drop background lookups from other apps)
tshark -r part1-dns.pcapng -Y 'dns.qry.name == "example.com" or dns.qry.name == "nosuchdomain-lab-7731.com"' -w part1-dns-lab.pcapng
```

Useful filters: `dns`, `dns.flags.response == 0` (queries), `dns.flags.response == 1` (responses), `dns.flags.rcode == 3` (NXDOMAIN). I added a **DNS Resp Time** column by right-clicking `[Time: … ms]` in a response and choosing **Apply as Column**.

### Evidence

![DNS query and response](screenshots/pa1-dns-query-response.png)

![NXDOMAIN response](screenshots/pa1-dns-nxdomain.png)

### Findings

| Query | Transaction ID (query = response) | Answer | Response time |
|---|---|---|---|
| A example.com | `0x3bea` | `172.66.147.243`, `104.20.23.154` (TTL 146 s) | **16.5 ms** |
| AAAA example.com | `0x8790` | `2606:4700:10::6814:179a`, `2606:4700:10::ac42:93f3` | **20.6 ms** |
| A nosuchdomain-lab-7731.com | `0xcbc3` | **No such name**, flags `0x8183`, rcode **3** | **23.9 ms** |

- Wireshark pairs each response with its query using the **Transaction ID**.
- The NXDOMAIN reply has 0 answers and 1 **SOA** record from `a.gtld-servers.net`, the servers responsible for `.com`. The SOA's minimum TTL (900 s) tells resolvers how long they can cache the "doesn't exist" answer.
- `Authoritative: not an authority`: 1.1.1.2 is a **recursive resolver**. It asked the real servers and passed their answer along.

**What I learned the hard way:** my first capture had 26 packets instead of 6. The capture filter matched *all* DNS traffic to 1.1.1.2, so lookups from other apps running at the same time were caught too. **A capture filter limits by address and port, not by application.**

### What the evidence proves / does not prove

| ✅ Proves | ❌ Does not prove |
|---|---|
| Every query got a response, matched by Transaction ID | That the returned IPs are the *true* ones. `Answer authenticated: 0` means there was no DNSSEC validation, so I only know what the resolver *said*. |
| The resolver answered in about 16–24 ms | **Which application** made a lookup. Nothing in a DNS packet identifies the program. |
| The resolver reported the name doesn't exist (rcode 3) | That the client connected to example.com afterward. DNS is only the lookup. The connection is Part 2. |

---

## Part 2: TCP three-way handshake

### Steps

```bash
# Terminal 1: capture one server, port 80 only
tshark -i wlan0 -f "host 104.20.23.154 and tcp port 80" -w part2-handshake.pcapng

# Terminal 2: one HTTP request, pinned to one IP (no DNS), with timing
curl -4 -s -o /dev/null --resolve example.com:80:104.20.23.154 \
  -w "HTTP %{http_code} connect: %{time_connect}s total: %{time_total}s\n" http://example.com/
# Output: HTTP 200 connect: 0.014751s total: 0.043034s
```

### Evidence

![TCP handshake: SYN/ACK details](screenshots/pa2-tcp-handshake.png)

![TCP flow graph: handshake to teardown](screenshots/pa2-tcp-flow-graph.png)

### Findings

| Item | Value |
|---|---|
| Packets | 12, one complete conversation (`Conversation completeness: Complete, WITH_DATA (31)`) |
| Handshake | Frame 1 `SYN` → frame 2 `SYN, ACK` → frame 3 `ACK` |
| Ports | Client ephemeral port **33328** → server **80** |
| Sequence numbers | Client raw ISN `3179807729`, server raw ISN `1161309764`. The SYN/ACK acknowledges `3179807730` (**client ISN + 1**). |
| MSS | Client **1460** (1500 MTU − 20 IP − 20 TCP), server **1400** |
| Window scale | Client ×1024, server ×8192 |
| RTT | Wireshark **iRTT 14.641 ms** vs curl **connect 14.751 ms**. Both measure SYN → SYN/ACK. |
| Data | GET = 75 bytes (server ACKs 76). Response = 928 + 5 = 933 bytes (client ACKs 934), reassembled from frames 6 and 8. |
| Teardown | **Client sent the first FIN** (frame 10). The server combined its ACK and FIN in one packet (frame 11), and the client sent the final ACK (frame 12). 3 packets, no RST. |

### What the evidence proves / does not prove

| ✅ Proves | ❌ Does not prove |
|---|---|
| A TCP connection was opened, used and closed cleanly by the client | **Who really answered.** This is plain HTTP with no TLS, so nothing authenticates the server. |
| The round-trip time at that moment was about 14.6 ms | Which **program** on the client made the connection. Only port 33328 is visible. |
| The HTTP GET returned `200 OK` | Why the server's MSS is 1400. It's likely tunnel or overhead space on the server side, but the packets don't say. |

---

## Part 3: Retransmissions (controlled packet loss)

### Steps

```bash
# Capture the same server as Part 2
tshark -i wlan0 -f "host 104.20.23.154 and tcp port 80" -w part3-retransmissions.pcapng

# Turn ON 25% loss on everything leaving wlan0
sudo tc qdisc add dev wlan0 root netem loss 25%

# 20 connections
for i in $(seq 1 20); do curl -4 -s -o /dev/null --max-time 15 \
  --resolve example.com:80:104.20.23.154 \
  -w "$i: HTTP %{http_code} connect: %{time_connect}s total: %{time_total}s\n" http://example.com/; done

# Turn loss OFF and confirm it's back to default
sudo tc qdisc del dev wlan0 root
tc qdisc show dev wlan0        # -> qdisc noqueue (default)
```

### What curl saw (all 20 runs returned HTTP 200)

| Pattern | Runs | Meaning |
|---|---|---|
| connect ≈ 0.01–0.03 s | 1, 2, 6, 9, 12, 13, 15, 17, 19, 20 | No loss |
| connect ≈ **1.0 s** | 3, 5, 8, 11, 18 | 1 SYN lost |
| connect ≈ **2.05 s** | 16 | 2 SYNs lost |
| connect ≈ **3.1 s** | 7 | 3 SYNs lost |
| connect fast, total ≈ 0.25–0.5 s | 4, 10, 14 | A later packet (the GET or an ACK) was lost and resent |

Why the waits are 1 s, 2 s and 3 s instead of doubling: `sysctl net.ipv4.tcp_syn_linear_timeouts` = **4**. On this kernel, the first 4 SYN retries wait a flat **1 second** each before exponential backoff starts.

### What Wireshark saw

| Filter / Expert Info item | Count |
|---|---|
| `tcp.analysis.retransmission` | 13 (**all 13 from the server**, 0 from the client) |
| `tcp.analysis.duplicate_ack` | 3 |
| `tcp.analysis.fast_retransmission` | 0 |
| `tcp.flags.syn == 1 && tcp.analysis.retransmission` | **0**, even though curl proved 10 SYNs were lost |
| Warning: D-SACK Sequence | 1 (frame 236) |
| Note: Spurious retransmission | 1 (frame 235) |
| Note: Ambiguous ACK (Karn's algorithm) | 9 |

### Evidence

![SYN timing gaps reveal hidden SYN loss](screenshots/pa3-syn-gaps.png)

![Expert Information summary](screenshots/pa3-expert-info.png)

### Key finding: loss that happens before the capture point is invisible

`netem` drops packets in the client's **outgoing queue**, which comes **before** the point where tshark captures. A dropped SYN never appears in the file. Wireshark only sees the second SYN, which looks like a normal first SYN, so it has nothing to flag. Wireshark marks a retransmission only when it sees the **same sequence number twice**.

I proved the hidden loss in two indirect ways:

**1. Timing gaps between SYNs** (filter `tcp.flags == 0x002`, time format = *Seconds Since Previous Displayed Packet*). Each gap equals the previous run's total time plus any hidden wait:

| Stream (run) | Gap before SYN | Previous run total | Hidden wait | Lost SYNs |
|---|---|---|---|---|
| 2 (run 3) | 1.046 s | 0.038 s | ≈ 1 s | 1 |
| 4 (run 5) | 1.519 s | 0.511 s | ≈ 1 s | 1 |
| 6 (run 7) | **3.107 s** | 0.035 s | ≈ 3 s | 3 |
| 7 (run 8) | 1.088 s | ≈ 0.04 s | ≈ 1 s | 1 |
| 10 (run 11) | 1.298 s | 0.258 s | ≈ 1 s | 1 |
| 15 (run 16) | **2.073 s** | 0.030 s | ≈ 2 s | 2 |
| 17 (run 18) | 1.076 s | 0.056 s | ≈ 1 s | 1 |
| 14 (run 15), control | 0.263 s | 0.256 s | none | 0 |

**2. Two measurements of the same connection disagree.** For run 16 (stream 15), curl `connect` = **2.054 s**, but Wireshark iRTT = **16.9 ms**. curl measured from the first SYN it *sent*, and Wireshark measured from the SYN it *saw*. The difference is the hidden loss.

**Everything Wireshark *could* flag was a reaction from the server:**
- **12 FIN/ACK retransmissions:** the client's final ACK was dropped, so the server kept resending its FIN. One stream needed 3 resends.
- **1 spurious retransmission + 1 D-SACK:** the server resent its last 5 bytes because the client's ACK was dropped. The client answered with a **D-SACK** meaning "I already have this", which proves the resend was unnecessary.
- **Hidden FIN loss:** in stream 15, the client's FIN arrives **0.44 s** after its last ACK. Normally it follows right away. The first FIN was dropped without a trace.

### What the evidence proves / does not prove

| ✅ Proves | ❌ Does not prove |
|---|---|
| Packets from the client were lost, and TCP recovered every time (20/20 HTTP 200) | **Where** the loss happened, from the capture alone. I know it was the client's own queue only because I turned netem on. In a real ticket, the same gaps could come from Wi-Fi, the ISP or the server. |
| SYN loss shows up as gaps of exactly 1, 2 or 3 seconds | **The total number of losses.** Drops before the capture point leave no packets, so Wireshark's 13 retransmissions undercount the real losses. |
| The server resent FINs and data when ACKs didn't arrive, and D-SACK confirmed one resend was unnecessary | Why the server sent 2 duplicate ACKs (frames 29 and 100). They happened, but the cause isn't visible. |

---

## Part 4: Suspicious connections (public PCAP: NetSupport RAT)

**Scenario (from the exercise):** a SOC analyst at a fictional company receives alerts for NetSupport RAT traffic to `93.152.209[.]36:443` and must verify them from a PCAP of the affected Windows host. LAN: `10.11.10.0/24`, domain `theluckyturkey[.]com`, DC `10.11.10.10`.

Capture summary (`capinfos`): 30,182 packets, **2026-11-10 18:19:52 → 20:24:53 UTC** (about 2 h 05 m).
*Note: `capinfos` prints local time by default, so I converted to UTC to match the exercise.*

### Step 1: Triage with statistics

| View | Observation |
|---|---|
| Protocol Hierarchy | TLS = 70.9% of bytes (normal web traffic). LDAP, Kerberos, SMB2 and DCE/RPC = normal Active Directory traffic. **HTML Form URL Encoded: 127 packets** and **Data: 646 packets** stood out as leads. |
| IPv4 Conversations | Every conversation involves `10.11.10.147`, so the PCAP is from one client. |
| TCP Conversations | `10.11.10.147:51487 → 93.152.209[.]36:443`: **one** connection lasting **7,337 s** (nearly the whole capture). 128/128 packets, **36 kB sent vs 7 kB received**, about 39 bit/s. |

A long, low-rate, regular connection where the client sends more than it receives is the classic shape of a **C2 beacon**. Long duration alone isn't proof, though: two Microsoft/CDN connections in the same capture were just as long.

![Suspicious TCP conversations](screenshots/pa4-suspicious-conversations.png)

### Step 2: Look inside the C2 stream

- **Port 443 but no TLS:** `ip.addr == 93.152.209.36 && tls.handshake.type == 1` returns **nothing**. Every real HTTPS session starts with a TLS Client Hello. This one is **plain HTTP on the HTTPS port**.
- **Follow TCP Stream (stream 132):**
  - Request: `POST http://93.152.209[.]36/fakeurl.htm HTTP/1.1`
  - `User-Agent: NetSupport Manager/1.3`
  - Server: `NetSupport Gateway/1.92 (Windows NT)`
  - First body: `CMD=POLL` / `INFO=1` / `ACK=1`. After that: `CMD=ENCD` / `ES=1` / `DATA=<encrypted>`, then a repeated 36-byte keep-alive.
- **Beacon interval:** `ip.addr == 93.152.209.36 && tcp.len > 0` shows a burst of 4 messages, then one POST every **60.0–60.3 s**. That's a timer, not a person.
- **125 POSTs + 2 responses = 127 packets**, which exactly matches the "HTML Form URL Encoded: 127" lead from triage.
- `Conversation completeness: Incomplete, DATA (15)`: no FIN or RST, so the RAT was **still connected when the capture ended**.

![NetSupport C2 stream](screenshots/pa4-suspicious-evidence.png)

### Step 3: Identify the host and the user

| Question | Answer | Evidence |
|---|---|---|
| Start of RAT traffic | **2026-11-10 18:22:07 UTC** | Frame 24672, SYN to `93.152.209[.]36:443` |
| Infected client IP | **10.11.10.147** | Source of all C2 packets; DHCP Option 50 (Requested IP) |
| Client MAC | **00:12:f0:e5:17:43** | Ethernet source; DHCP Option 61 (Client identifier) |
| Host name | **DESKTOP-5OMVI3L** | DHCP Option 12, NBNS registrations (`<00>`, `<20>`), Kerberos computer account `DESKTOP-5OMVI3L$` |
| User account | **edward.winslow** | Kerberos AS-REQ `CNameString` (frames 902, 910), the only account without a `$` |

Detail check: in the hex pane, the host name bytes are `35 4f 4d 56 49 33 4c` = `5 O M V I 3 L`. `4f` is the **letter O**, not a zero (`30`).

✅ All five answers matched the exercise's official answers.

### Step 4: How did it get there? The infection chain

Filter used: `ip.src == 10.11.10.147 && (dns.flags.response == 0 || http.request || tls.handshake.type == 1) && frame.time_relative > 60 && frame.time_relative < 135`

| Time (UTC) | Frame(s) | Event |
|---|---|---|
| 18:21:49.7 | 11072 / 11073 | DNS `vericheckusgo[.]com` → `96.62.224[.]200` (TTL 60 s) |
| 18:21:49.9 | 11078 / 11092 | **PowerShell** `GET /` (User-Agent `…WindowsPowerShell/5.1…`). The response is a **16 KB obfuscated PowerShell script served as `text/html`**. |
| 18:21:52.2 | 11101 | HTTPS to `www.python.org`, about 12 MB in 6.5 s (portable Python) |
| 18:21:59.0 | 19855 / 24634 | `GET /5555.mp4`: a 6 MB "video" |
| 18:22:05.9 | 24668 / 24671 | DNS `dasiiiitt[.]com` → **`93.152.209[.]36`** |
| 18:22:07.5 | 24672 → | **NetSupport RAT** connects **12 ms** after that DNS answer, then beacons every 60 s until the capture ends |

**The first-stage PowerShell script (read in Follow HTTP Stream only, never run):**

| Script behavior | Purpose |
|---|---|
| Base64 `KkNMRUFOKg==` = `*CLEAN*`, compared to the computer name, then quit | Avoid analysis and sandbox machines |
| `GetConsoleWindow` + `ShowWindow(…, 0)` | Hide the PowerShell window from the user |
| Marker `%ProgramData%\.ch_d5855b208b12`, then exit if present | Run once and don't re-infect |
| Large Base64 blob → `%TEMP%\ch_w_<guid>.py` | Drop a hidden Python "worker" script |
| `%LOCALAPPDATA%\.v16c936eb5ae\py-embed\312\python.exe` | Use an **embedded Python 3.12**, which explains the python.org download |
| Obfuscated variable names, strings split into pieces | Make the script harder to read and detect |

**The fake MP4** (MP4 dissector, frame 24634):

| Box | Size | Meaning |
|---|---|---|
| `ftyp` (isom / mp41) | 24 B | Valid MP4 header, so it passes a magic-byte check |
| `moov` | 889 B | Movie metadata |
| `mdat` | **2,024 B** | About 2 KB of actual video |
| `uuid` (custom box) | **6,042,349 B** | About 6 MB of **unknown data**, 99.9% of the file |

### What the evidence proves / does not prove

| ✅ Proves | ❌ Does not prove |
|---|---|
| `10.11.10.147` / DESKTOP-5OMVI3L ran a NetSupport client beaconing to `93.152.209[.]36` every 60 s over **plain HTTP on 443** | **What the attacker did.** The `CMD=ENCD` data is encrypted. |
| The RAT resolved `dasiiiitt[.]com` and connected 12 ms later | **That Edward ran it himself.** His account was logged on, which is not the same as intent. |
| PowerShell fetched an obfuscated script, then a 6 MB file disguised as an MP4, just before the RAT started | **That the MP4's `uuid` box contains the RAT.** This is a strong inference from timing, but I didn't extract it. |
| The script hides its window, avoids "CLEAN" hosts and drops a Python worker that uses embedded Python | **How the user was lured.** "vericheck" plus PowerShell with no browser visit is consistent with a fake-CAPTCHA "ClickFix" lure, but that page isn't in this PCAP. This is a **hypothesis**. |
| | **That the User-Agent is honest.** It's self-reported text. The case is strong because the User-Agent, server banner, 60 s timer and no-TLS-on-443 all agree. |

### Indicators of compromise (defanged)

| Type | Indicator | Role |
|---|---|---|
| Domain | `vericheckusgo[.]com` | First-stage PowerShell script |
| IP | `96.62.224[.]200` | Hosts the script and `5555.mp4` |
| URL | `hxxp://vericheckusgo[.]com/5555.mp4` | Disguised payload container |
| Domain | `dasiiiitt[.]com` | C2 domain |
| IP:port | `93.152.209[.]36:443` (plain HTTP) | NetSupport C2 |
| URL | `hxxp://93.152.209[.]36/fakeurl.htm` | C2 check-in path |
| User-Agent | `NetSupport Manager/1.3` | C2 client |
| Host artifact | `%ProgramData%\.ch_d5855b208b12` | Infection marker |
| Host artifact | `%TEMP%\ch_w_*.py` | Python worker |
| Host artifact | `%LOCALAPPDATA%\.v16c936eb5ae\py-embed\312\` | Embedded Python |

---

## Fix or recommendation

**For the incident in Part 4:**
1. **Contain:** isolate DESKTOP-5OMVI3L from the network. The RAT was still connected at the end of the capture.
2. **Block** the domains, IPs and URLs above at DNS, proxy and firewall.
3. **Reset credentials** for `edward.winslow`, and check for logons from this host to other systems.
4. **Hunt** for the host artifacts above and for `NetSupport Manager` User-Agents across the network.
5. **Detect** HTTP on port 443 with no TLS handshake, PowerShell User-Agents in web logs, and 60-second beacons.
6. **Harden:** enable PowerShell Script Block Logging, restrict PowerShell for standard users, and train users about fake "verification" pages that ask them to paste commands.

**For network troubleshooting (Parts 2–3):** when users report slow connections, look for **1-second gaps before SYNs** and compare client-side timing with the capture. A capture only shows what reached its capture point, so a clean capture does not mean a clean network.

---

## Verification

- **Part 3 cleanup:** `tc qdisc show dev wlan0` returned `qdisc noqueue` (default) after the test, so packet loss was off.
- **Part 4 answers** matched the official exercise answers (5/5).
- **Sanitization:** each lab capture was converted and rewritten before any screenshot was taken:

```bash
editcap -F pcap <capture>.pcapng tmp.pcap
tcprewrite --infile=tmp.pcap --outfile=<capture>-sanitized.pcap \
  --pnat=<LAB_CLIENT_IP>/32:10.0.0.10/32 --enet-mac-seed=7 --fixcsum

# Check: 0 packets may still contain the real IP or MACs
tshark -r <capture>-sanitized.pcap -Y 'ip.addr==<LAB_CLIENT_IP> || eth.addr==<REAL_MAC_1> || eth.addr==<REAL_MAC_2>' | wc -l   # -> 0

# Check: analysis still works after the rewrite
tshark -r part3-retransmissions-sanitized.pcap -Y tcp.analysis.retransmission | wc -l   # -> 13
```

---

## Lessons learned

- **A port is not a protocol.** The C2 used port 443 without TLS.
- **A capture filter selects by address and port, not by application.** Background apps got into my first DNS capture.
- **A capture only shows what passed its capture point.** Lost SYNs were invisible, and timing gaps and client-side measurements revealed them.
- **Check your assumptions against the data.** I expected exponential SYN backoff (1 s, 3 s, 7 s), but the data showed 1 s, 2 s, 3 s. The kernel setting `tcp_syn_linear_timeouts` explained it.
- **Corroborate across protocols.** The host name came from DHCP, NBNS and Kerberos. The C2 was confirmed by User-Agent, server banner, timing and the missing TLS.
- **Separate facts from inferences.** Every part ends with "proves / does not prove".
- **Next time:** capture on a different device (a mirror port or a second machine) to see loss from outside the client, and practice safely extracting and hashing payloads in an isolated VM.

---

## Wireshark filter cheat sheet

| Filter | Use |
|---|---|
| `dns.flags.rcode == 3` | NXDOMAIN responses |
| `tcp.flags == 0x002` | Pure SYNs (one per new connection) |
| `tcp.analysis.flags` | Every TCP problem Wireshark detects |
| `tcp.analysis.retransmission` | Retransmissions |
| `tcp.analysis.duplicate_ack` | Duplicate ACKs |
| `tls.handshake.type == 1` | TLS Client Hello (real HTTPS starts here) |
| `ip.addr == X && tcp.len > 0` | Only packets carrying data (good for spotting beacons) |
| `dns.a == X` | Which domain resolved to IP X |
| `dhcp` | Host name (Option 12) and MAC (Option 61) |
| `nbns` | NetBIOS name registrations |
| `kerberos.CNameString` | Computer (`$`) and user accounts |
| `http.request` | All HTTP requests |

---

## Publishing checklist

- [x] Removed secrets and identifying details (real IP → `10.0.0.10`, MACs randomized, IPv6 kept out, Wi-Fi and host names excluded)
- [x] Verified sanitization with tshark (0 matches for real IP and MACs)
- [x] Added setup instructions and commands
- [x] Checked screenshots and logs (sanitized captures only, Wireshark window only)
- [x] Malicious indicators defanged
- [x] Clearly labeled as a lab project and a public training PCAP

---

## References

- Exercise: malware-traffic-analysis.net, *2026-11-10 Traffic Analysis Exercise "The Lucky Turkey"*: https://www.malware-traffic-analysis.net/2026/11/10/index.html
- Wireshark display filter reference: https://www.wireshark.org/docs/dfref/
