# dns-sentinel

A red/blue DNS toolkit for simulating and detecting DNS spoofing attacks on a local network.

| Tool | Role | Description |
|------|------|-------------|
| `dnsinject.py` | Red team | Sniffs DNS queries and races the legitimate server with a forged reply |
| `dnsdetect.py` | Blue team | Monitors DNS responses and flags mismatched answers for the same TXID |

Both tools are built with [Scapy](https://scapy.net/) and require root/Administrator privileges.

---

## Requirements

```bash
pip install -r requirements.txt
```

Python 3.8+, Linux or macOS (raw socket access required).

---

## dnsinject — DNS Spoofing

Listens for DNS A-record queries and immediately sends a forged response, attempting to win the race against the real DNS server.

### Usage

```bash
# Spoof all A-record queries with the local machine's IP
sudo python dnsinject.py

# Spoof on a specific interface
sudo python dnsinject.py -i eth0

# Spoof only specific domains (ip,hostname pairs)
sudo python dnsinject.py -i eth0 -h hosts.txt
```

### Hostfile format

```
1.2.3.4,example.com
5.6.7.8,target.org
```

See `hosts.example.txt` for a template.

### How it works

1. Sniffs all UDP port 53 traffic on the chosen interface.
2. For each DNS A-record query, crafts a forged response with the correct TXID, flipped QR bit, and the configured spoofed IP.
3. Sends the reply via a Layer-3 socket (faster than Scapy's `send()`) to win the race against the upstream resolver.

---

## dnsdetect — DNS Spoof Detector

Detects DNS spoofing by comparing DNS responses received for the same transaction ID. If two responses arrive with different answer IPs, it logs the event.

### Usage

```bash
# Live detection on the default interface
sudo python dnsdetect.py

# Specify an interface
sudo python dnsdetect.py -i eth0

# Analyse a PCAP capture file
sudo python dnsdetect.py -r capture.pcap
```

### Output

Events are printed to stdout and appended to `attack_log.txt`:

```
[!] Spoofing detected for example.com
    TXID     : 12345
    Answer 1 : 1.2.3.4
    Answer 2 : 93.184.216.34
```

### How it works

1. Stores the first DNS response seen for each TXID.
2. When a second response arrives for the same TXID with a different answer IP, it reports both addresses.
3. The table is periodically flushed to prevent memory growth from junk TXIDs.

---

## Use cases

- **Lab / CTF environments**: Demonstrate and study DNS cache poisoning attacks.
- **Network security training**: Pair the injector and detector in the same controlled environment to see the attack and detection in real time.
- **Forensic analysis**: Run `dnsdetect.py -r` against a PCAP to check historical traffic for spoofing indicators.

---

## Notes

- Both tools must run with root/Administrator privileges (raw socket access).
- Use only on networks you own or have explicit authorisation to test.
- The detector assumes the *first* response seen for a TXID is the spoofed one (attacker wins the race). Flip `Answer1`/`Answer2` if your environment differs.

## License

MIT
