"""
dnsdetect.py - DNS spoofing detection tool.

Monitors DNS response traffic and flags instances where two different answers
are returned for the same transaction ID (TXID) — a strong indicator of a
DNS spoofing / cache-poisoning attack.

Detection logic:
  - The first response seen for a given TXID is stored.
  - If a second response arrives with a *different* answer IP, the event is
    logged to attack_log.txt and printed to stdout.

Usage:
    sudo python dnsdetect.py [-i <interface>] [-r <tracefile>]

Options:
    -i <interface>   Interface to monitor (default: Scapy default)
    -r <tracefile>   Read from a PCAP file instead of live capture

Requirements:
    pip install scapy
"""

import sys
import time
import argparse
from scapy.all import IP, DNS, DNSQR, DNSRR, conf, get_if_list, get_if_addr, sniff

# TXID -> first DNS response packet seen
seen_responses: dict = {}
LOG_FILE = "attack_log.txt"


def check_packet(packet):
    """Compare each DNS response against the first one seen for that TXID."""
    global seen_responses

    # Flush if the table grows too large (attacker may send junk TXIDs)
    if len(seen_responses) > 100:
        seen_responses.clear()

    if IP not in packet:
        return
    if DNS not in packet or packet[DNS].qr != 1 or DNSRR not in packet:
        return

    txid = packet[DNS].id
    prev = seen_responses.get(txid)

    if prev is None:
        seen_responses[txid] = packet
        return

    # Compare answer IPs
    if prev[DNSRR].rdata == packet[DNSRR].rdata:
        return  # Identical responses — no anomaly

    # Mismatch detected
    ts = time.strftime("%B %d %Y, %H:%M:%S", time.localtime(int(packet.time)))
    domain = packet[DNSQR].qname[:-1].decode("utf-8", errors="replace")

    def collect_ips(pkt):
        return ", ".join(
            str(pkt[DNSRR][i].rdata)
            for i in range(pkt[DNS].ancount)
            if pkt[DNSRR][i].type == 1
        )

    answer1 = collect_ips(packet)
    answer2 = collect_ips(prev)

    log_entry = (
        f"\n\n{ts}"
        f"\nTXID {txid} Request {domain}"
        f"\nAnswer1 [{answer1}]"
        f"\nAnswer2 [{answer2}]"
    )

    with open(LOG_FILE, "a") as f:
        f.write(log_entry)

    print(f"[!] Spoofing detected for {domain}")
    print(f"    TXID     : {txid}")
    print(f"    Answer 1 : {answer1}")
    print(f"    Answer 2 : {answer2}")

    del seen_responses[txid]


def start(args):
    interfaces = get_if_list()
    target_iface = conf.iface

    if args.iface:
        if args.iface not in interfaces:
            print(f"[!] Interface '{args.iface}' not found. Available: {interfaces}")
            sys.exit(1)
        target_iface = args.iface

    bpf_filter = "udp port 53"

    if args.tracefile:
        import os
        if not os.path.isfile(args.tracefile):
            print(f"[!] Tracefile not found: {args.tracefile}")
            sys.exit(1)
        print(f"[*] Reading from tracefile: {args.tracefile}")
        sniff(offline=args.tracefile, filter=bpf_filter, prn=check_packet, store=False)
    else:
        target_ip = get_if_addr(target_iface)
        print(f"[*] Interface  : {target_iface}")
        print(f"[*] Monitoring : {target_ip}")
        print(f"[*] Log file   : {LOG_FILE}")
        print("[*] Listening for DNS responses...")
        sniff(
            iface=target_iface,
            filter=f"udp port 53 and host {target_ip}",
            prn=check_packet,
            store=False,
        )


def main():
    parser = argparse.ArgumentParser(
        description="DNS spoofing detector — flags mismatched TXID responses.",
        conflict_handler="resolve",
    )
    parser.add_argument("-i", dest="iface", type=str, default=None,
                        help="Network interface (default: system default)")
    parser.add_argument("-r", dest="tracefile", type=str, default=None,
                        help="PCAP tracefile to analyse instead of live capture")
    args = parser.parse_args()
    start(args)


if __name__ == "__main__":
    main()
