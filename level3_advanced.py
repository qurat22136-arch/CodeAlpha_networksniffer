#!/usr/bin/env python3
from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, ARP
from datetime import datetime
from colorama import Fore, Style, init
from collections import defaultdict
import os, sys

init(autoreset=True)

LOG_FILE = "capture_log.txt"
stats = {"total":0,"tcp":0,"udp":0,"icmp":0,"arp":0,"dns":0,"other":0}
ip_counter   = defaultdict(int)
port_scanner = defaultdict(set)

PORT_SERVICES = {
    20:"FTP-Data",21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",
    53:"DNS",80:"HTTP",110:"POP3",143:"IMAP",443:"HTTPS",
    3306:"MySQL",3389:"RDP",8080:"HTTP-Alt"
}

def banner():
    print(Fore.CYAN + Style.BRIGHT + """
╔══════════════════════════════════════════════════════╗
║       ADVANCED NETWORK SNIFFER — CodeAlpha           ║
║             Kali Linux — Final Version               ║
╚══════════════════════════════════════════════════════╝""")
    print(Fore.YELLOW + f"  [*] Started  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(Fore.YELLOW + f"  [*] Log File : {LOG_FILE}")
    print(Fore.YELLOW +  "  [*] Ctrl+C to stop\n")

def log(msg):
    with open(LOG_FILE, "a") as f:
        f.write(msg + "\n")

def detect_port_scan(src_ip, dst_port):
    port_scanner[src_ip].add(dst_port)
    if len(port_scanner[src_ip]) > 15:
        alert = f"⚠️  PORT SCAN DETECTED from {src_ip} ({len(port_scanner[src_ip])} ports)"
        print(Fore.RED + Style.BRIGHT + alert)
        log("[ALERT] " + alert)

def print_stats():
    print(Fore.CYAN + Style.BRIGHT + "\n╔══════════════════════════════╗")
    print(Fore.CYAN + Style.BRIGHT +   "║      CAPTURE STATISTICS      ║")
    print(Fore.CYAN + Style.BRIGHT +   "╚══════════════════════════════╝")
    print(Fore.WHITE   + f"  Total   : {stats['total']}")
    print(Fore.GREEN   + f"  TCP     : {stats['tcp']}")
    print(Fore.BLUE    + f"  UDP     : {stats['udp']}")
    print(Fore.MAGENTA + f"  ICMP    : {stats['icmp']}")
    print(Fore.YELLOW  + f"  ARP     : {stats['arp']}")
    print(Fore.CYAN    + f"  DNS     : {stats['dns']}")
    print(Fore.WHITE   + f"  Other   : {stats['other']}")
    print(Fore.CYAN + "\n  Top 5 Active IPs:")
    for ip, count in sorted(ip_counter.items(), key=lambda x: x[1], reverse=True)[:5]:
        print(Fore.YELLOW + f"    {ip:>18} → {count} packets")
    print(Fore.GREEN + f"\n  [✓] Log saved: {LOG_FILE}\n")

def packet_callback(packet):
    stats["total"] += 1
    ts = datetime.now().strftime("%H:%M:%S")
    line = ""

    if ARP in packet:
        stats["arp"] += 1
        line = f"[{ts}] ARP  {packet[ARP].psrc} → {packet[ARP].pdst}"
        print(Fore.YELLOW + line)

    elif IP in packet:
        src = packet[IP].src
        dst = packet[IP].dst
        ip_counter[src] += 1
        ip_counter[dst] += 1

        if TCP in packet:
            stats["tcp"] += 1
            sp = packet[TCP].sport
            dp = packet[TCP].dport
            flags = str(packet[TCP].flags)
            svc = PORT_SERVICES.get(dp, PORT_SERVICES.get(sp, ""))
            tag = f"[{svc}]" if svc else ""
            line = f"[{ts}] TCP {tag}  {src}:{sp} → {dst}:{dp}  flags={flags}"
            print(Fore.GREEN + line)
            detect_port_scan(src, dp)
            if packet.haslayer('Raw'):
                raw = packet['Raw'].load[:80].decode('utf-8', errors='ignore').strip()
                if raw:
                    print(Fore.WHITE + f"  ↳ {raw[:80]}")

        elif UDP in packet:
            stats["udp"] += 1
            sp = packet[UDP].sport
            dp = packet[UDP].dport
            if DNS in packet and packet[DNS].qr == 0:
                stats["dns"] += 1
                try:
                    q = packet[DNS].qd.qname.decode()
                    line = f"[{ts}] DNS  {src} → {q}"
                    print(Fore.CYAN + line)
                except:
                    pass
            else:
                line = f"[{ts}] UDP  {src}:{sp} → {dst}:{dp}"
                print(Fore.BLUE + line)

        elif ICMP in packet:
            stats["icmp"] += 1
            types = {0:"Echo Reply",8:"Echo Request",3:"Unreachable",11:"Time Exceeded"}
            t = types.get(packet[ICMP].type, f"Type-{packet[ICMP].type}")
            line = f"[{ts}] ICMP [{t}]  {src} → {dst}"
            print(Fore.MAGENTA + line)

        else:
            stats["other"] += 1
            line = f"[{ts}] OTHER  {src} → {dst}  proto={packet[IP].proto}"
            print(Fore.WHITE + line)

    if line:
        log(line)

if __name__ == "__main__":
    if os.geteuid() != 0:
        print(Fore.RED + "[!] Run as root: sudo python3 level3_advanced.py")
        sys.exit(1)
    banner()
    with open(LOG_FILE, "w") as f:
        f.write(f"Capture Log — {datetime.now()}\n{'='*60}\n")
    try:
        sniff(prn=packet_callback, store=False, count=0)
    except KeyboardInterrupt:
        print_stats()
