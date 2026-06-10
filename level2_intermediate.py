#!/usr/bin/env python3
from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, ARP
from datetime import datetime
from colorama import Fore, init

init(autoreset=True)

print(Fore.CYAN + "=" * 60)
print(Fore.CYAN + "   INTERMEDIATE NETWORK SNIFFER — CodeAlpha")
print(Fore.CYAN + "=" * 60)
print(Fore.YELLOW + f"  Started: {datetime.now().strftime('%H:%M:%S')}")
print(Fore.YELLOW + "  Press Ctrl+C to stop\n")

packet_count = 0

def packet_callback(packet):
    global packet_count
    packet_count += 1
    timestamp = datetime.now().strftime("%H:%M:%S")

    if ARP in packet:
        print(Fore.YELLOW + f"[{timestamp}] ARP  {packet[ARP].psrc} → {packet[ARP].pdst}")
        return

    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        if TCP in packet:
            sp = packet[TCP].sport
            dp = packet[TCP].dport
            port_map = {80:"HTTP",443:"HTTPS",22:"SSH",21:"FTP",53:"DNS"}
            service = port_map.get(dp, port_map.get(sp, ""))
            print(Fore.GREEN + f"[{timestamp}] TCP [{service}]  {src_ip}:{sp} → {dst_ip}:{dp}")

        elif UDP in packet:
            sp = packet[UDP].sport
            dp = packet[UDP].dport
            if DNS in packet and packet[DNS].qr == 0:
                try:
                    query = packet[DNS].qd.qname.decode()
                    print(Fore.CYAN + f"[{timestamp}] DNS Query → {query}")
                except:
                    pass
            else:
                print(Fore.BLUE + f"[{timestamp}] UDP  {src_ip}:{sp} → {dst_ip}:{dp}")

        elif ICMP in packet:
            types = {0:"Echo Reply", 8:"Echo Request"}
            t = types.get(packet[ICMP].type, "ICMP")
            print(Fore.MAGENTA + f"[{timestamp}] ICMP [{t}]  {src_ip} → {dst_ip}")

        if packet.haslayer('Raw'):
            raw = packet['Raw'].load
            decoded = raw[:60].decode('utf-8', errors='ignore').strip()
            if decoded:
                print(Fore.WHITE + f"  ↳ {decoded[:60]}")

        print("-" * 55)

try:
    sniff(prn=packet_callback, store=False, count=0)
except KeyboardInterrupt:
    print(Fore.RED + f"\n[!] Stopped. Total packets: {packet_count}")xx

