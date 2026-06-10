#!/usr/bin/env python3
from scapy.all import sniff, IP, TCP, UDP, ICMP

print("=" * 55)
print("     BASIC NETWORK SNIFFER — CodeAlpha")
print("=" * 55)
print("  Capturing packets... Press Ctrl+C to stop\n")

packet_count = 0

def packet_callback(packet):
    global packet_count
    packet_count += 1

    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        if TCP in packet:
            proto = "TCP"
        elif UDP in packet:
            proto = "UDP"
        elif ICMP in packet:
            proto = "ICMP"
        else:
            proto = "OTHER"

        print(f"[Packet #{packet_count}]")
        print(f"  Source IP      : {src_ip}")
        print(f"  Destination IP : {dst_ip}")
        print(f"  Protocol       : {proto}")
        print("-" * 40)

sniff(prn=packet_callback, store=False, count=0)
