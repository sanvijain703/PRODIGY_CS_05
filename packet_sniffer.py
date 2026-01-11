"""
=========================================================
Network Packet Analyzer (Educational Use Only)
=========================================================

IMPORTANT:
---------
This program MUST be run inside a Python Virtual Environment (venv),
especially on Kali Linux, to avoid system-wide Python conflicts
(PEP 668 – externally managed environment).

⚠️ ETHICAL USE ONLY:
- Run only on networks you own
- Or networks where you have explicit permission
- Intended for learning packet structure and analysis

Required Library:
-----------------
scapy

Virtual Environment Setup Commands:
-----------------------------------
1. Create a virtual environment:
   python3 -m venv sniffer_env

2. Activate the virtual environment:
   source sniffer_env/bin/activate

3. Install required package:
   pip install scapy

4. Run the program (packet sniffing requires privileges):
   sudo sniffer_env/bin/python packet_sniffer.py

5. Deactivate virtual environment:
   deactivate

=========================================================
"""

from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw


def safe_payload(pkt, max_len=32):
    """
    Safely extract a small payload preview in hex format
    to avoid printing unreadable binary data.
    """
    if pkt.haslayer(Raw):
        data = bytes(pkt[Raw].load)
        return data[:max_len].hex()
    return ""


def analyze_packet(pkt):
    """
    Analyze captured packets and display:
    - Source IP
    - Destination IP
    - Protocol
    - Ports (if applicable)
    - TTL
    - Payload preview
    """
    if not pkt.haslayer(IP):
        return

    ip = pkt[IP]
    proto = "OTHER"
    sport = dport = "-"

    if pkt.haslayer(TCP):
        proto = "TCP"
        sport = pkt[TCP].sport
        dport = pkt[TCP].dport
    elif pkt.haslayer(UDP):
        proto = "UDP"
        sport = pkt[UDP].sport
        dport = pkt[UDP].dport
    elif pkt.haslayer(ICMP):
        proto = "ICMP"

    payload_preview = safe_payload(pkt)

    print(
        f"{proto:<5} "
        f"{ip.src}:{sport} -> {ip.dst}:{dport} "
        f"TTL={ip.ttl} "
        f"Payload(hex)={payload_preview}"
    )


if __name__ == "__main__":
    print("📡 Packet sniffer started (Ctrl+C to stop)")
    print("⚠️ Use only on networks you own or have permission to monitor\n")

    # iface can be specified explicitly (e.g., iface="eth0" or iface="lo")
    sniff(prn=analyze_packet, store=False)
