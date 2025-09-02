import argparse
import time
import signal
from scapy.all import sniff, IP, TCP, UDP, wrpcap

captured_packets = []
packet_counts = {
    "TCP": 0,
    "UDP": 0,
    "IP": 0,
    "Other": 0,
    "Total": 0
}
stop_sniffing = False

def get_tcp_flags(tcp):
    flags = []
    if tcp.flags & 0x02:
        flags.append("SYN")
    if tcp.flags & 0x10:
        flags.append("ACK")
    if tcp.flags & 0x01:
        flags.append("FIN")
    if tcp.flags & 0x04:
        flags.append("RST")
    if tcp.flags & 0x08:
        flags.append("PSH")
    if tcp.flags & 0x20:
        flags.append("URG")
    return ", ".join(flags) if flags else "None"

def packet_callback(packet):
    try:
        ts = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(packet.time))
        length = len(packet)
        proto = None
        details = []
        info_line = ""

        captured_packets.append(packet)
        packet_counts["Total"] += 1

        if TCP in packet:
            packet_counts["TCP"] += 1
            proto = "TCP"
            ip = packet[IP]
            tcp = packet[TCP]
            flags = get_tcp_flags(tcp)
            details.append(f"[{proto}] {ip.src}:{tcp.sport} -> {ip.dst}:{tcp.dport}")
            details.append(f"Flags: {flags}")
            details.append(f"Length: {length}")
            if tcp.dport == 80 or tcp.sport == 80:
                info_line = "HTTP traffic (web browsing)"
            elif tcp.dport == 443 or tcp.sport == 443:
                info_line = "HTTPS traffic (secure web browsing)"
            elif tcp.dport == 22 or tcp.sport == 22:
                info_line = "SSH traffic (secure shell)"
            elif tcp.dport == 25 or tcp.sport == 25:
                info_line = "SMTP traffic (email)"
            elif tcp.dport == 53 or tcp.sport == 53:
                info_line = "DNS over TCP"
            else:
                info_line = f"TCP packet from {ip.src}:{tcp.sport} to {ip.dst}:{tcp.dport}"
        elif UDP in packet:
            packet_counts["UDP"] += 1
            proto = "UDP"
            ip = packet[IP]
            udp = packet[UDP]
            details.append(f"[{proto}] {ip.src}:{udp.sport} -> {ip.dst}:{udp.dport}")
            details.append(f"Length: {length}")
            if udp.dport == 53 or udp.sport == 53:
                info_line = "DNS query/response"
            elif udp.dport == 67 or udp.sport == 67 or udp.dport == 68 or udp.sport == 68:
                info_line = "DHCP traffic (IP assignment)"
            elif udp.dport == 123 or udp.sport == 123:
                info_line = "NTP traffic (time sync)"
            else:
                info_line = f"UDP packet from {ip.src}:{udp.sport} to {ip.dst}:{udp.dport}"
        elif IP in packet:
            packet_counts["IP"] += 1
            proto = "IP"
            ip = packet[IP]
            details.append(f"[{proto}] {ip.src} -> {ip.dst}")
            details.append(f"Length: {length}")
            info_line = f"IP packet from {ip.src} to {ip.dst}"
        else:
            packet_counts["Other"] += 1
            proto = "Other"
            details.append(f"[{proto}] Length: {length}")
            info_line = "Non-IP packet"

        print(f"Timestamp: {ts}")
        for line in details:
            print(line)
        print(f"Info: {info_line}")
        print()
    except Exception as e:
        print(f"Error processing packet: {e}")

def signal_handler(sig, frame):
    global stop_sniffing
    stop_sniffing = True
    print("\nCtrl+C detected, stopping packet capture...")

def run_sniffer(args):
    sniff(prn=packet_callback, store=0, iface=args.iface, filter=args.filter,
          stop_filter=lambda x: stop_sniffing)

if __name__ == "__main__":
    signal.signal(signal.SIGINT, signal_handler)
    parser = argparse.ArgumentParser(description="Advanced Packet Sniffer with Filtering")
    parser.add_argument('--filter', type=str, default='ip', help='BPF filter string (e.g., "tcp and src port 80 and dst host 192.168.1.10")')
    parser.add_argument('--iface', type=str, default='en0', help='Network interface to sniff on (default: en0)')
    args = parser.parse_args()
    run_sniffer(args)
    print("Packet sniffing stopped by user.")
    if captured_packets:
        wrpcap('captured_packets.pcap', captured_packets)
        print(f"Saved {len(captured_packets)} packets to captured_packets.pcap")
        print("Totals:")
        for key in ["TCP", "UDP", "IP", "Other", "Total"]:
            print(f"{key} packets: {packet_counts[key]}")
    else:
        print("No packets captured.")