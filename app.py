import argparse
import time
import signal
from scapy.all import sniff, IP, TCP, UDP, wrpcap
import json
from scapy.layers.inet import ICMP

# Global state
captured_packets = []
packet_counts = {
    "TCP": 0,
    "UDP": 0,
    "IP": 0,
    "Other": 0,
    "Total": 0
}
stop_sniffing = False

# Detection state
port_scan_tracker = {}
syn_tracker = {}
icmp_tracker = {}
alerts = []
SUSPICIOUS_PORTS = {23: "Telnet", 445: "SMB", 3389: "RDP", 1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 5432: "PostgreSQL"}
ALERTS_FILE = "alerts.json"

# Save alerts to a file
def save_alerts():
    try:
        with open(ALERTS_FILE, "w") as f:
            json.dump(alerts, f, indent=2)
    except Exception as e:
        print(f"Error saving alerts: {e}")

# Get TCP flags as a string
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

# Packet callback function
def packet_callback(packet):
    try:
        ts = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(packet.time))
        length = len(packet)
        proto = None
        details = []
        info_line = ""

        # Detection variables
        alert_triggered = False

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

            # Rule: Suspicious Ports
            if tcp.dport in SUSPICIOUS_PORTS or tcp.sport in SUSPICIOUS_PORTS:
                port = tcp.dport if tcp.dport in SUSPICIOUS_PORTS else tcp.sport
                alert = {
                    "timestamp": ts,
                    "type": "Suspicious Port",
                    "src": ip.src,
                    "dst": ip.dst,
                    "port": port,
                    "desc": f"Traffic to suspicious port {port} ({SUSPICIOUS_PORTS.get(port, 'Unknown')})"
                }
                alerts.append(alert)
                save_alerts()
                print(f"ALERT: Suspicious Port {port} from {ip.src} to {ip.dst}")
                alert_triggered = True

            # Rule: SYN Flood
            if "SYN" in flags and "ACK" not in flags:
                key = (ip.src, ip.dst)
                now = time.time()
                syn_tracker.setdefault(key, []).append(now)
                # Remove old SYNs (>3s)
                syn_tracker[key] = [t for t in syn_tracker[key] if now - t < 3]
                if len(syn_tracker[key]) > 100:
                    alert = {
                        "timestamp": ts,
                        "type": "SYN Flood",
                        "src": ip.src,
                        "dst": ip.dst,
                        "count": len(syn_tracker[key]),
                        "desc": f"Possible SYN Flood: {len(syn_tracker[key])} SYNs in 3 seconds"
                    }
                    alerts.append(alert)
                    save_alerts()
                    print(f"ALERT: Possible SYN Flood from {ip.src} to {ip.dst} → {len(syn_tracker[key])} SYNs in 3 seconds")
                    alert_triggered = True

            # Rule: Port Scan
            key = ip.src
            now = time.time()
            port_scan_tracker.setdefault(key, []).append((tcp.dport, now))
            # Remove old attempts (>3s)
            port_scan_tracker[key] = [(p, t) for p, t in port_scan_tracker[key] if now - t < 3]
            unique_ports = set(p for p, t in port_scan_tracker[key])
            if len(unique_ports) >= 50:
                alert = {
                    "timestamp": ts,
                    "type": "Port Scan",
                    "src": ip.src,
                    "dst": ip.dst,
                    "ports": list(unique_ports),
                    "desc": f"Possible Port Scan: {len(unique_ports)} ports in 3 seconds"
                }
                alerts.append(alert)
                save_alerts()
                print(f"ALERT: Possible Port Scan from {ip.src} → {len(unique_ports)} ports in 3 seconds")
                alert_triggered = True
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

            # Rule: Suspicious Ports
            if udp.dport in SUSPICIOUS_PORTS or udp.sport in SUSPICIOUS_PORTS:
                port = udp.dport if udp.dport in SUSPICIOUS_PORTS else udp.sport
                alert = {
                    "timestamp": ts,
                    "type": "Suspicious Port",
                    "src": ip.src,
                    "dst": ip.dst,
                    "port": port,
                    "desc": f"Traffic to suspicious port {port} ({SUSPICIOUS_PORTS.get(port, 'Unknown')})"
                }
                alerts.append(alert)
                save_alerts()
                print(f"ALERT: Suspicious Port {port} from {ip.src} to {ip.dst}")
                alert_triggered = True
        elif IP in packet:
            packet_counts["IP"] += 1
            proto = "IP"
            ip = packet[IP]
            details.append(f"[{proto}] {ip.src} -> {ip.dst}")
            details.append(f"Length: {length}")
            info_line = f"IP packet from {ip.src} to {ip.dst}"

        # ICMP Flood / Ping of Death
        if ICMP in packet:
            icmp = packet[ICMP]
            if icmp.type == 8:  # Echo request
                key = ip.src
                now = time.time()
                icmp_tracker.setdefault(key, []).append(now)
                # Remove old requests (>3s)
                icmp_tracker[key] = [t for t in icmp_tracker[key] if now - t < 3]
                if len(icmp_tracker[key]) > 100:
                    alert = {
                        "timestamp": ts,
                        "type": "ICMP Flood",
                        "src": ip.src,
                        "dst": ip.dst,
                        "count": len(icmp_tracker[key]),
                        "desc": f"Possible ICMP Flood: {len(icmp_tracker[key])} echo requests in 3 seconds"
                    }
                    alerts.append(alert)
                    save_alerts()
                    print(f"ALERT: Possible ICMP Flood from {ip.src} → {len(icmp_tracker[key])} echo requests in 3 seconds")
                    alert_triggered = True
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
        # Optionally print alert info
        if alert_triggered:
            print("Alert saved to alerts.json\n")
    except Exception as e:
        print(f"Error processing packet: {e}")

# Signal handler for graceful shutdown
def signal_handler(sig, frame):
    global stop_sniffing
    stop_sniffing = True
    print("\nCtrl+C detected, stopping packet capture...")

# Run the packet sniffer
def run_sniffer(args):
    sniff(prn=packet_callback, store=0, iface=args.iface, filter=args.filter,
          stop_filter=lambda x: stop_sniffing)

if __name__ == "__main__":
    signal.signal(signal.SIGINT, signal_handler)
    parser = argparse.ArgumentParser(description="Advanced Packet Sniffer with Filtering")
    # For ex: sudo python3 app.py --filter "tcp" 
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