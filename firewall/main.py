import json
from scapy.all import IP, TCP, UDP, ICMP
from datetime import datetime

# Load rules from file
def load_rules():
    with open("rules.json", "r") as f:
        return json.load(f)

rules = load_rules()

LOG_FILE = "logs/firewall_log.txt"

def log_packet(action, packet):
    with open(LOG_FILE, "a") as log:
        log.write(f"[{datetime.now()}] {action}: {packet.summary()}\n")

def check_rules(packet):
    try:
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            proto = packet[IP].proto

            # Check IPs
            if src_ip in rules["blocked_ips"] or dst_ip in rules["blocked_ips"]:
                log_packet("BLOCKED (IP)", packet)
                return False

            # Check Protocols
            if proto == 1 and "ICMP" in rules["blocked_protocols"]:
                log_packet("BLOCKED (ICMP)", packet)
                return False

            # Check Ports (TCP/UDP)
            if TCP in packet and packet[TCP].dport in rules["blocked_ports"]:
                log_packet("BLOCKED (PORT)", packet)
                return False
            if UDP in packet and packet[UDP].dport in rules["blocked_ports"]:
                log_packet("BLOCKED (PORT)", packet)
                return False

        # If nothing matched, allow it
        log_packet("ALLOWED", packet)
        return True

    except Exception as e:
        print(f"Error processing packet: {e}")
        return True

def main():
    print("🛡️ Simple Personal Firewall is running...")
    print("Press CTRL + C to stop.\n")

    # Packet sniffing (only 20 packets for demo)
    from scapy.all import sniff
    sniff(prn=lambda pkt: check_rules(pkt), count=20)

if __name__ == "__main__":
    main()
