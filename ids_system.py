from scapy.all import sniff, IP, TCP, UDP, ICMP

port_scan_counter = {}

def analyze_packet(packet):
    try:
        if not packet.haslayer(IP):
            return

        src_ip = packet[IP].src

        if packet.haslayer(ICMP):
            print(f"[ALERT] ICMP Traffic Detected! Potential Ping Scan from: {src_ip}")

        elif packet.haslayer(TCP):
            dst_port = packet[TCP].dport
            port_scan_counter[src_ip] = port_scan_counter.get(src_ip, 0) + 1
            
            if port_scan_counter[src_ip] > 3:
                print(f"[ALERT] Potential Port Scanning Detected from IP: {src_ip} on port: {dst_port}")
                port_scan_counter[src_ip] = 0

        elif packet.haslayer(UDP):
            print(f"[LOG] UDP Packet captured from: {src_ip}")

    except Exception:
        pass

print("=== Custom Network Intrusion Detection System Active ===")
print("Monitoring live network traffic... Press Ctrl+C to stop.")

sniff(prn=analyze_packet, store=0)