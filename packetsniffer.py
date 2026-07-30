from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP

packet_count = 0


def process_packet(packet):
    global packet_count

    packet_count += 1

    print("=" * 80)
    print(f"Packet Number : {packet_count}")

    if packet.haslayer(IP):

        src = packet[IP].src
        dst = packet[IP].dst

        protocol = "Other"

        if packet.haslayer(TCP):
            protocol = "TCP"

        elif packet.haslayer(UDP):
            protocol = "UDP"

        elif packet.haslayer(ICMP):
            protocol = "ICMP"

        length = len(packet)

        print(f"Source IP      : {src}")
        print(f"Destination IP : {dst}")
        print(f"Protocol       : {protocol}")
        print(f"Packet Length  : {length} Bytes")

        payload = bytes(packet[IP].payload)

        if payload:
            print("Payload (Hex):")
            print(payload.hex()[:200])      # First 100 bytes in hex
        else:
            print("Payload: None")

    else:
        print("Non-IP Packet")


print("Starting Packet Sniffer...")
print("Press Ctrl + C to Stop\n")

sniff(prn=process_packet, store=False)