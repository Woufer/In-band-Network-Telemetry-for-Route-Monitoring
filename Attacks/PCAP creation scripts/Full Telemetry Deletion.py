import scapy.all as scapy
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

# Load the benign pcap and convert to mutable list
packets = list(scapy.rdpcap(str(PROJECT_ROOT/"Benign data/1flow_all.pcap")))

# Parse all packets, if it contains telemetry data, remove
for i, pkt in enumerate(packets):
    if scapy.TCP in pkt and pkt[scapy.TCP].options:
        try:
            # List used for re-adding tcp options != telemetry data
            new_options = []

            for opt in pkt[scapy.TCP].options:
                
                # If data is telemetry data, do not add to new_options
                if isinstance(opt, tuple) and opt[0] == 114:
                    pass
                
                # If data is not telemetry data, add to new_options to keep old data
                else:
                    new_options.append(opt)
            
            
            # Store the original timestamp per packet
            orig_time = pkt.time

            # Rebuild the TCP layer from fields, which resets dataofs correctly
            tcp = scapy.TCP(
                sport=pkt[scapy.TCP].sport,
                dport=pkt[scapy.TCP].dport,
                seq=pkt[scapy.TCP].seq,
                ack=pkt[scapy.TCP].ack,
                flags=pkt[scapy.TCP].flags,
                options=new_options
            )
            # Keep original payload
            tcp.payload = pkt[scapy.TCP].payload  

            # Re-assign rebuilt TCP into the packet
            pkt[scapy.IP].remove_payload()
            pkt[scapy.IP] /= tcp

            # Clear existing checksums and lengths to force recalculation by Scapy
            del pkt[scapy.IP].len
            del pkt[scapy.IP].chksum
            del pkt[scapy.TCP].chksum

            # Rebuild the full packet to update headers properly
            modified_packet = pkt.__class__(bytes(pkt))
            modified_packet.time = orig_time

            # Replace packet in list
            packets[i] = modified_packet

        except ValueError as e:
            print(f"Error modifying packet {i}: {e}")
            continue

# Save the modified PCAP
scapy.wrpcap(str(PROJECT_ROOT/"Attacks/PCAP output/full_deletion_attack.pcap"), packets)
print("✅ PCAP modified and saved as 'full_deletion_attack.pcap'")
