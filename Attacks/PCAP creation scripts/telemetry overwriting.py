import scapy.all as scapy
import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

# Load the benign pcap and convert to mutable list
packets = list(scapy.rdpcap(str(PROJECT_ROOT/"Benign data/1flow_all.pcap")))

# Parse all packets and overwrite all telemetry data with the random payload of kind '120'
for i, pkt in enumerate(packets):
    if scapy.TCP in pkt and pkt[scapy.TCP].options:
        try:
            new_options = []

            for opt in pkt[scapy.TCP].options:
                
                # If the options is telemetry data, overwrite
                if isinstance(opt, tuple) and opt[0] == 114:  
                    # Replace telemetry data (option kind=114) with new payload
                    payload = os.urandom(22)
                    new_options.append((120, (payload)))
                else:
                    new_options.append(opt)

            # Store the original timestamp
            orig_time = pkt.time

            # Apply modified options
            pkt[scapy.TCP].options = new_options
            pkt[scapy.TCP].chksum = None  

            # Rebuild the full packet to update headers properly
            modified_packet = pkt.__class__(bytes(pkt))
            modified_packet.time = orig_time

            # Replace packet in list
            packets[i] = modified_packet

        except ValueError as e:
            print(f"Error modifying packet {i}: {e}")
            continue

# Save the modified PCAP
scapy.wrpcap(str(PROJECT_ROOT/"Attacks/PCAP output/telemetry_overwriting.pcap"), packets)
print("✅ PCAP modified and saved as 'telemetry_overwriting.pcap'")
