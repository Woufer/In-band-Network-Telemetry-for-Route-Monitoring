import scapy.all as scapy
import os

# Load the pcap and convert to mutable list
packets = list(scapy.rdpcap("XXXX/1flow_all.pcap"))

# Parse all packets and overwrite all telemetry data with the payload
for i, pkt in enumerate(packets):
    if scapy.TCP in pkt and pkt[scapy.TCP].options:
        try:
            new_options = []

            for opt in pkt[scapy.TCP].options:

                if isinstance(opt, tuple) and opt[0] == 114:
                    
                    # Replace Unknown Option (Kind=114) with new payload that has a different kind
                    payload = os.urandom(22)
                    new_options.append((120, (payload)))
                else:
                    new_options.append(opt)

            # store the original timestamp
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

# Step 4: Save the modified PCAP
scapy.wrpcap("XXXX/overwrite_all_attack.pcap", packets)
print("✅ PCAP modified and saved as 'overwrite_all_attack_2.pcap'")
