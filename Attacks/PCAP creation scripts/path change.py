import scapy.all as scapy
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

# Load the benign pcap and convert to mutable list
packets = list(scapy.rdpcap(str(PROJECT_ROOT/"Benign data/1flow_all.pcap")))

# Parse all packets after i > 100 and modify those which contain mac addres 080000000004
for i, pkt in enumerate(packets):
    # Simulate a changed path by performing the same actions as for impersonation, but only after 100 packets
    if i > 100:
        if scapy.TCP in pkt and pkt[scapy.TCP].options:
            try:
                new_options = []

                for opt in pkt[scapy.TCP].options:
                    
                    # Modify data from node 3 to say it forwards to 7
                    if isinstance(opt, tuple) and opt[0] == 114 and opt[1] == bytes.fromhex("00030800000000020800000000030800000000040000"):
                        # Replace Unknown Option (Kind=114) with new payload
                        new_options.append((114, bytes.fromhex("00030800000000020800000000030800000000070000")))

                    # Modify data from node 4 to say it belongs to node 7
                    elif isinstance(opt, tuple) and opt[0] == 114 and opt[1] == bytes.fromhex("00040800000000030800000000040800000000050000"):
                        # Replace Unknown Option (Kind=114) with new payload
                        new_options.append((114, bytes.fromhex("00070800000000030800000000070800000000050000")))

                    # Modify data from node 5 to say it received from node 7, simulating node 4 spoofing node 7
                    elif isinstance(opt, tuple) and opt[0] == 114 and opt[1] == bytes.fromhex("00050800000000040800000000050800000000060000"):
                        # Replace Unknown Option (Kind=114) with new payload
                        new_options.append((114, bytes.fromhex("00050800000000070800000000050800000000060000")))

                    else:
                        new_options.append(opt)

                # Store the original timestamp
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
                # Clear existing checksums and lengths to force recalculation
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
scapy.wrpcap(str(PROJECT_ROOT/"Attacks/PCAP output/path_change.pcap"), packets)
print("✅ PCAP modified and saved as 'path_change.pcap'")