import scapy.all as scapy

# Step 1: Load the pcap and convert to mutable list
packets = list(scapy.rdpcap("XXXX/1flow_all.pcap"))

# Step 2: Parse all packets and modify those which contain mac addres 080000000002 
for i, pkt in enumerate(packets):
    if i > 100:
        if scapy.TCP in pkt and pkt[scapy.TCP].options:
            try:
                new_options = []

                for opt in pkt[scapy.TCP].options:
                    
                    # modify data from node 3 to say it forwards to 5
                    if isinstance(opt, tuple) and opt[0] == 114 and opt[1] == bytes.fromhex("00030800000000020800000000030800000000040000"):
                        # Replace Unknown Option (Kind=114) with new payload
                        new_options.append((114, bytes.fromhex("00030800000000020800000000030800000000070000")))

                    # remove the data from node 4 and add the data from node 5 but altered
                    elif isinstance(opt, tuple) and opt[0] == 114 and opt[1] == bytes.fromhex("00040800000000030800000000040800000000050000"):
                        # Replace Unknown Option (Kind=114) with new payload
                        new_options.append((114, bytes.fromhex("00070800000000030800000000070800000000050000")))

                    # if the commented code below is uncommented, we assume the attacker has control of a node at location > 5, and can hide their presence overall
                    # # remove the original data from node 5 and add the data from node 6
                    elif isinstance(opt, tuple) and opt[0] == 114 and opt[1] == bytes.fromhex("00050800000000040800000000050800000000060000"):
                        # Replace Unknown Option (Kind=114) with new payload
                        new_options.append((114, bytes.fromhex("00050800000000070800000000050800000000060000")))

                    else:
                        new_options.append(opt)

                # store the original timestamp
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
                tcp.payload = pkt[scapy.TCP].payload  # Keep original payload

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

# Step 4: Save the modified PCAP
scapy.wrpcap("XXXX/path_change.pcap", packets)
print("✅ PCAP modified and saved as 'path_change.pcap'")