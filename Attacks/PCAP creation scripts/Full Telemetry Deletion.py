import scapy.all as scapy

# Step 1: Load the pcap and convert to mutable list
packets = list(scapy.rdpcap("XXXX/1flow_all.pcap"))

# Step 3: Parse all packets and swap the payload only for TCP options = 080000000002 080000000003 080000000004
for i, pkt in enumerate(packets):
    if scapy.TCP in pkt and pkt[scapy.TCP].options:
        try:
            new_options = []

            for opt in pkt[scapy.TCP].options:
                
                if isinstance(opt, tuple) and opt[0] == 114:
                    # Replace Unknown Option (Kind=114) with new payload
                    pass
                    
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
scapy.wrpcap("XXXX/full_deletion_attack.pcap", packets)
print("✅ PCAP modified and saved as 'full_deletion_attack.pcap'")
