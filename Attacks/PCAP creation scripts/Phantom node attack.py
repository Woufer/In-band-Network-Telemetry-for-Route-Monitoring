import scapy.all as scapy

# 21 packets with space for tcp options, so 21 nodes can be added in this stream

# Step 1: Load the pcap and convert to mutable list
packets = list(scapy.rdpcap("XXXX/1flow_all.pcap"))

# avoid reusage of mac addresses by mapping to random addresses
def used_macs(local_counter):
    if local_counter == 5:
        local_counter = 17
    elif local_counter == 6:
        local_counter = 18
    return local_counter.to_bytes(2, byteorder='big')
    
error_counter = 0                    
counter = 1
telem_counter = 0
not_seen_1 = True
not_seen_2 = True
not_seen_3 = True
not_seen_4 = True
not_seen_5 = True
filler = bytes.fromhex("08000000") 
zero2 = bytes.fromhex("0000")      

# scenario: attacker is at position 5 and from there wants to add infinite nodes. (position is irrelevant but easier to implement)

# Step 2: Parse all packets and modify those which contain mac addres 080000000002 
for i, pkt in enumerate(packets):
    # update ttl to make the additional hops realistic
    if pkt[scapy.IP].dst == '172.16.0.2':
        pkt[scapy.IP].ttl -= 9
    if scapy.TCP in pkt and pkt[scapy.IP].dst == '172.16.0.2' and pkt[scapy.TCP].flags != 'S':
        try:
            skip_packet = False
            new_options = []
            for opt in pkt[scapy.TCP].options:

                if isinstance(opt, tuple) and opt[0] == 114:
                    continue
                else:
                    new_options.append(opt)

            if telem_counter < 2:
                counter_0 = used_macs(counter - 1)
                counter_1 = used_macs(counter)
                counter_2 = used_macs(counter + 1)
                telem_bytes = used_macs(telem_counter)

                payload = telem_bytes + bytes.fromhex('080000000100') + bytes.fromhex('080000000001') + bytes.fromhex('080000000002') + zero2
                # new_options.insert(0, (114, bytes.fromhex(payload)))
                new_options.insert(0, (114, payload))
                # ensure that the init and the first telem data correspond
                if not telem_counter == 0:
                    counter += 1
                telem_counter += 1

            elif counter == 15:
                counter_0 = used_macs(counter - 1)
                counter_1 = used_macs(counter)
                counter_2 = (6).to_bytes(2, byteorder='big')
                telem_bytes = used_macs(telem_counter)
                payload = telem_bytes + filler + counter_0 + filler + counter_1 + bytes.fromhex('080000000005') + zero2

                new_options.insert(0, (114, payload))

                counter += 1
                telem_counter += 1

            elif counter == 16:
                counter_0 = used_macs(counter - 1)
                counter_1 = used_macs(counter)
                counter_2 = (6).to_bytes(2, byteorder='big')

                payload = bytes.fromhex('0005') + filler + counter_0 + bytes.fromhex('080000000005') + bytes.fromhex('080000000006') + zero2

                new_options.insert(0, (114, payload))

                counter += 1
                telem_counter += 1

            elif counter == 17:
                counter_0 = used_macs(counter - 1)   
                counter_1 = (6).to_bytes(2, byteorder='big')
                counter_2 = (20).to_bytes(2, byteorder='big')
            
                payload = bytes.fromhex('0006') + bytes.fromhex('080000000005')  + bytes.fromhex('080000000006') + bytes.fromhex('080000000200') + zero2

                # new_options.insert(0, (114, bytes.fromhex(payload)))
                new_options.insert(0, (114, payload))

                counter = 1
                telem_counter = 0 

            elif counter < 15:
                counter_0 = used_macs(counter - 1)
                counter_1 = used_macs(counter)
                counter_2 = used_macs(counter + 1)
                telem_bytes = used_macs(telem_counter)

                payload = telem_bytes + filler + counter_0 + filler + counter_1 + filler + counter_2 + zero2

                # new_options.insert(0, (114, bytes.fromhex(payload)))
                new_options.insert(0, (114, payload))
                # ensure that the init and the first telem data correspond
                if not telem_counter == 0:
                    counter += 1
                telem_counter += 1
            
            else:
                raise Exception("impossible case, counter: ", counter)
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
            del pkt[scapy.TCP].dataofs

            # Rebuild the full packet to update headers properly
            modified_packet = pkt.__class__(bytes(pkt))
            modified_packet.time = orig_time

            # Replace packet in list
            packets[i] = modified_packet

        except ValueError as e:
            print(f"Error modifying packet {i}: {e}")
            continue

# Step 4: Save the modified PCAP
scapy.wrpcap("XXXX/phantom_node_attack.pcap", packets)
print("✅ PCAP modified and saved as 'phantom_node_attack.pcap'")