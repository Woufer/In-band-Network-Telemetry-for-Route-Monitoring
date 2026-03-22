@load base/frameworks/logging
redef LogAscii::use_json = T;


global conn_table: table[conn_id] of connection;
# flow uid
global Connection_ids: set[conn_id];

# Duplicates
global outgoing_MACs: set[string];
global root_MAC: set[string];

# IPs
global IPs: table[conn_id] of vector of string;  

# TCP Option Header identifier
global target_kind: count = 114;

# vector of mac addresses
global unique_MACs: table[conn_id] of set[string]; 

# table containing connection index of tables containing vectors of mac addresses 
global MAC_to_MAC: table[conn_id] of table[string] of set[string];

global uids: set[string];

# Form our log
export {
    redef enum Log::ID += {LOG_Hops, LOG_Paths};

    type Hops_log: record {
        ts: string &log;           
        uid: string &log;        
        orig_h: string &log;       
        orig_p: string &log;       
        resp_h: string &log;       
        resp_p: string &log;   
        packet_type: string &log;
        from: string &log;
        current: string &log;
        to: string &log;    
    };

    type paths_log: record {
        ts: string &log;           
        uid: string &log;        
        orig_h: string &log;      
        orig_p: string &log;       
        resp_h: string &log;     
        resp_p: string &log;  
        path: vector of string &log;
        path_amount: count &log;
    };

    type warning_log: record {
        warning: string &log;
    };
}

# Seperate Function

# Example Payload(4 packets)        
# 00000000000000000800000000010800000000020000, 
# 00010000000000000800000000010800000000020000, 
# 00020800000000010800000000020800000000030000, 
# 00030800000000020800000000030800000000040000

#       From         Current       Next
# 0000 000000000000 080000000001 080000000002 0000
# 0001 000000000000 080000000001 080000000002 0000
# 0002 080000000001 080000000002 080000000003 0000
# 0003 080000000002 080000000003 080000000004 0000

function seperate(data: string): vector of string 
{
    if (|data| < 44)
        return vector("Invalid Length");

    return vector(data[0:4], data[4:16], data[16:28], data[28:40], data[40:44]);
}

# Filter Function

# Data
# "\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x08\\x00\\x00\\x00\\x00\\x01\\x08\\x00\\x00\\x00\\x00\\x02\\x00\\x00"
# Converted to
# 00000000000000000800000000010800000000020000

function filter(data: string): vector of string
{
    local result = "";
    local i = 0;

    while (i <= |data| - 4)
    {
        result += data[i+2:i+4];
        i += 4;
    }

    return seperate(to_lower(result));
}

event zeek_init()
{
    print "[+] Executing Zeek Script [+]";

    # Create a Log file based on info records
    Log::create_stream(LOG_Hops, [$columns=Hops_log, $path="./int_hops"]);
    Log::create_stream(LOG_Paths, [$columns=paths_log, $path="./int_paths"]);
}



event tcp_options(c: connection, is_orig: bool, options: TCP::OptionList)
{
    conn_table[c$id] = c;
    for (i in options) {
        

        # All different connections
        add Connection_ids[c$id];

        # Parse only the target kind
        if ((options[i])$kind == target_kind) {

            add uids[c$uid];
            
            # Dictionary with all Different flows
            if (c$id !in IPs) {
                IPs[c$id] = vector(); 
            }

            # Packet Number
            local packet_num = fmt("%d", c$orig$num_pkts);                

            # Parse the payload
            # MACS = counter - previous - Current - next - padding
            local MACS = filter(escape_string(options[i]$data));
            local received_from = MACS[1];
            local currently_at = MACS[2];
            local sending_to = MACS[3];
            local log = "";
            local ts = network_time();              
            local uid = c$uid;
            local orig_h = c$id$orig_h;
            local orig_p = c$id$orig_p;
            local resp_h = c$id$resp_h;
            local resp_p = c$id$resp_p;
            
            # If it is not a INIT Signal
            if (MACS[0] != "0000") {
                # Save it
                IPs[c$id] += ["Telemetry", fmt("%s",received_from),  fmt("%s",currently_at), fmt("%s",sending_to), fmt("%s",ts), fmt("%s",uid), fmt("%s",orig_h), fmt("%s",orig_p), fmt("%s",resp_h), fmt("%s",resp_p)];
            }
            else {
                # Save it
                IPs[c$id] += ["INIT SIGNAL", fmt("%s",received_from),  fmt("%s",currently_at), fmt("%s",sending_to), fmt("%s",ts), fmt("%s",uid), fmt("%s",orig_h), fmt("%s",orig_p), fmt("%s",resp_h), fmt("%s",resp_p)];
            }
        }
    }
}


event MyWarning(msg: string) {
    local rec: warning_log = [
        $warning = msg
    ];
}

event zeek_done()
{
    # For every different conenction
    for (conn in Connection_ids) {
        # Header for the current connection
        #Log::write(LOG, [$comments=fmt("|-------------- %s --------------|", conn)]);
        
        # Ips[conn] = [INIT, null, log_comment, previous_MAC, current_MAC, next_MAC... INIT, null, log_comment, previous_MAC]
        # If Ips[conn][i] is not null
        # 0 % 4 log the comment
        # 1 % 4 if param == start_MAC (00000000) then create:
        #          Dictionary[n-1] = [00000000, current_MAC[0]... current_MAC[i], last]
        #          Dictionary[n] = [00000000]
        # 2 % 4    Dictionary[1...n] = [00000000, current_MAC[0] ... current_MAC[i]]
        # 3 % 4    last = last_MAC

        # If Ips[conn][i] is null set mod = 0 for the above functionality
        local ind = 0;
        local from: string;
        local current: string;
        local to: string;
        unique_MACs[conn] = set();
        MAC_to_MAC[conn] = table();

        # if the connection not in all connections: error
        if (!(conn in conn_table)) {
            event MyWarning(fmt("Conn not in connections table: %s", conn));
            next;
        }

        local c: connection;
        c = conn_table[conn];

        # if the uid is not in the uids containing option 114: empty log
        if (!(c$uid in uids)) {
            local rec4: paths_log = [
                $ts          = fmt("%s",network_time()), 
                $uid         = fmt("%s",c$uid), 
                $orig_h      = fmt("%s",conn$orig_h),
                $orig_p      = fmt("%s",conn$orig_p),
                $resp_h      = fmt("%s",conn$resp_h),
                $resp_p      = fmt("%s",conn$resp_p),
                $path       = vector(),
                $path_amount = 0
            ];
            Log::write(LOG_Paths, rec4);
            next;
        }

        # if the conn_id is not an index: error
        if (!(conn in IPs)) {
            event MyWarning(fmt("Conn_id not in IPs: %s", conn));
            next;
        }

        while (ind < |IPs[conn]|) {
            from = IPs[conn][ind + 1];
            current = IPs[conn][ind + 2];
            to = IPs[conn][ind + 3];
            local rec: Hops_log = [
                $ts          = IPs[conn][ind + 4],
                $uid         = IPs[conn][ind + 5],
                $orig_h      = IPs[conn][ind + 6],
                $orig_p      = IPs[conn][ind + 7],
                $resp_h      = IPs[conn][ind + 8],
                $resp_p      = IPs[conn][ind + 9],
                $packet_type = IPs[conn][ind],
                $from        = from,
                $current     = current,
                $to          = to
            ];

            
            Log::write(LOG_Hops, rec);            
            # if the to MAC is a not seen before MAC, add it to list of macs and update table
            if (from !in unique_MACs[conn]) {
                add unique_MACs[conn][from];
                if (from !in MAC_to_MAC[conn]){
                    MAC_to_MAC[conn][from] = set();
                }
            }

            # if the current MAC is not in the following table, add it
            if (current !in MAC_to_MAC[conn][from]) {
                add MAC_to_MAC[conn][from][current];
            }

            # if the current MAC is a not seen before MAC, add it to list of macs and update table
            if (current !in unique_MACs[conn]) {
                add unique_MACs[conn][current];
                if (current !in MAC_to_MAC[conn]){
                    MAC_to_MAC[conn][current] = set();
                }
            }

            # if the current MAC is not in the following table, add it
            if (to !in MAC_to_MAC[conn][current]) {
                add MAC_to_MAC[conn][current][to];
            }

            if (current !in outgoing_MACs) {
                add outgoing_MACs[current];
            }

            if (to !in outgoing_MACs) {
                add outgoing_MACs[to];
            } 

            ind += 10;             
        }

        # find the root of the path
        for (unique_MAC in unique_MACs[conn]) {
            if (unique_MAC !in outgoing_MACs) {
                add root_MAC[unique_MAC];
            }
        }
        
        local mac_in_path: string; 
        local next_mac: string;
        # make a vector for the path to keep track of order, a set for uniqueness
        local visited: vector of string;
        local visited_set: set[string];
        local path_counter: count;

        switch |root_MAC| {

            case 0:
                event MyWarning(fmt("No root node found for connection: %s", conn));
                break;

            case 1:
                # obtain the only element in the set
                for (x in root_MAC) {
                    mac_in_path = x;
                }

                # ensure the visited lists are empty for each conn
                visited = vector();
                visited_set = set();
                path_counter = 0;
                
                # while the current MAC has a next and the MAC is not visited before:
                while (mac_in_path in MAC_to_MAC[conn] && |MAC_to_MAC[conn][mac_in_path]| > 0 && !(mac_in_path in visited_set)) {
                    if (|MAC_to_MAC[conn][mac_in_path]| > 1) {
                        event MyWarning(fmt("Multiple paths found in for connection: %s", conn));
                    }

                    # obtain the only element in the set
                    for (x in MAC_to_MAC[conn][mac_in_path]) {
                        if (|MAC_to_MAC[conn][mac_in_path]| > path_counter) {
                            path_counter = |MAC_to_MAC[conn][mac_in_path]|;
                        }
                        next_mac = x;
                    }
                    
                    # add the previous mac to the visited set and vector
                    add visited_set[mac_in_path];
                    visited += mac_in_path;

                    # update the current mac
                    mac_in_path = next_mac;
                }

                # add the last mac to the visited set and vector
                add visited_set[mac_in_path];
                visited += mac_in_path;

                # output the path found
                local rec2: paths_log = [
                        $ts         = IPs[conn][4], 
                        $uid         = IPs[conn][5], 
                        $orig_h      = IPs[conn][6],
                        $orig_p      = IPs[conn][7],
                        $resp_h      = IPs[conn][8],
                        $resp_p      = IPs[conn][9],
                        $path        = visited,
                        $path_amount = path_counter
                    ];
                    Log::write(LOG_Paths, rec2);
                break;

            default: 
                
                for (x in root_MAC) {
                    mac_in_path = x;
                    path_counter = 0;

                    # ensure the visited lists are empty for each conn
                    visited = vector();
                    visited_set = set();

                    # while the current MAC has a next and the MAC is not visited before:
                    while (mac_in_path in MAC_to_MAC[conn] && |MAC_to_MAC[conn][mac_in_path]| > 0 && !(mac_in_path in visited_set)) {
                        if (|MAC_to_MAC[conn][mac_in_path]| > 1) {
                            event MyWarning(fmt("Multiple paths found in for connection: %s", conn));
                        }

                        # obtain the only element in the set
                        for (x in MAC_to_MAC[conn][mac_in_path]) {
                            if (|MAC_to_MAC[conn][mac_in_path]| > path_counter) {
                                path_counter = |MAC_to_MAC[conn][mac_in_path]|;
                            }
                            next_mac = x;
                        }

                        # add the previous mac to the visited set and vector
                        add visited_set[mac_in_path];
                        visited += mac_in_path;

                        # update the current mac
                        mac_in_path = next_mac;
                    }

                    # add the last mac to the visited set and vector
                    add visited_set[mac_in_path];
                    visited += mac_in_path;

                    if (|root_MAC| > path_counter) {
                        path_counter = |root_MAC|;
                    }

                    # output the path found
                    local rec5: paths_log = [
                        $ts         = IPs[conn][4], 
                        $uid         = IPs[conn][5], 
                        $orig_h      = IPs[conn][6],
                        $orig_p      = IPs[conn][7],
                        $resp_h      = IPs[conn][8],
                        $resp_p      = IPs[conn][9],
                        $path        = visited,
                        $path_amount = path_counter
                    ];
                    Log::write(LOG_Paths, rec5);
                    break;
                }
                break;
                            
        }
    }
}


