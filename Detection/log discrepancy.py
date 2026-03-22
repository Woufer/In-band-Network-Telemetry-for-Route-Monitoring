import json

file_path_all_hops = "XXXX\Attacks\Logs/phantom node output/int_hops.log"
file_path_sw3_hops = "XXXX\Benign data/1flow_sw3/int_hops.log"
file_path_all_paths = "XXXX\Attacks\Logs/phantom node output\int_paths.log"
file_path_sw3_paths = "XXXX\Benign data/1flow_sw3/int_paths.log"

def main():
    discrepancy_found = False
    # remove uuid and make set for lookup
    set_all = []
    with open(file_path_all_hops, "r") as f_all:
        for line in f_all:
            if not line.strip():
                continue
            record = json.loads(line)
            # remove uid, created by zeek and different each time
            record.pop('uid', None)
            # remove ts, as it differs per switch
            record.pop('ts', None)
            set_all.append(record)
         
    with open(file_path_sw3_hops, "r") as f_sw1:
        for line in f_sw1:
            if not line.strip():
                continue

            record = json.loads(line)

            # remove uid, created by zeek and different each time
            record.pop('uid', None)
            # remove ts, as it differs per switch
            record.pop('ts', None)

            # ignore reset signal entries
            if record['from'] == '000000000000':
                continue
            
            if record not in set_all:
                discrepancy_found = True
                print("data not present in end result: ", record)

    if not discrepancy_found:
        print('no discrepancy found in hops')

        discrepancy_found = False
    # remove uuid and make set for lookup
    set_all = []
    with open(file_path_all_paths, "r") as f_all:
        for line in f_all:
            if not line.strip():
                continue
            record = json.loads(line)
            # remove uid, created by zeek and different each time
            record.pop('uid', None)
            # remove ts, as it differs per switch
            record.pop('ts', None)
            set_all.append(record)
         
    with open(file_path_sw3_paths, "r") as f_sw:
        for line in f_sw:
            if not line.strip():
                continue

            record = json.loads(line)

            # remove uid, created by zeek and different each time
            record.pop('uid', None)
            # remove ts, as it differs per switch
            record.pop('ts', None)
            
            for path_sw3 in record['path']:
                for path_all in set_all:
                    if path_sw3 not in path_all['path']:
                        discrepancy_found = True
                        print("data not present in end result: ", path_sw3)

    if not discrepancy_found:
        print('no discrepancy found in paths')
main()