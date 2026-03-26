import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

file_path_all_hops = PROJECT_ROOT/"Attacks/Logs/gap creation output/int_hops.log"
file_path_sw3_hops = PROJECT_ROOT/"Benign data/1flow_sw3/int_hops.log"

def main():
    discrepancy_found = False
    set_all = []
    with open(file_path_all_hops, "r") as f_all:
        for line in f_all:
            if not line.strip():
                continue
            record = json.loads(line)

            # Remove uid, created by zeek and different each time
            record.pop('uid', None)

            # Remove ts, as it differs per switch
            record.pop('ts', None)
            set_all.append(record)
         
    with open(file_path_sw3_hops, "r") as f_sw1:
        for line in f_sw1:
            if not line.strip():
                continue
            record = json.loads(line)

            # Remove uid, created by zeek and different each time
            record.pop('uid', None)

            # Remove ts, as it differs per switch
            record.pop('ts', None)

            # Ignore reset signal entries
            if record['from'] == '000000000000':
                continue
            if record not in set_all:
                discrepancy_found = True
                print("data not present in second log: ", record)

    if not discrepancy_found:
        print('no discrepancy found in hops')

main()