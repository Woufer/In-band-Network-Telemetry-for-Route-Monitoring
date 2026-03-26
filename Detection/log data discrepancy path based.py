import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

file_path_all_paths = PROJECT_ROOT/"Attacks/Logs/gap creation output/int_paths.log"
file_path_sw3_paths = PROJECT_ROOT/"Benign data/1flow_sw3/int_paths.log"

def main():
    discrepancy_found = False
    set_all = []
    with open(file_path_all_paths, "r") as f_all:
        for line in f_all:
            if not line.strip():
                continue
            record = json.loads(line)

            # Remove uid, created by zeek and different each time
            record.pop('uid', None)

            # Remove ts, as it differs per switch
            record.pop('ts', None)
            set_all.append(record)
         
    with open(file_path_sw3_paths, "r") as f_sw:
        for line in f_sw:
            if not line.strip():
                continue
            record = json.loads(line)

            # Remove uid, created by zeek and different each time
            record.pop('uid', None)

            # Remove ts, as it differs per switch
            record.pop('ts', None)
            for path_sw3 in record['path']:
                for path_all in set_all:
                    if path_sw3 not in path_all['path']:
                        discrepancy_found = True
                        print("data not present in end result: ", path_sw3)

    if not discrepancy_found:
        print('no discrepancy found in paths')
main()