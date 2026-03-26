import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

file_path_sw1 = PROJECT_ROOT/"Attacks/Logs/phantom node creation output/int_hops.log"

def main():
    discrepancy_found = False
    tuples = []
         
    with open(file_path_sw1, "r") as f_sw1:
        for line in f_sw1:
            if not line.strip():
                continue

            record = json.loads(line)

            for i in tuples:
                if record['from'] in i[0]:
                    if i[1] != record['current']:
                        discrepancy_found = True
                        print('discrepancy found in tuples: ', i, (record['from'], record['current']))
                elif record['current'] in i[1]:
                    if i[0] != record['from']:
                        discrepancy_found = True
                        print('discrepancy found in tuples: ', i, (record['from'], record['current']))
                if record['current'] in i[0]:
                    if i[1] != record['to']:
                        discrepancy_found = True
                        print('discrepancy found in tuples: ', i, (record['current'], record['to']))
                elif record['to'] in i[1]:
                    if i[0] != record['current']:
                        discrepancy_found = True
                        print('discrepancy found in tuples: ', i, (record['current'], record['to']))

            if (record['from'], record['current']) not in tuples:
                tuples.append((record['from'], record['current']))

            if (record['current'], record['to']) not in tuples:
                tuples.append((record['current'], record['to']))

    if not discrepancy_found:
        print('no discrepancy found')
main()