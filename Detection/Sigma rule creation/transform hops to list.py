import json

file_path = "XXXX\Benign data/1flow_all/int_hops.log"

permited_hops = set()

def main():
    
    with open(file_path, "r") as f:
        for line in f:
            if not line.strip():
                continue

            record = json.loads(line)

            src = record["from"]
            dst = record["current"]    

            permited_hops.add((src, dst))

            src = record["current"]
            dst = record["to"]    

            permited_hops.add((src, dst))

    with open("XXXX\Detection\Sigma rules/permited_hops.json", "w", encoding="utf-8") as f:
        json.dump(list(permited_hops), f)
main()