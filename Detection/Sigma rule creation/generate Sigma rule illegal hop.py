import json

file_path = "XXXX\Detection\Sigma rules/permited_hops.json"

sigma_template = open("XXXX\Detection\Sigma rules/Sigma_illegal_hop.yml").read()
filtered_unique_paths = []

def main():

    with open(file_path, "r") as f:
        for data in f:
            record = json.loads(data)

            for i in range(len(record)):
                src = record[i][0]
                dst = record[i][1]  

                sigma_rule = sigma_template.replace("{{%src_MAC%}}", str(src))
                sigma_rule = sigma_rule.replace("{{%dst_MAC%}}", str(dst))

                try:
                    with open(f"XXXX\Detection\Sigma rules/Sigma_illegal_hop_{src}_{dst}.yml", "w") as g:
                        g.write(sigma_rule)
                        
                except Exception as e:
                    print("error:", e)            

main()