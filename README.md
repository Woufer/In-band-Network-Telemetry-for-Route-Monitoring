# In-band-Network-Telemetry-for-Route-Monitoring

This repository contains files and tools used in the research: In-band Network Telemetry for Inter-AS Routing Monitoring: Attacks & Detections.
The following sections are based on the directories and files in the root folder of the repository.

## Benign data:
    The folder Benign data contains 4 PCAP files: 1flow_all.pcap, 1flow_sw1.pcap, 1flow_sw2.pcap and 1flow_sw3.pcap. The "1flow" part indicates the amount of flows captured and the suffix indicates at what switch the data was recorded where all indicates the last switch in the path.
    For more explanation of the PCAP data, look into data provisioning in section 3.3 of the paper.
    It is good to notice that 1flow_sw1,2,3 do contain the reset signal whereas 1flow_all does not. This is because the data capture at 1flow_all is located right behind the last switch, which sends the reset signal.
    The data contains 2 flows, this is the way iperf3 works. It initially sends a short "control" flow, and then it starts with the main flow that has been defined by the user.

## Attack simulation:
    To simulate the attacks, the python files located in Attacks/PCAP creation scripts are used.
    Make sure to have the modules Scapy and Pathlib installed which can be done using the command "pip install Scapy", or "pip install Pathlib".
    By running one of the Python files, the benign file located at Benign data/1flow_all.pcap will be modified to simulate the attack and the output is stored at Attacks/PCAP output/{attack name}.pcap

## Logs:
    - Generation
        The file used to generate all logs in this repository is the INT_logging.zeek file. To use this Zeek file, it is recommended to use a Linux machine with Zeek installed. 
        It can be used in Linux by running "zeek -r {PCAP file} INT_logging.zeek" after which the log files int_hops.log and int_paths.log are created in the directory the command was run at.

    - Log files
        The log files consists of a int_hops.log file and a int_paths.log file. The int_hops.log file contains entries based on the data a singular switch appended to the telemetry data whereas the int_paths.log contains entries based on the path found in a flow. The int_paths.log is generated when a connection is established whereas the int_hops.log is only generated if INT data is detected by Zeek. This allows for detection of empty logs in the cases where no telemetry data is detected.
        The log files for all benign data are located at Benign data/{PCAP name} logs. 
        The log files for all attacks are located at Attacks/Logs/{attack name} output.         

## Detection execution:
    The detection methods are located in the "Detection" folder and distinguishable in two methods: via Sigma rules or Python scripts.
    Due to inheritted limitations of Sigma, not all detections could be executed using Sigma and thus the Python scripts were created.

    - Sigma rules
        - Illegal hop
            The folder "Detection/Sigma rule creation" contains 2 files. The "transform hops to list.py" file takes as input a int_hops.log and outputs a json file containing legal hop tuples. The "generate Sigma rule illegal hop.py" file takes as input a json file containing legal hop tuples and the template for the Sigma rule illegal hop found at "Detection/Sigma rules/Sigma_illegal_hop.yml" to create rules using the tuples and based on the template.
        - Empty telemetry data
            In the folder "Detection/Sigma rules" is the file Sigma_empty_telemetry_data.yml which is a Sigma rule based on the absense of data in the int_paths.log. If the variable path_amount is smaller than 1, it triggers.
        - Multiple paths
            In the folder "Detection/Sigma rules" is the file Sigma_multiple_paths.yml. If the variable path_amount is bigger than 1, it triggers.

    - Sigma rule evaluation
        To evaluate the Sigma rules located at "Detection/Sigma rules", convert the rule to a Lucene Query Language query, pipe int_hops.log and int_paths.log files to ElasticSearch and see if Elastic can find results using the query.
        
    - Python scripts
        - Hop discrepancy
            This detection method, located at "Detection/hop data discrepancy.py", looks for discrepancies within a int_hops.log file. If a source destination tuple is new and both the source and destination have not occured in their respective roles, it adds them to a list. If this is not the case, the Python script will output which tuples conflict.  

        - Log discrepancy
            These detection scripts, located at "Detection/log data discrepancy hop based.py" and "Detection/log data discrepancy path based.py", look for discrepancies between two log files. It expects input from the same path but one of the files recorded at an earlier stage. If the data logged at the earlier position in the path is missing the second log, it indicates which entry is missing.

## Additional information
    - Path change
        Path change.py is a file located at "Attacks/PCAP creation scripts" and is a file to indicate what happens during a benign change of path in a flow.
    - Impersonation without spoofing
        Impersonation without spoofing.py is a file located at "Attacks/PCAP creation scripts" and is a file to indicate what happens if an attacker does not spoof the MAC addres and used for testing the hop discrepancy detection method.
    - Multiple paths
        Multiple paths is a detection method created using Sigma and located in "Detection/Sigma rules". The reason it is not named in the paper is because the hop discrepancy also detects this case and more due to the fact that multiple paths imply that a source address is connected to multiple destination addresses.

## Limitations
    The evaluation of the Log discrepancy detection method is executed using the log files based on benign data "1flow_sw3.pcap". This is the case for two reasons: 
        1. because it is hard to simulate the attack realistically at multiple switches
        2. because the output of the log script is the same asides from timestamps regardsless. The log file is based on the hops that are measured at switch 3, which are not changed by any of the attacks evaluated.
