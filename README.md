# **Network Intrusion Detection \& Alerting System**



A lightweight network intrusion detection system (NIDS) that captures live, groups packets into flows, classifies them, and raises alerts — with a beep, and an optional dashboard — when it sees a port scan or a flow that looks like a known attack type.

Built on the basis of an original research notebook (*Network Intrusion Detection.ipynb*) that trained and compared several models on the CICIDS2017 dataset.



### How it’s carried out:



Several data were used from CICIDS2017 datasets that includes many of the BENIGN incoming flows and some ATTACK too. Based on this data, different classifying models were used for finding out the optimal model to use for detection. Then using *cicflowmeter* input flow is captured and compared with the initial dataset. Then for live detection, two separate python programs are used.

•	*features.py* — defines how a Flow is built from packets and turned into feature values (duration, packet counts, inter-arrival times, etc). Also contains FlowTable, which groups raw packets into flows and decides when a flow is “finished” (FIN/RST seen, 15s of silence, or a 120s timeout).

•	*detect.py* — the live engine. Sniffs an interface, feeds packets through the same FlowTable, scores finished flows with the trained model, and separately watches raw SYN packets for a fast port-scan rule (more than 20 distinct destination ports from one source within 30 seconds). Alerts print to the terminal, beep, and are appended to a *jsonl* file.

And to monitor all these detections more effectively a *Dashboard* is created.



