# Kaggle SDN DDoS Dataset Profile Report

## 1. Overview & Dataset Type
* **Shape:** 104,345 rows, 23 columns
* **Dataset Origin:** This dataset is undeniably a **Mininet/Ryu-generated dataset**, as it exclusively contains OpenFlow-native fields such as `packetins`, `Pairflow`, `tx_bytes`, `dur_nsec`, and `flows`. 
* **Deployability:** Because this is not a CICDDoS-style dataset (which relies on deep packet inspection features like TCP Window Size or Header Length that Ryu cannot access), **it is fully deployable in a standard Ryu SDN controller** using `FlowStats` and `PortStats` polling!

## 2. Dataset Characteristics
* **Class Balance:** 
  * Benign (0): 63,561 (61%)
  * Attack (1): 40,784 (39%)
* **Duplicates:** 5,091 duplicate rows exist and will need to be dropped.
* **Missing Values (NaNs):** 
  * `rx_kbps`: 506 NaNs
  * `tot_kbps`: 506 NaNs
* **Grouping Column:** The `dt` column represents chronological time windows or sequence IDs (ranging from ~11,000 to 42,935) and is perfectly suited for grouping/contiguous splitting to prevent data leakage.

## 3. Column Classification

### (a) Computable in Ryu (Runtime)
These features can be extracted or derived directly from OpenFlow `FlowStatsReply`, `PortStatsReply`, and controller state:
* `pktcount`: Total packets matching a flow.
* `bytecount`: Total bytes matching a flow.
* `dur`, `dur_nsec`: Duration of the flow (sec and nanosec).
* `tot_dur`: Total duration across all flows.
* `flows`: Number of active flows in the flow table.
* `packetins`: Controller metric tracking `PacketIn` event frequency.
* `pktperflow`, `byteperflow`, `pktrate`: Calculated derivatives (rates).
* `Pairflow`: Boolean/count indicating bidirectional flow presence.
* `Protocol`: Derived from the IP/Transport header matches.
* `port_no`: The switch port ID.
* `tx_bytes`, `rx_bytes`, `tx_kbps`, `rx_kbps`, `tot_kbps`: Direct PortStats hardware counters.

### (b) NOT Computable
* *None.* Since this dataset was explicitly built from Ryu OpenFlow stats, there are no uncomputable DPI (Deep Packet Inspection) fields here.

### (c) Identifiers / Leakage (Must be Dropped)
These columns do not generalize or they actively leak ground truth:
* `dt`: Timestamp/sequence ID (causes time-based leakage if used as a feature).
* `switch`: The Datapath ID (DPID) of the switch. A model trained on `switch=4` shouldn't fail if deployed on `switch=5`.
* `src`: Source IP address (Identifier).
* `dst`: Destination IP address (Identifier).
* `label`: Ground truth target.
