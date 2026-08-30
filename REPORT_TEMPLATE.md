# PBL Activity 1 – Project Report
## Development of a Network Monitoring Tool using Python

**Student Name:** BHUT SANJAY  
**Enrollment No.:** 240210107005  
**Division/Batch:** V Division: E  
**Semester:** 5th  
**Academic Year:** 2026-27  
**Subject:** Computer Networks (BE05000171)  
**Faculty:** __________________

> IMPORTANT: Replace every `[FILL]` item with your own measured result. Do not invent measurements.

## 1. Title Page
Use the details above.

## 2. Introduction and Objective
The objective of this micro project is to develop a Python-based network monitoring tool that observes a live network from my own computer. The tool measures interface throughput, discovers live hosts on the local subnet, checks reachability and latency of selected targets, and analyses captured traffic by protocol and IP talkers. I also implemented threshold alerting and historical throughput logging with chart generation.

## 3. Feature List

| Code | Module | Description |
|---|---|---|
| C1 | Interface Traffic Monitor | Samples interface byte counters at fixed intervals and derives TX/RX throughput. |
| C2 | Local Subnet Host Discovery | Derives the local subnet from interface IPv4/netmask and discovers live hosts using ARP. |
| C3 | Reachability and Latency Monitor | Periodically probes configured targets and calculates min/average/max RTT, jitter and packet loss. |
| C4 | Traffic Composition Analyser | Captures packets and reports protocol counts/bytes and top talkers. |
| E1 | Threshold Alerting | Raises alerts and logs timestamped threshold breaches. |
| E3 | Historical Logging and Charting | Stores C1 measurements in CSV and generates a throughput time-series chart. |

## 4. System Requirements
- OS: [FILL]
- Python: [FILL, e.g. 3.12.x]
- Libraries: psutil, scapy, matplotlib
- Privilege: Administrator/root may be required for ARP discovery and packet capture.
- Measurement location: [FILL – hostel Wi-Fi / home Wi-Fi / laboratory LAN]

## 5. Design
Draw a block diagram showing:

User → Configuration → Interface Detection →  
(C1 Traffic Monitor / C2 Host Discovery / C3 Reachability / C4 Packet Analysis) →  
(E1 Alerts + E3 CSV/Chart) → Console / Files

## 6. Sample Code
Include significant portions of `network_monitor.py`, especially:
- `select_interface()`
- `throughput_between()`
- `discover_hosts()`
- `target_stats()`
- `analyse_packets()`
- `chart_history()`

Complete source code may be included as an appendix.

## 7. Screenshots
Insert one genuine screenshot for each implemented module.

### C1 Screenshot
Caption: Interface traffic monitor showing continuously refreshed TX/RX throughput.

### C2 Screenshot
Caption: Local subnet derived from the selected interface and live hosts discovered by ARP.

### C3 Screenshot
Caption: Target reachability table showing UP/DOWN status, RTT statistics, jitter and loss.

### C4 Screenshot
Caption: Protocol-wise packet/byte summary and top talkers from the live capture.

### E1 Screenshot
Caption: Demonstrated threshold alert and timestamped alert log entry.

### E3 Screenshot
Caption: Throughput history chart generated from CSV measurements.

## 8. Code Walkthrough

### Function 1: `throughput_between(first, second)`
**Arguments:** `first` and `second` are two successive traffic-counter samples.  
**Return:** A dictionary containing interval duration, TX/RX Kbps and packet differences.  
**Working:** It subtracts the first byte counter from the second counter and divides the result by the elapsed time. Bytes are converted to bits and then to Kbps.  
**Why chosen:** A rate requires change over time; one cumulative counter alone cannot show instantaneous throughput.

### Function 2: `subnet_info(interface_name=None)`
**Arguments:** Optional interface name.  
**Return:** A dictionary containing IPv4, netmask, network address, broadcast address and usable host range.  
**Working:** It reads the interface IPv4/netmask from the operating system and uses Python's `ipaddress` module to derive the network.  
**Why chosen:** This avoids hard-coded subnet values and makes the tool usable on different networks.

### Function 3: `target_stats(samples)`
**Arguments:** A sliding-window list/deque of RTT samples, where `None` represents a failed probe.  
**Return:** Minimum, average, maximum RTT, jitter and packet-loss percentage.  
**Working:** Valid RTTs are used for min/average/max. Jitter is calculated as the mean absolute difference between successive valid RTT samples. Failed probes contribute to the loss percentage.  
**Why chosen:** A sliding window provides a live view of recent network behaviour rather than only one measurement.

## 9. Observations
Fill these from your genuine run:

- Measurement location: [FILL]
- Selected interface: [FILL]
- Own IPv4: [FILL]
- Netmask: [FILL]
- Derived network: [FILL]
- Live hosts found: [FILL]
- Gateway average RTT: [FILL] ms
- Public DNS average RTT: [FILL] ms
- Website average RTT: [FILL] ms
- Dominant protocol by packet count: [FILL]
- Dominant protocol by byte count: [FILL]
- Top talker IP: [FILL]
- Alert demonstrated: [FILL]

## 10. Limitations and Future Scope
One limitation is that ARP-based discovery only works effectively on the local Layer-2 subnet and may not reveal sleeping hosts or devices that do not respond to ARP. A future version could combine ARP with additional authorised discovery methods.

Another limitation is that packet classification is based on observable protocol/port information; encrypted application payloads cannot be inspected as plaintext. A future version could add richer metadata analysis without decrypting traffic.

## 11. Question–Answer

### Q1. At which layer of the TCP/IP model does each implemented module operate, and which protocol does each module depend on?
**Answer:** C1 mainly observes the network interface and therefore relates to the Network Access/Link layer. It uses operating-system interface counters. C2 works mainly at the Network Access/Link layer using ARP, with IPv4 subnet addressing from the Internet layer. C3 uses the Internet layer (IP/ICMP echo through the operating-system ping utility) and measures RTT to hosts. C4 observes Link/Internet/Transport/Application information from captured frames and packets; it classifies ARP, ICMP, TCP, UDP, DNS, HTTP and HTTPS. E1 depends on the measurements produced by C1/C3, while E3 stores C1 measurements and charts them.

### Q2. Why does your throughput module need two successive samples, and what would go wrong if the sampling interval were made very small?
**Answer:** Throughput is a rate, so the tool needs the change in bytes between two samples and the time between them. With one sample there is only a cumulative counter. If the interval is extremely small, the difference may be tiny and measurement noise, timer overhead and counter granularity can make the calculated rate unstable or less representative.

### Q3. Your host discovery module reports fewer devices than are actually connected. Give two technical reasons why this happens.
**Answer:** First, some devices may be sleeping, powered off, or temporarily not responding to ARP. Second, devices can use filtering, isolation, or other network controls that prevent ARP responses from being observed. Therefore, an ARP sweep is not guaranteed to list every physically connected device.

### Q4. What is the difference between the round-trip time you measure and the one-way propagation delay of the link, and why can your tool not measure the latter?
**Answer:** RTT is the time for a probe to travel from the source to the target and for the response to return. One-way propagation delay is only the forward travel time through the link. Measuring one-way delay accurately requires synchronized clocks or another suitable timing method at both endpoints, which this tool does not control.

### Q5. State one specific limitation of your tool and describe how you would remove it.
**Answer:** A specific limitation is that host discovery can miss devices that do not answer ARP. I would improve it by adding additional authorised discovery methods and repeated scans, while still restricting all scanning to the local subnet.

## 12. References
Use the official documentation/tutorials actually consulted, for example:
- Python documentation – `ipaddress`, `socket`, `subprocess`, `csv`
- psutil documentation
- Scapy documentation
- Matplotlib documentation
