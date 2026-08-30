# PBL Network Monitoring Tool
# Computer Networks - PBL Activity 1

import argparse
import csv
import datetime as dt
import ipaddress
import json
import os
import platform
import re
import socket
import statistics
import subprocess
import sys
import time
from collections import Counter, deque

try:
    import psutil
except ImportError:
    psutil = None

try:
    from scapy.all import ARP, Ether, conf, sniff, srp
except ImportError:
    ARP = Ether = conf = sniff = srp = None

try:
    import matplotlib.pyplot as plt
except ImportError:
    plt = None


# ============================================================
# GENERAL HELPERS
# ============================================================

def require_library(obj, name):
    if obj is None:
        raise RuntimeError(
            f"{name} is not installed. "
            f"Run: python -m pip install -r requirements.txt"
        )


def now_text():
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def safe_float(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


# ============================================================
# INTERFACE AND SUBNET
# ============================================================

def list_interfaces():
    require_library(psutil, "psutil")

    rows = []

    for name, addresses in psutil.net_if_addrs().items():
        ipv4 = None
        netmask = None
        mac = None

        for addr in addresses:

            if addr.family == socket.AF_INET:
                ipv4 = addr.address
                netmask = addr.netmask

            elif (
                getattr(psutil, "AF_LINK", None) is not None
                and addr.family == psutil.AF_LINK
            ):
                mac = addr.address

        rows.append((name, ipv4, netmask, mac))

    return rows


def select_interface(name=None):

    interfaces = list_interfaces()

    if name:

        for item in interfaces:

            if item[0] == name:

                if not item[1] or not item[2]:
                    raise RuntimeError(
                        f"Interface '{name}' has no usable IPv4 configuration."
                    )

                return item

        raise RuntimeError(
            f"Interface '{name}' was not found."
        )

    # Automatically select a usable non-loopback IPv4 interface
    for item in interfaces:

        if (
            item[1]
            and item[2]
            and not item[1].startswith("127.")
        ):
            return item

    raise RuntimeError(
        "No usable IPv4 interface was detected."
    )


def subnet_info(interface_name=None):

    name, ip, mask, mac = select_interface(interface_name)

    network = ipaddress.ip_network(
        f"{ip}/{mask}",
        strict=False
    )

    hosts = list(network.hosts())

    return {
        "interface": name,
        "ip": ip,
        "netmask": mask,
        "mac": mac,

        "network": str(network.network_address),

        "broadcast": str(network.broadcast_address),

        "first_host":
            str(hosts[0])
            if hosts
            else str(network.network_address),

        "last_host":
            str(hosts[-1])
            if hosts
            else str(network.network_address),

        "host_count": len(hosts),

        # IMPORTANT:
        # This network object will be used by Scapy.
        "network_obj": network
    }


def print_evidence_header(interface_name=None):

    try:

        info = subnet_info(interface_name)

        hostname = socket.gethostname()

        print()
        print("=" * 72)
        print("PBL NETWORK MONITORING TOOL")
        print("=" * 72)

        print(f"Hostname    : {hostname}")
        print(f"Date & Time : {now_text()}")
        print(f"Interface   : {info['interface']}")
        print(f"IPv4        : {info['ip']}")
        print(
            f"Network     : "
            f"{info['network']}/{info['netmask']}"
        )

        print("=" * 72)

    except Exception:

        print(f"Hostname    : {socket.gethostname()}")
        print(f"Date & Time : {now_text()}")


# ============================================================
# GATEWAY DETECTION
# ============================================================

def detect_gateway():

    system = platform.system().lower()

    try:

        if system == "windows":

            out = subprocess.check_output(
                ["route", "print", "-4"],
                text=True,
                errors="ignore"
            )

            for line in out.splitlines():

                parts = line.split()

                if (
                    len(parts) >= 4
                    and parts[0] == "0.0.0.0"
                    and parts[1] == "0.0.0.0"
                ):

                    gateway = parts[2]

                    if re.fullmatch(
                        r"\d+\.\d+\.\d+\.\d+",
                        gateway
                    ):
                        return gateway

        else:

            out = subprocess.check_output(
                ["ip", "route", "show", "default"],
                text=True,
                errors="ignore"
            )

            match = re.search(
                r"default via (\S+)",
                out
            )

            if match:
                return match.group(1)

    except (
        FileNotFoundError,
        subprocess.CalledProcessError,
        PermissionError
    ):
        pass

    return None


# ============================================================
# C1 - INTERFACE TRAFFIC MONITOR
# ============================================================

def traffic_sample(interface_name):

    require_library(psutil, "psutil")

    counters = psutil.net_io_counters(
        pernic=True
    )

    if interface_name not in counters:

        raise RuntimeError(
            f"No traffic counters found for "
            f"interface '{interface_name}'."
        )

    c = counters[interface_name]

    return {
        "time": time.time(),

        "bytes_sent":
            c.bytes_sent,

        "bytes_recv":
            c.bytes_recv,

        "packets_sent":
            c.packets_sent,

        "packets_recv":
            c.packets_recv
    }


def throughput_between(first, second):

    seconds = (
        second["time"]
        - first["time"]
    )

    if seconds <= 0:
        return None

    sent_bps = (
        second["bytes_sent"]
        - first["bytes_sent"]
    ) * 8 / seconds

    recv_bps = (
        second["bytes_recv"]
        - first["bytes_recv"]
    ) * 8 / seconds

    return {

        "interval": seconds,

        "sent_kbps":
            max(
                0.0,
                sent_bps / 1000
            ),

        "recv_kbps":
            max(
                0.0,
                recv_bps / 1000
            ),

        "sent_packets":
            max(
                0,
                second["packets_sent"]
                - first["packets_sent"]
            ),

        "recv_packets":
            max(
                0,
                second["packets_recv"]
                - first["packets_recv"]
            )
    }


def monitor_traffic(
    interface_name,
    interval,
    duration,
    csv_path,
    thresholds
):

    print()
    print(
        f"[C1] Interface Traffic Monitor: "
        f"{interface_name}"
    )

    print(
        "Time                 "
        "TX Kbps    RX Kbps    "
        "TX pkt    RX pkt"
    )

    first = traffic_sample(
        interface_name
    )

    start = time.time()

    with open(
        csv_path,
        "a",
        newline="",
        encoding="utf-8"
    ) as f:

        writer = csv.writer(f)

        if f.tell() == 0:

            writer.writerow([
                "timestamp",
                "interface",
                "tx_kbps",
                "rx_kbps",
                "tx_packets",
                "rx_packets"
            ])

        while (
            time.time() - start
            < duration
        ):

            time.sleep(interval)

            second = traffic_sample(
                interface_name
            )

            rate = throughput_between(
                first,
                second
            )

            if rate is None:

                first = second
                continue

            stamp = now_text()

            print(
                f"{stamp}  "
                f"{rate['sent_kbps']:9.2f}  "
                f"{rate['recv_kbps']:9.2f}  "
                f"{rate['sent_packets']:8d}  "
                f"{rate['recv_packets']:8d}"
            )

            writer.writerow([
                stamp,
                interface_name,
                f"{rate['sent_kbps']:.3f}",
                f"{rate['recv_kbps']:.3f}",
                rate["sent_packets"],
                rate["recv_packets"]
            ])

            f.flush()

            # E1 - Throughput threshold
            for direction, value in [
                ("TX", rate["sent_kbps"]),
                ("RX", rate["recv_kbps"])
            ]:

                if (
                    thresholds.get(
                        "throughput_kbps"
                    ) is not None
                    and value
                    > thresholds[
                        "throughput_kbps"
                    ]
                ):

                    write_alert(
                        csv_path.replace(
                            ".csv",
                            "_alerts.log"
                        ),
                        (
                            f"Throughput {direction} "
                            f"exceeded "
                            f"{thresholds['throughput_kbps']} "
                            f"Kbps: {value:.2f} Kbps"
                        )
                    )

            first = second


# ============================================================
# C2 - LOCAL SUBNET HOST DISCOVERY
# ============================================================

def discover_hosts(interface_name):

    require_library(
        srp,
        "scapy"
    )

    info = subnet_info(
        interface_name
    )

    # IMPORTANT FIX:
    # Use the actual network object / CIDR.
    target = str(
        info["network_obj"]
    )

    print()
    print(
        "[C2] Local Subnet Host Discovery"
    )

    print(
        f"Interface : {info['interface']}"
    )

    print(
        f"IPv4      : {info['ip']}"
    )

    print(
        f"Netmask   : {info['netmask']}"
    )

    print(
        f"Network   : {info['network']}"
    )

    print(
        f"Host range: "
        f"{info['first_host']} - "
        f"{info['last_host']}"
    )

    print()

    try:

        conf.iface = info[
            "interface"
        ]

        packet = (
            Ether(
                dst="ff:ff:ff:ff:ff:ff"
            )
            /
            ARP(
                pdst=target
            )
        )

        answered, _ = srp(
            packet,
            timeout=3,
            verbose=False
        )

    except PermissionError:

        print(
            "Permission error."
        )

        print(
            "Run Command Prompt as "
            "Administrator for ARP discovery."
        )

        return []

    except OSError as exc:

        print(
            f"Network/adapter error: {exc}"
        )

        print(
            "Check that Wi-Fi is connected "
            "and the selected interface is correct."
        )

        return []

    except Exception as exc:

        print(
            f"ARP discovery error: {exc}"
        )

        return []

    results = []

    for _, reply in answered:

        ip = reply.psrc
        mac = reply.hwsrc

        try:

            hostname = socket.gethostbyaddr(
                ip
            )[0]

        except (
            socket.herror,
            socket.gaierror,
            OSError
        ):

            hostname = "Not resolved"

        results.append(
            (
                ip,
                mac,
                hostname
            )
        )

    results.sort(
        key=lambda x:
        ipaddress.ip_address(
            x[0]
        )
    )

    print(
        "IP Address         "
        "MAC Address        "
        "Hostname"
    )

    print(
        "-" * 65
    )

    for ip, mac, hostname in results:

        print(
            f"{ip:18} "
            f"{mac:18} "
            f"{hostname}"
        )

    print()

    print(
        f"Live hosts found: "
        f"{len(results)}"
    )

    return results


# ============================================================
# C3 - REACHABILITY AND LATENCY
# ============================================================

def ping_once(target):

    system = platform.system().lower()

    if system == "windows":

        command = [
            "ping",
            "-n",
            "1",
            "-w",
            "1000",
            target
        ]

    else:

        command = [
            "ping",
            "-c",
            "1",
            "-W",
            "1",
            target
        ]

    start = time.perf_counter()

    try:

        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="ignore",
            timeout=3
        )

        elapsed_ms = (
            time.perf_counter()
            - start
        ) * 1000

        if proc.returncode == 0:

            text = proc.stdout

            match = re.search(
                r"time[=<]\s*([\d.]+)\s*ms",
                text,
                re.I
            )

            rtt = (
                float(match.group(1))
                if match
                else elapsed_ms
            )

            return True, rtt

    except (
        subprocess.SubprocessError,
        OSError
    ):
        pass

    return False, None


def target_stats(samples):

    valid = [
        x for x in samples
        if x is not None
    ]

    total = len(samples)

    loss = (
        (total - len(valid))
        / total
        * 100
        if total
        else 100.0
    )

    if not valid:

        return {
            "min": None,
            "avg": None,
            "max": None,
            "jitter": None,
            "loss": loss
        }

    if len(valid) > 1:

        jitter = statistics.mean(
            abs(
                valid[i]
                - valid[i - 1]
            )
            for i in range(
                1,
                len(valid)
            )
        )

    else:

        jitter = 0.0

    return {

        "min": min(valid),

        "avg":
            statistics.mean(valid),

        "max": max(valid),

        "jitter": jitter,

        "loss": loss
    }


def monitor_reachability(
    targets,
    interval,
    window,
    rounds,
    thresholds,
    alert_log
):

    print()
    print(
        "[C3] Reachability and "
        "Latency Monitor"
    )

    histories = {
        target:
        deque(maxlen=window)
        for target in targets
    }

    print(
        "Target                 "
        "Status   Min ms   Avg ms   "
        "Max ms   Jitter   Loss %"
    )

    for _ in range(rounds):

        for target in targets:

            up, rtt = ping_once(
                target
            )

            histories[
                target
            ].append(rtt)

            s = target_stats(
                histories[target]
            )

            status = (
                "UP"
                if up
                else "DOWN"
            )

            def fmt(v):

                if v is None:
                    return "    ---"

                return f"{v:7.2f}"

            print(
                f"{target:22} "
                f"{status:7} "
                f"{fmt(s['min'])} "
                f"{fmt(s['avg'])} "
                f"{fmt(s['max'])} "
                f"{fmt(s['jitter'])} "
                f"{s['loss']:7.2f}"
            )

            # RTT alert
            if (
                s["avg"] is not None
                and thresholds.get(
                    "rtt_ms"
                ) is not None
                and s["avg"]
                > thresholds[
                    "rtt_ms"
                ]
            ):

                write_alert(
                    alert_log,
                    (
                        f"RTT threshold exceeded "
                        f"for {target}: "
                        f"{s['avg']:.2f} ms"
                    )
                )

            # Packet loss alert
            if (
                thresholds.get(
                    "packet_loss_percent"
                ) is not None
                and s["loss"]
                > thresholds[
                    "packet_loss_percent"
                ]
            ):

                write_alert(
                    alert_log,
                    (
                        f"Packet-loss threshold "
                        f"exceeded for {target}: "
                        f"{s['loss']:.2f}%"
                    )
                )

        time.sleep(interval)


# ============================================================
# C4 - TRAFFIC COMPOSITION ANALYSER
# ============================================================

def classify_packet(pkt):

    try:

        from scapy.layers.inet import (
            IP,
            TCP,
            UDP,
            ICMP
        )

        from scapy.layers.dns import DNS

    except ImportError:

        return "other"

    # ARP
    if (
        ARP is not None
        and pkt.haslayer(ARP)
    ):

        return "ARP"

    # ICMP
    if pkt.haslayer(ICMP):

        return "ICMP"

    # DNS
    if pkt.haslayer(DNS):

        return "DNS"

    # TCP
    if pkt.haslayer(TCP):

        dport = int(
            pkt[TCP].dport
        )

        sport = int(
            pkt[TCP].sport
        )

        if 80 in (sport, dport):

            return "HTTP"

        if 443 in (sport, dport):

            return "HTTPS"

        return "TCP"

    # UDP
    if pkt.haslayer(UDP):

        return "UDP"

    # Other IP
    if pkt.haslayer(IP):

        return "other"

    return "other"


def analyse_packets(
    interface_name,
    count
):

    require_library(
        sniff,
        "scapy"
    )

    from scapy.layers.inet import IP

    print()
    print(
        "[C4] Traffic Composition Analyser"
    )

    print(
        f"Capturing {count} packets "
        f"on {interface_name}..."
    )

    try:

        packets = sniff(
            iface=interface_name,
            count=count,
            store=True
        )

    except PermissionError:

        print(
            "Permission error."
        )

        print(
            "Run Command Prompt as "
            "Administrator for packet capture."
        )

        return None

    except Exception as exc:

        print(
            f"Packet capture error: {exc}"
        )

        return None

    protocol_counts = Counter()

    protocol_bytes = Counter()

    talker_counts = Counter()

    for pkt in packets:

        proto = classify_packet(
            pkt
        )

        protocol_counts[
            proto
        ] += 1

        protocol_bytes[
            proto
        ] += len(pkt)

        if pkt.haslayer(IP):

            talker_counts[
                pkt[IP].src
            ] += len(pkt)

            talker_counts[
                pkt[IP].dst
            ] += len(pkt)

    print()

    print(
        "Protocol       "
        "Packets       Bytes"
    )

    print(
        "-" * 38
    )

    for proto in [
        "TCP",
        "UDP",
        "ICMP",
        "ARP",
        "DNS",
        "HTTP",
        "HTTPS",
        "other"
    ]:

        print(
            f"{proto:10} "
            f"{protocol_counts[proto]:8d} "
            f"{protocol_bytes[proto]:12d}"
        )

    print()

    print(
        "Top talkers by "
        "total observed bytes"
    )

    print(
        "-" * 45
    )

    for ip, total in (
        talker_counts
        .most_common(10)
    ):

        print(
            f"{ip:18} "
            f"{total:12d} bytes"
        )

    return (
        protocol_counts,
        protocol_bytes,
        talker_counts
    )


# ============================================================
# E1 - THRESHOLD ALERTING
# ============================================================

def write_alert(
    path,
    message
):

    stamp = now_text()

    line = (
        f"[{stamp}] ALERT: "
        f"{message}"
    )

    print(line)

    with open(
        path,
        "a",
        encoding="utf-8"
    ) as f:

        f.write(
            line + "\n"
        )


# ============================================================
# E3 - HISTORICAL LOGGING AND CHART
# ============================================================

def chart_history(
    csv_path,
    output_png
):

    require_library(
        plt,
        "matplotlib"
    )

    if not os.path.exists(
        csv_path
    ):

        print(
            f"No history file found: "
            f"{csv_path}"
        )

        return

    times = []
    tx = []
    rx = []

    with open(
        csv_path,
        newline="",
        encoding="utf-8"
    ) as f:

        for row in csv.DictReader(f):

            try:

                times.append(
                    dt.datetime.strptime(
                        row["timestamp"],
                        "%Y-%m-%d %H:%M:%S"
                    )
                )

                tx.append(
                    float(
                        row["tx_kbps"]
                    )
                )

                rx.append(
                    float(
                        row["rx_kbps"]
                    )
                )

            except (
                KeyError,
                ValueError
            ):

                continue

    if not times:

        print(
            "No valid traffic history "
            "is available yet."
        )

        return

    plt.figure(
        figsize=(10, 5)
    )

    plt.plot(
        times,
        tx,
        label="TX Kbps"
    )

    plt.plot(
        times,
        rx,
        label="RX Kbps"
    )

    plt.xlabel(
        "Time"
    )

    plt.ylabel(
        "Throughput (Kbps)"
    )

    plt.title(
        "Network Throughput History"
    )

    plt.legend()

    plt.grid(
        True,
        alpha=0.3
    )

    plt.tight_layout()

    plt.savefig(
        output_png,
        dpi=150
    )

    plt.close()

    print(
        f"Chart created: "
        f"{output_png}"
    )


# ============================================================
# CONFIGURATION
# ============================================================

def load_config(path):

    with open(
        path,
        encoding="utf-8"
    ) as f:

        return json.load(f)


# ============================================================
# MAIN PROGRAM
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description=(
            "Python Network Monitoring Tool "
            "- PBL Activity 1"
        )
    )

    parser.add_argument(
        "--config",
        default="config.json",
        help="Path to configuration JSON"
    )

    parser.add_argument(
        "--list-interfaces",
        action="store_true"
    )

    parser.add_argument(
        "--discover",
        action="store_true"
    )

    parser.add_argument(
        "--traffic",
        action="store_true"
    )

    parser.add_argument(
        "--reachability",
        action="store_true"
    )

    parser.add_argument(
        "--capture",
        action="store_true"
    )

    parser.add_argument(
        "--chart",
        action="store_true"
    )

    args = parser.parse_args()

    require_library(
        psutil,
        "psutil"
    )

    cfg = load_config(
        args.config
    )

    interface_name = (
        cfg.get("interface")
        or None
    )

    thresholds = cfg.get(
        "thresholds",
        {}
    )

    csv_path = cfg.get(
        "history_csv",
        "network_history.csv"
    )

    alert_log = cfg.get(
        "alert_log",
        "alerts.log"
    )

    # PBL evidence information
    print_evidence_header(
        interface_name
    )

    # --------------------------------------------------------
    # LIST INTERFACES
    # --------------------------------------------------------

    if args.list_interfaces:

        print(
            "Interfaces:"
        )

        for (
            name,
            ip,
            mask,
            mac
        ) in list_interfaces():

            print(
                f"{name:30} "
                f"IPv4={ip or '-':15} "
                f"Mask={mask or '-':15} "
                f"MAC={mac or '-'}"
            )

        return

    # --------------------------------------------------------
    # C2
    # --------------------------------------------------------

    if args.discover:

        discover_hosts(
            interface_name
        )

    # --------------------------------------------------------
    # C1
    # --------------------------------------------------------

    if args.traffic:

        selected = select_interface(
            interface_name
        )[0]

        monitor_traffic(

            interface_name=selected,

            interval=safe_float(
                cfg.get(
                    "sample_interval_seconds",
                    2.0
                ),
                2.0
            ),

            duration=safe_float(
                cfg.get(
                    "traffic_duration_seconds",
                    30.0
                ),
                30.0
            ),

            csv_path=csv_path,

            thresholds=thresholds
        )

    # --------------------------------------------------------
    # C3
    # --------------------------------------------------------

    if args.reachability:

        targets = cfg.get(
            "targets",
            []
        )

        if not targets:

            gateway = detect_gateway()

            if gateway:

                targets = [
                    gateway
                ]

            else:

                raise RuntimeError(
                    "No targets configured and "
                    "default gateway could not "
                    "be detected."
                )

        monitor_reachability(

            targets=targets,

            interval=safe_float(
                cfg.get(
                    "ping_interval_seconds",
                    2.0
                ),
                2.0
            ),

            window=int(
                cfg.get(
                    "sliding_window",
                    10
                )
            ),

            rounds=int(
                cfg.get(
                    "ping_rounds",
                    10
                )
            ),

            thresholds=thresholds,

            alert_log=alert_log
        )

    # --------------------------------------------------------
    # C4
    # --------------------------------------------------------

    if args.capture:

        selected = select_interface(
            interface_name
        )[0]

        analyse_packets(

            interface_name=selected,

            count=int(
                cfg.get(
                    "capture_packets",
                    100
                )
            )
        )

    # --------------------------------------------------------
    # E3
    # --------------------------------------------------------

    if args.chart:

        chart_history(

            csv_path,

            cfg.get(
                "chart_png",
                "throughput_history.png"
            )
        )

    # --------------------------------------------------------
    # NO OPTION
    # --------------------------------------------------------

    if not any([
        args.list_interfaces,
        args.discover,
        args.traffic,
        args.reachability,
        args.capture,
        args.chart
    ]):

        parser.print_help()


# ============================================================
# PROGRAM ENTRY
# ============================================================

if __name__ == "__main__":

    try:

        main()

    except KeyboardInterrupt:

        print(
            "\nStopped by user."
        )

    except Exception as exc:

        print(
            f"\nERROR: {exc}"
        )

        print(
            "The program handled the "
            "condition without crashing."
        )

        sys.exit(1)