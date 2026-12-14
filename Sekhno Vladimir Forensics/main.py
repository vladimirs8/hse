"""Разбор двух учебных сетевых дампов с помощью PyShark."""

import csv
import hashlib
import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pyshark
from matplotlib.figure import Figure
from matplotlib.ticker import MaxNLocator
from pyshark.tshark.tshark import TSharkNotFoundException

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
RESULTS = ROOT / "results"
DHCP_TYPES = {"1": "Discover", "2": "Offer", "3": "Request", "5": "ACK"}


def parse_packet(packet):
    """Сохранить общие поля пакета и детали его протокола."""
    timestamp = float(packet.sniff_timestamp)
    moment = datetime.fromtimestamp(timestamp, timezone.utc)
    transport = packet[packet.transport_layer]
    event = {
        "frame": int(packet.number),
        "time_utc": moment.isoformat(timespec="microseconds"),
        "src_ip": packet.ip.src,
        "dst_ip": packet.ip.dst,
        "transport": packet.transport_layer,
        "src_port": int(transport.srcport),
        "dst_port": int(transport.dstport),
        "event": packet.highest_layer,
        "domain": "",
        "details": "",
    }

    if "DHCP" in packet:
        dhcp = packet.dhcp
        code = dhcp.option_dhcp
        event["event"] = "DHCP " + DHCP_TYPES.get(code, code)
        event["details"] = f"xid={dhcp.id}"
        if code in ("2", "5"):
            lease = dhcp.option_ip_address_lease_time
            event["details"] += f", ip={dhcp.ip_your}, lease_s={lease}"
    elif "DNS" in packet:
        dns = packet.dns
        event["domain"] = dns.qry_name
        # В ответах тоже есть имя домена. Различаем их по флагу QR.
        if dns.flags_response in ("0", "False"):
            event["event"] = "DNS query"
            event["details"] = "A" if dns.qry_type == "1" else dns.qry_type
        else:
            event["event"] = "DNS response"
            if dns.flags_rcode == "3":
                event["details"] = "NXDOMAIN"
            else:
                code = f"rcode={dns.flags_rcode}"
                event["details"] = getattr(dns, "a", code)
    elif "TCP" in packet:
        flags = int(packet.tcp.flags, 16)
        names = {2: "SYN", 18: "SYN-ACK", 16: "ACK"}
        event["event"] = "TCP " + names.get(flags, hex(flags))

    return event


def read_capture(path):
    """Читать готовый файл без захвата трафика и разрешения имен."""
    with pyshark.FileCapture(
        str(path), keep_packets=False, custom_parameters=["-n"],
    ) as capture:
        return [parse_packet(p) for p in capture
                if "IP" in p and p.transport_layer in ("TCP", "UDP")]


def count_minutes(events):
    """Считать запросы в каждой минуте дампа, включая пустые минуты."""
    counts = Counter()
    for row in events:
        if row["event"] == "DNS query":
            counts[row["time_utc"][:16]] += 1

    if not events:
        return {}
    first = datetime.fromisoformat(events[0]["time_utc"])
    last = datetime.fromisoformat(events[-1]["time_utc"])
    minute = first.replace(second=0, microsecond=0)
    timeline = {}
    while minute <= last:
        label = minute.strftime("%Y-%m-%dT%H:%M")
        timeline[label] = counts[label]
        minute += timedelta(minutes=1)
    return timeline


def summarize(path, events):
    """Составить сводку по одному файлу без смешивания двух сетей."""
    addresses = set()
    domains = Counter()
    errors = Counter()
    for row in events:
        addresses.update([row["src_ip"], row["dst_ip"]])
        if row["event"] == "DNS query":
            domains[row["domain"]] += 1
        if row["details"] == "NXDOMAIN":
            errors[row["domain"]] += 1

    return {
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "packets": len(events),
        "ip_addresses": sorted(addresses),
        "events": Counter(row["event"] for row in events),
        "dns_queries": sum(domains.values()),
        "queries_by_domain": domains,
        "nxdomain_by_domain": errors,
        "queries_per_minute_utc": count_minutes(events),
    }


def plot_dns(timeline, path):
    """Выделить минуту с наибольшим числом запросов."""
    values = list(timeline.values())
    labels = [time[-5:] for time in timeline]
    peak = max(values, default=0)
    colors = ["#BC542B" if x == peak and x else "#137878" for x in values]
    fig = Figure(figsize=(9, 4.4), layout="constrained")
    ax = fig.subplots()
    bars = ax.bar(labels, values, width=0.62, color=colors)
    ax.bar_label(bars, padding=5, fontsize=12, weight="bold")
    ax.set_ylim(0, peak + 1.3)
    ax.set_title("DNS-запросы по минутам", loc="left", fontsize=17,
                 color="#18334B", weight="bold", pad=15)
    ax.set_title(f"dns_lab.pcap   /   Всего {sum(values)}", loc="right",
                 fontsize=10, color="#475D73", pad=15)
    ax.set_xlabel("Начало минуты (UTC)", labelpad=10)
    ax.set_ylabel("Число запросов", labelpad=10)
    ax.yaxis.set_major_locator(MaxNLocator(integer=True))
    ax.set_axisbelow(True)
    ax.grid(axis="y", color="#E1E9EB")
    for spine in ax.spines.values():
        spine.set_visible(False)
    fig.savefig(path, dpi=160)


def main():
    RESULTS.mkdir(exist_ok=True)
    report = {}
    for filename in ("dhcp.pcapng", "dns_lab.pcap"):
        path = DATA / filename
        if not path.is_file():
            raise SystemExit(f"Отсутствует файл {path}")
        events = read_capture(path)
        if not events:
            raise SystemExit(f"Нет пакетов IPv4 TCP/UDP в {filename}")
        info = summarize(path, events)
        report[filename] = info
        print(f"{filename} | Пакетов {len(events)} | "
              f"DNS-запросов {info['dns_queries']}")
        print("IP:", ", ".join(info["ip_addresses"]))
        print("События:", dict(info["events"]))

        # Номера кадров отсчитываются отдельно в каждом дампе.
        csv_path = RESULTS / f"{path.stem}.csv"
        with csv_path.open("w", encoding="utf-8-sig", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=events[0].keys())
            writer.writeheader()
            writer.writerows(events)

    text = json.dumps(report, ensure_ascii=False, indent=2)
    (RESULTS / "summary.json").write_text(text + "\n", encoding="utf-8")
    timeline = report["dns_lab.pcap"]["queries_per_minute_utc"]
    plot_dns(timeline, RESULTS / "dns.png")
    print("Результаты сохранены в", RESULTS)


if __name__ == "__main__":
    try:
        main()
    except TSharkNotFoundException:
        raise SystemExit("Установите Wireshark с компонентом TShark.")
