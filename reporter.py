import os
from datetime import datetime
from collections import Counter

def generate_report(logs, alerts, critical_alerts, output_path):
    os.makedirs(output_path, exist_ok=True)

    date = datetime.now().strftime("%Y-%m-%d")
    file_path = os.path.join(
        output_path, f"security_report_{date}.txt"
    )

    threat_counter = Counter([a[2] for a in alerts + critical_alerts])
    ip_counter = Counter([log["source_ip"] for log in logs])

    with open(file_path, "w", encoding="utf-8") as f:
        f.write("=" * 50 + "\n")
        f.write("        DAILY SECURITY ANALYSIS REPORT\n")
        f.write("=" * 50 + "\n\n")

        f.write(f"Report Date       : {date}\n")
        f.write("System            : Enterprise Network Log Analyzer\n")
        f.write("Environment       : Internship Task-4 (SOC Simulation)\n\n")

        f.write("-" * 50 + "\n")
        f.write("SUMMARY\n")
        f.write("-" * 50 + "\n")
        f.write(f"Total Logs Processed     : {len(logs)}\n")
        f.write(f"Unique IP Addresses      : {len(set(ip_counter))}\n")
        f.write(f"Alerts Detected          : {len(alerts)}\n")
        f.write(f"Critical Alerts          : {len(critical_alerts)}\n\n")

        f.write("-" * 50 + "\n")
        f.write("THREAT BREAKDOWN\n")
        f.write("-" * 50 + "\n")
        for threat, count in threat_counter.items():
            f.write(f"{threat:<25}: {count}\n")

        f.write("\n" + "-" * 50 + "\n")
        f.write("TOP SUSPICIOUS IPs\n")
        f.write("-" * 50 + "\n")
        for ip, count in ip_counter.most_common(5):
            f.write(f"{ip:<15} | {'#' * count} ({count})\n")

        if critical_alerts:
            f.write("\n" + "-" * 50 + "\n")
            f.write("BLOCKED / CRITICAL EVENTS\n")
            f.write("-" * 50 + "\n")
            for alert in critical_alerts:
                f.write(f"- {alert[1]} → {alert[2]}\n")

        f.write("\n" + "-" * 50 + "\n")
        f.write("END OF REPORT\n")
        f.write("-" * 50 + "\n")

    print(f"\n✅ Beautified report generated: {file_path}")