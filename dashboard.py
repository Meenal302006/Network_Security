from collections import Counter

def display_dashboard(logs, alerts, critical_alerts):
    ips = [log["source_ip"] for log in logs]

    print("\n🔐 SECURITY DASHBOARD")
    print("=" * 40)
    print(f"Total Logs Processed : {len(logs)}")
    print(f"Unique IPs           : {len(set(ips))}")
    print(f"Alerts               : {len(alerts)}")
    print(f"Critical Alerts      : {len(critical_alerts)}")

    top_ips = Counter(ips).most_common(5)
    print("\nTop 5 Active IPs:")
    for ip, count in top_ips:
        print(f"  {ip} → {count} requests")
