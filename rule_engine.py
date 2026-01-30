from collections import defaultdict, Counter
from datetime import timedelta

class RuleEngine:
    def __init__(self, config):
        self.config = config
        self.failed_logins = defaultdict(list)
        self.traffic_counter = defaultdict(list)
        self.alerts = []
        self.critical_alerts = []

    def evaluate(self, log):
        ip = log["source_ip"]
        time = log["timestamp"]

        # Firewall BLOCK
        if "BLOCKED" in log["status"]:
            self.critical_alerts.append((time, ip, "Firewall Block"))

        # Blacklisted IP
        if ip in self.config["blacklisted_ips"]:
            self.critical_alerts.append((time, ip, "Blacklisted IP Access"))

        # Failed login
        if log["status"] == "FAIL":
            self.failed_logins[ip].append(time)
            self.failed_logins[ip] = [
                t for t in self.failed_logins[ip]
                if time - t <= timedelta(seconds=self.config["failed_login_window_seconds"])
            ]
            if len(self.failed_logins[ip]) >= self.config["failed_login_threshold"]:
                self.alerts.append((time, ip, "Brute Force Login Attempt"))

        # Traffic spike
        self.traffic_counter[ip].append(time)
        self.traffic_counter[ip] = [
            t for t in self.traffic_counter[ip]
            if time - t <= timedelta(seconds=self.config["traffic_spike_window_seconds"])
        ]
        if len(self.traffic_counter[ip]) >= self.config["traffic_spike_threshold"]:
            self.alerts.append((time, ip, "High Traffic Spike"))

        # Unauthorized endpoint
        for endpoint in self.config["restricted_endpoints"]:
            if endpoint in log["request"]:
                self.alerts.append((time, ip, "Unauthorized Endpoint Access"))

        return
