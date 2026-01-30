import os, json, logging
from modules.log_parser import parse_log_line
from modules.rule_engine import RuleEngine
from modules.dashboard import display_dashboard
from modules.reporter import generate_report

logging.basicConfig(level=logging.INFO)

with open("config.json") as f:
    config = json.load(f)

engine = RuleEngine(config)
logs = []

LOG_DIR = "network_logs"

for file in os.listdir(LOG_DIR):
    with open(os.path.join(LOG_DIR, file)) as f:
        for line in f:
            log = parse_log_line(line)
            if log:
                logs.append(log)
                engine.evaluate(log)

display_dashboard(logs, engine.alerts, engine.critical_alerts)
generate_report(logs, engine.alerts, engine.critical_alerts, "output/reports")
