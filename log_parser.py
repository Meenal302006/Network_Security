import re
from datetime import datetime

LOG_PATTERN = re.compile(
    r"\[(.*?)\]\s+SRC:(.*?)\s+DST:(.*?)\s+REQ:(.*?)\s+STATUS:(.*?)\s*(USER:(.*))?"
)

def parse_log_line(line):
    match = LOG_PATTERN.search(line)
    if not match:
        return None

    return {
        "timestamp": datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S"),
        "source_ip": match.group(2),
        "destination_ip": match.group(3),
        "request": match.group(4),
        "status": match.group(5),
        "user": match.group(7)
    }
