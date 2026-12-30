
from collections import defaultdict
from datetime import datetime, timedelta

# Detection configuration
FAILURE_THRESHOLD = 5
TIME_WINDOW = 120

# Sample security events
events = [
    {"username": "Sanaa", "ip": "127.0.0.1", "status": "Failed",
     "time": "10:00:00"},
    {"username": "Sanaa", "ip": "127.0.0.1", "status": "Failed",
     "time": "10:00:15"},
    {"username": "Sanaa", "ip": "127.0.0.1", "status": "Failed",
     "time": "10:00:30"},
    {"username": "Sanaa", "ip": "127.0.0.1", "status": "Failed",
     "time": "10:00:45"},
    {"username": "Sanaa", "ip": "127.0.0.1", "status": "Failed",
     "time": "10:01:00"}
]

# Detection
failed_attempts = defaultdict(list)

for event in events:
    if event["status"] == "Failed":
        event_time = datetime.strptime(event["time"], "%H:%M:%S")

        key = (event["username"], event["ip"])
        failed_attempts[key].append(event_time)

        recent = [
            t for t in failed_attempts[key]
            if (event_time - t).total_seconds() <= TIME_WINDOW
        ]

        failed_attempts[key] = recent

        if len(recent) >= FAILURE_THRESHOLD:
            print("\n[ALERT] POSSIBLE BRUTE FORCE DETECTED")
            print("Username:", event["username"])
            print("Source IP:", event["ip"])
            print("Failed attempts:", len(recent))
            print("Risk Level: HIGH")
            print("Recommendation: Investigate the source and review login activity.")
            break
