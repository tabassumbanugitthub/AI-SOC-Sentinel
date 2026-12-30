
import json
from datetime import datetime, timedelta
from collections import defaultdict, deque

FAILURE_THRESHOLD = 3
TIME_WINDOW = 120

events = []

# Read actual Wazuh alerts
with open("wazuh_alerts.json", "r", encoding="utf-8") as file:
    for line in file:
        try:
            alert = json.loads(line)

            rule_id = str(alert.get("rule", {}).get("id", ""))
            win = alert.get("data", {}).get("win", {})
            event_id = str(win.get("system", {}).get("eventID", ""))

            # Keep only Windows failed-login alerts
            if rule_id == "60122" and event_id == "4625":
                details = win.get("eventdata", {})

                timestamp = datetime.fromisoformat(
                    alert["timestamp"]
                )

                events.append({
                    "username": details.get("targetUserName", "Unknown"),
                    "ip": details.get("ipAddress", "Unknown"),
                    "time": timestamp
                })

        except (json.JSONDecodeError, KeyError, ValueError):
            continue

print("Total failed-login alerts found:", len(events))

for event in events:
    print(
        "Username:", event["username"],
        "| IP:", event["ip"],
        "| Time:", event["time"]
    )

# Analyse failed logins by username and IP
events.sort(key=lambda event: event["time"])
attempts = defaultdict(deque)

alert_generated = False

for event in events:
    key = (event["username"], event["ip"])
    current_time = event["time"]

    attempts[key].append(current_time)

    while attempts[key] and (
        current_time - attempts[key][0]
    ).total_seconds() > TIME_WINDOW:
        attempts[key].popleft()

    if len(attempts[key]) >= FAILURE_THRESHOLD:
        print("\n[ALERT] POSSIBLE BRUTE FORCE DETECTED")
        print("Username:", event["username"])
        print("Source IP:", event["ip"])
        print("Failed attempts:", len(attempts[key]))
        print("Time window:", TIME_WINDOW, "seconds")
        print("Risk Level: HIGH")
        print("Recommendation: Investigate the source and review login activity.")
        alert_generated = True
        break

if not alert_generated:
    print("\nNo brute-force pattern detected.")
    print("The threshold was not reached in the available alerts.")
