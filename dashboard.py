"""AI-SOC Sentinel desktop dashboard. Run: python dashboard.py"""
import json, queue, random, subprocess, threading
import tkinter as tk
from tkinter import ttk
from pathlib import Path
from collections import deque
from datetime import datetime, timedelta, timezone
from sklearn.ensemble import IsolationForest

ALERT_FILE = Path(__file__).parent / "wazuh_alerts.json"
CONTAINER = "single-node-wazuh.manager-1"
THRESHOLD, WINDOW, SPRAY_USERS = 3, 120, 3


def parse_alert(line):
    """Return a login event from one Wazuh JSON line, or None."""
    try:
        item = json.loads(line)
        win = item["data"]["win"]
        event_id = str(win["system"]["eventID"])
        data = win.get("eventdata", {})
        user = data.get("targetUserName", "Unknown")
        if event_id not in ("4624", "4625"):
            return None
        # Skip Windows service and machine-account logons
        if data.get("logonType") == "5" or user == "SYSTEM" or user.endswith("$"):
            return None
        return {"username": user, "ip": data.get("ipAddress", "Unknown"),
                "type": "fail" if event_id == "4625" else "success",
                "time": datetime.strptime(item["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z")}
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def follow(queue, stop):
    """Stream new alerts from the Wazuh manager container into a queue."""
    cmd = ["docker", "exec", CONTAINER, "tail", "-n", "0", "-F",
           "/var/ossec/logs/alerts/alerts.json"]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, encoding="utf-8", errors="replace",
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        for line in proc.stdout:
            if stop.is_set():
                break
            if line.startswith(("Error", "error")):
                queue.put(("error", line.strip()))
            event = parse_alert(line)
            if event:
                queue.put(("event", event))
        proc.terminate()
        if not stop.is_set():
            queue.put(("error", "Live feed stopped. Is the Wazuh container running?"))
    except OSError as error:
        queue.put(("error", f"Could not run docker: {error}"))


def _train():
    """Train on SYNTHETIC normal behaviour: a few slow mistakes by one user."""
    rng = random.Random(42)
    rows = []
    for _ in range(1000):
        fails = rng.choices([1, 2, 3], weights=[75, 20, 5])[0]
        gap = WINDOW if fails == 1 else rng.uniform(8, 60)
        rows.append([fails, 1, gap])
    return IsolationForest(contamination=0.02, random_state=42).fit(rows)


MODEL = _train()


def detect(events):
    alerts, recent = {}, {}
    for e in sorted(events, key=lambda x: x["time"]):
        window = recent.setdefault(e["ip"], deque())
        while window and (e["time"] - window[0]["time"]).total_seconds() > WINDOW:
            window.popleft()
        fails = [x for x in window if x["type"] == "fail"]

        def add(kind, count, score=None):
            # One alert per source when several accounts are involved
            many = len({x["username"] for x in [*window, e]}) > 1
            user = "(multiple)" if many and kind in ("AI ANOMALY", "PASSWORD SPRAYING") else e["username"]
            alerts[(kind, e["ip"], user)] = {
                "kind": kind, "ip": e["ip"], "username": user,
                "count": count, "time": e["time"], "score": score}

        same_user = sum(x["username"] == e["username"] for x in fails)
        if e["type"] == "success":
            if same_user >= THRESHOLD:
                add("SUCCESS AFTER FAILURES", same_user)
            window.append(e)
            continue

        window.append(e)
        fails.append(e)
        users = len({x["username"] for x in fails})
        if same_user + 1 >= THRESHOLD:
            add("BRUTE FORCE", same_user + 1)
        if users >= SPRAY_USERS:
            add("PASSWORD SPRAYING", len(fails))
        span = (e["time"] - fails[0]["time"]).total_seconds()
        gap = span / (len(fails) - 1) if len(fails) > 1 else WINDOW
        row = [[len(fails), users, gap]]
        if MODEL.predict(row)[0] == -1:
            add("AI ANOMALY", len(fails), round(float(-MODEL.score_samples(row)[0]), 2))
    return list(alerts.values())


BG, CARD, INK, MUTE, LINE = "#eef1f5", "#ffffff", "#16233a", "#5d6a80", "#dbe0e8"
BAD, OK = "#c22f1d", "#18794e"
state = {"mode": "saved", "events": [], "queue": None, "stop": None, "error": "", "known": set()}


def set_mode(mode):
    if state["stop"]:
        state["stop"].set()
    state.update(mode=mode, events=[], queue=None, stop=None, error="", known=set())
    if mode == "live":
        state.update(queue=queue.Queue(), stop=threading.Event())
        threading.Thread(target=follow, args=(state["queue"], state["stop"]), daemon=True).start()
    elif mode == "demo":
        now = datetime.now(timezone.utc)
        rows = [("analyst", "10.0.0.15", "fail", s) for s in (95, 82, 70, 61)]
        rows += [("analyst", "10.0.0.15", "success", 52), ("maria", "10.0.0.31", "fail", 300)]
        rows += [(u, "203.0.113.9", "fail", 200 - i * 6) for i, u in enumerate(["admin", "root", "test", "guest"])]
        state["events"] = [dict(username=u, ip=i, type=t, time=now - timedelta(seconds=s)) for u, i, t, s in rows]
    elif ALERT_FILE.exists():
        with open(ALERT_FILE, encoding="utf-8") as file:
            state["events"] = [e for e in map(parse_alert, file) if e]
    else:
        state["error"] = "wazuh_alerts.json not found. Choose Live or Demo."
    render()


def clock(t):
    return t.astimezone().strftime("%H:%M:%S")


def table(parent, columns, rows, height):
    tree = ttk.Treeview(parent, columns=columns, show="headings", height=height)
    for c in columns:
        tree.heading(c, text=c, anchor="w")
        tree.column(c, width=120, anchor="w")
    for row in rows:
        tree.insert("", "end", values=row)
    return tree


def heading(text):
    tk.Label(body, text=text, bg=BG, fg=INK, font=("Segoe UI", 12, "bold")).pack(anchor="w", pady=(14, 6))


def render():
    for widget in body.winfo_children():
        widget.destroy()
    events = sorted(state["events"], key=lambda e: e["time"])
    alerts = sorted(detect(events), key=lambda a: a["time"], reverse=True)
    sources = len({a["ip"] for a in alerts})
    title = ("Data unavailable" if state["error"] else
             f"{sources} source{'s need' if sources > 1 else ' needs'} a look" if sources else "Nothing suspicious")
    note = state["error"] or {"saved": "Reading the saved alerts file.",
                              "live": "Live: watching Wazuh for new sign-ins.",
                              "demo": "Made-up sample data."}[state["mode"]]
    tk.Label(body, text=title, bg=BG, fg=BAD if sources else INK, font=("Segoe UI", 22, "bold")).pack(anchor="w")
    tk.Label(body, text=note, bg=BG, fg=MUTE, font=("Segoe UI", 10)).pack(anchor="w")
    for name, button in buttons.items():
        active = name == state["mode"]
        button.config(bg=INK if active else CARD, fg="white" if active else INK)

    heading("Sign-ins by source, last 10 minutes of data (red failed, green succeeded)")
    end = datetime.now(timezone.utc)
    if state["mode"] == "saved" and events:
        end = events[-1]["time"]
    rows = {}
    for e in events:
        if (end - e["time"]).total_seconds() <= 600:
            rows.setdefault(e["ip"], []).append(e)
    canvas = tk.Canvas(body, height=max(1, min(len(rows), 4)) * 34, bg=CARD,
                       highlightthickness=1, highlightbackground=LINE)
    canvas.pack(fill="x")
    width = max(root.winfo_width() - 48, 700)
    if not rows:
        canvas.create_text(14, 17, text="No sign-ins in this period.", anchor="w", fill=MUTE)
    for i, (ip, items) in enumerate(list(rows.items())[-4:]):
        y = i * 34 + 18
        canvas.create_text(14, y, text=ip, anchor="w", fill=INK, font=("Segoe UI", 10))
        canvas.create_line(160, y, width - 20, y, fill=LINE)
        for e in items:
            x = 160 + (width - 180) * max(0, 1 - (end - e["time"]).total_seconds() / 600)
            canvas.create_oval(x - 6, y - 6, x + 6, y + 6, outline="",
                               fill=OK if e["type"] == "success" else BAD)

    heading("Findings")
    table(body, ("Finding", "Account", "Source", "Failures", "AI score", "Time"),
          [(a["kind"].capitalize().replace("Ai ", "AI "), a["username"], a["ip"], a["count"],
            a["score"] or "-", clock(a["time"])) for a in alerts], 5).pack(fill="x")
    heading("Recent sign-ins")
    table(body, ("Time", "Account", "Source", "Result"),
          [(clock(e["time"]), e["username"], e["ip"], "Failed" if e["type"] == "fail" else "Succeeded")
           for e in events[::-1][:100]], 7).pack(fill="both", expand=True)

    keys = {(a["kind"], a["ip"], a["username"]) for a in alerts}
    if state["mode"] == "live" and keys - state["known"]:
        root.bell()
    state["known"] = keys


def poll():
    changed = False
    while state["queue"] and not state["queue"].empty():
        kind, value = state["queue"].get()
        if kind == "event":
            state["events"].append(value)
        else:
            state["error"] = value
        changed = True
    if changed:
        del state["events"][:-2000]
        render()
    root.after(1000, poll)


root = tk.Tk()
root.title("AI-SOC Sentinel")
root.geometry("1050x760")
root.minsize(850, 680)
root.configure(bg=BG)
style = ttk.Style()
style.theme_use("clam")
style.configure("Treeview", rowheight=28, background=CARD, fieldbackground=CARD,
                foreground=INK, bordercolor=LINE, font=("Segoe UI", 10))
style.configure("Treeview.Heading", background=CARD, foreground=MUTE, relief="flat",
                font=("Segoe UI", 10, "bold"))
top = tk.Frame(root, bg=BG)
top.pack(fill="x", padx=24, pady=(16, 10))
tk.Label(top, text="AI-SOC Sentinel", bg=BG, fg=INK, font=("Segoe UI", 12, "bold")).pack(side="left")
buttons = {}
for name in ("demo", "live", "saved"):
    buttons[name] = tk.Button(top, text=name.capitalize(), relief="flat", padx=18, pady=5,
                              cursor="hand2", font=("Segoe UI", 10),
                              command=lambda m=name: set_mode(m))
    buttons[name].pack(side="right", padx=3)
body = tk.Frame(root, bg=BG)
body.pack(fill="both", expand=True, padx=24, pady=(0, 16))
root.update()
set_mode("saved")
poll()
root.mainloop()
