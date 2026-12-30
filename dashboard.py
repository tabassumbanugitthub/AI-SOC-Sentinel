
import tkinter as tk
from tkinter import ttk, messagebox
import json
import os
from datetime import datetime, timedelta
from collections import defaultdict, deque

# ==================================================
# AI-SOC SENTINEL | CONFIGURATION
# ==================================================

BG = "#0b1120"
SIDEBAR = "#111a2b"
PANEL = "#172338"
PANEL2 = "#1d2b42"
ACCENT = "#21d4b4"
BLUE = "#568cff"
RED = "#ff5573"
YELLOW = "#ffbf5c"
WHITE = "#edf3ff"
MUTED = "#8494ad"

ALERT_FILE = "wazuh_alerts.json"
THRESHOLD = 3
WINDOW = 120

events = []
alerts = []
demo_mode = False
active_page = "Overview"

# ==================================================
# DATA PROCESSING
# ==================================================

def load_data(demo=False):
    global events, alerts, demo_mode
    demo_mode = demo

    if demo:
        now = datetime.now().astimezone()

        events = [
            {
                "username": "admin",
                "ip": "192.168.1.45",
                "time": now - timedelta(seconds=35)
            },
            {
                "username": "admin",
                "ip": "192.168.1.45",
                "time": now - timedelta(seconds=25)
            },
            {
                "username": "admin",
                "ip": "192.168.1.45",
                "time": now - timedelta(seconds=15)
            },
            {
                "username": "sana",
                "ip": "192.168.1.20",
                "time": now - timedelta(minutes=5)
            }
        ]

    else:
        if not os.path.exists(ALERT_FILE):
            raise FileNotFoundError(
                f"{ALERT_FILE} was not found in the project folder."
            )

        events = []

        with open(ALERT_FILE, "r", encoding="utf-8") as file:
            for line in file:
                try:
                    item = json.loads(line)

                    win = item.get("data", {}).get("win", {})
                    rule_id = str(
                        item.get("rule", {}).get("id", "")
                    )
                    event_id = str(
                        win.get("system", {}).get("eventID", "")
                    )

                    if rule_id == "60122" and event_id == "4625":
                        details = win.get("eventdata", {})

                        events.append({
                            "username": details.get(
                                "targetUserName", "Unknown"
                            ),
                            "ip": details.get(
                                "ipAddress", "Unknown"
                            ),
                            "time": datetime.fromisoformat(
                                item["timestamp"]
                            )
                        })

                except (
                    ValueError,
                    KeyError,
                    json.JSONDecodeError
                ):
                    continue

    events.sort(key=lambda x: x["time"])
    alerts = detect(events)


def detect(data):
    attempts = defaultdict(deque)
    found = {}

    for event in data:
        key = (event["username"], event["ip"])
        current_time = event["time"]

        attempts[key].append(current_time)

        while attempts[key] and (
            current_time - attempts[key][0]
        ).total_seconds() > WINDOW:
            attempts[key].popleft()

        if len(attempts[key]) >= THRESHOLD:
            found[key] = {
                "username": event["username"],
                "ip": event["ip"],
                "count": len(attempts[key]),
                "time": current_time
            }

    return list(found.values())


# ==================================================
# MAIN WINDOW
# ==================================================

root = tk.Tk()
root.title("AI-SOC Sentinel | Security Operations Center")
root.geometry("1250x780")
root.minsize(1050, 680)
root.configure(bg=BG)


# ==================================================
# UI HELPERS
# ==================================================

def label(parent, text, size=10, color=WHITE, bold=False):
    return tk.Label(
        parent,
        text=text,
        font=(
            "Segoe UI",
            size,
            "bold" if bold else "normal"
        ),
        fg=color,
        bg=parent["bg"]
    )


def button(parent, text, command, color=ACCENT):
    return tk.Button(
        parent,
        text=text,
        command=command,
        bg=color,
        fg=BG if color == ACCENT else WHITE,
        activebackground=color,
        activeforeground=WHITE,
        font=("Segoe UI", 9, "bold"),
        relief="flat",
        bd=0,
        padx=13,
        pady=9,
        cursor="hand2"
    )


def section_title(parent, title, subtitle=""):
    label(parent, title, 19, WHITE, True).pack(anchor="w")

    if subtitle:
        label(parent, subtitle, 9, MUTED).pack(
            anchor="w", pady=(4, 12)
        )


def card(parent, title, value, subtitle, color):
    frame = tk.Frame(
        parent,
        bg=PANEL,
        padx=18,
        pady=16
    )
    frame.pack(
        side="left",
        fill="both",
        expand=True,
        padx=6
    )

    tk.Frame(
        frame,
        bg=color,
        height=3
    ).pack(fill="x")

    label(frame, title, 9, MUTED, True).pack(
        anchor="w", pady=(12, 5)
    )

    label(frame, value, 25, WHITE, True).pack(
        anchor="w"
    )

    label(frame, subtitle, 9, color).pack(
        anchor="w", pady=(5, 0)
    )

    return frame


def clear_content():
    for widget in content.winfo_children():
        widget.destroy()


# ==================================================
# LOGIN ACTIVITY CHART
# ==================================================

def draw_chart(canvas):
    canvas.delete("all")

    width = max(canvas.winfo_width(), 400)
    height = max(canvas.winfo_height(), 180)

    canvas.create_text(
        15,
        15,
        text="FAILED LOGINS — EVENT TIMELINE",
        fill=MUTED,
        anchor="nw",
        font=("Segoe UI", 9, "bold")
    )

    counts = [0] * 6

    if events:
        latest = max(e["time"] for e in events)

        for event in events:
            seconds_ago = (
                latest - event["time"]
            ).total_seconds()

            # Six relative time buckets
            index = min(
                5,
                max(0, int(seconds_ago // 60))
            )

            counts[5 - index] += 1

    left = 45
    bottom = height - 30
    chart_height = height - 85
    chart_width = width - 75

    maximum = max(counts + [1])

    for i in range(4):
        y = bottom - i * chart_height / 3

        canvas.create_line(
            left,
            y,
            width - 15,
            y,
            fill="#293850"
        )

    bar_width = min(38, chart_width / 10)
    gap = (chart_width - 6 * bar_width) / 7

    for i, count in enumerate(counts):
        x = left + gap + i * (bar_width + gap)

        bar_height = (
            count / maximum
        ) * chart_height

        if count > 0:
            canvas.create_rectangle(
                x,
                bottom - bar_height,
                x + bar_width,
                bottom,
                fill=ACCENT,
                outline=""
            )

        canvas.create_text(
            x + bar_width / 2,
            bottom + 12,
            text=f"-{5-i}m" if i < 5 else "Now",
            fill=MUTED,
            font=("Segoe UI", 8)
        )


# ==================================================
# APPLICATION LAYOUT
# ==================================================

sidebar = tk.Frame(
    root,
    bg=SIDEBAR,
    width=220
)
sidebar.pack(side="left", fill="y")
sidebar.pack_propagate(False)

main = tk.Frame(root, bg=BG)
main.pack(side="left", fill="both", expand=True)

topbar = tk.Frame(
    main,
    bg=SIDEBAR,
    height=65
)
topbar.pack(fill="x")
topbar.pack_propagate(False)

content = tk.Frame(main, bg=BG)
content.pack(
    fill="both",
    expand=True,
    padx=25,
    pady=22
)


# ==================================================
# SIDEBAR
# ==================================================

brand = tk.Frame(sidebar, bg=SIDEBAR)
brand.pack(fill="x", padx=18, pady=24)

label(brand, "◈  AI-SOC", 20, ACCENT, True).pack(
    anchor="w"
)

label(brand, "SENTINEL", 10, WHITE, True).pack(
    anchor="w", padx=34
)

label(
    sidebar,
    "MAIN MENU",
    8,
    MUTED,
    True
).pack(anchor="w", padx=20, pady=(20, 10))

nav_buttons = {}


# ==================================================
# TOP BAR
# ==================================================

top_left = tk.Frame(topbar, bg=SIDEBAR)
top_left.pack(side="left", padx=22, pady=15)

page_heading = label(
    top_left,
    "Security Overview",
    14,
    WHITE,
    True
)
page_heading.pack(anchor="w")

top_right = tk.Frame(topbar, bg=SIDEBAR)
top_right.pack(side="right", padx=20, pady=12)

status = label(
    top_right,
    "● LOCAL DATA",
    9,
    ACCENT,
    True
)
status.pack(side="left", padx=12)


# ==================================================
# TABLE
# ==================================================

def make_table(parent, height=8):
    columns = (
        "username",
        "ip",
        "time",
        "status"
    )

    table = ttk.Treeview(
        parent,
        columns=columns,
        show="headings",
        height=height
    )

    definitions = [
        ("username", "USERNAME", 150),
        ("ip", "SOURCE IP", 170),
        ("time", "TIMESTAMP", 220),
        ("status", "DETECTION STATUS", 200)
    ]

    for column, title, width in definitions:
        table.heading(column, text=title)
        table.column(column, width=width)

    table.tag_configure(
        "alert",
        foreground=RED
    )

    table.tag_configure(
        "normal",
        foreground=WHITE
    )

    table.pack(fill="both", expand=True)

    return table


def fill_table(table):
    for row in table.get_children():
        table.delete(row)

    alert_keys = {
        (a["username"], a["ip"])
        for a in alerts
    }

    for event in events:
        key = (
            event["username"],
            event["ip"]
        )

        risky = key in alert_keys

        table.insert(
            "",
            "end",
            values=(
                event["username"],
                event["ip"],
                event["time"].strftime(
                    "%d %b %Y %H:%M:%S"
                ),
                "POSSIBLE BRUTE FORCE"
                if risky else "Failed login"
            ),
            tags=(
                "alert" if risky else "normal",
            )
        )


# ==================================================
# OVERVIEW PAGE
# ==================================================

def render_overview():
    section_title(
        content,
        "Security Overview",
        "Monitor authentication activity and suspicious login behaviour."
    )

    stats = tk.Frame(content, bg=BG)
    stats.pack(fill="x", pady=8)

    card(
        stats,
        "FAILED LOGIN EVENTS",
        str(len(events)),
        "Windows Event ID 4625",
        BLUE
    )

    card(
        stats,
        "DETECTED THREATS",
        str(len(alerts)),
        "Threshold-based alerts",
        RED if alerts else ACCENT
    )

    card(
        stats,
        "DETECTION THRESHOLD",
        "3 / 120s",
        "Attempts per username and IP",
        YELLOW
    )

    card(
        stats,
        "MONITORING MODE",
        "DEMO" if demo_mode else "LOCAL",
        "Saved Wazuh alert snapshot",
        ACCENT
    )

    body = tk.Frame(content, bg=BG)
    body.pack(
        fill="both",
        expand=True,
        pady=15
    )

    # Chart panel
    chart_panel = tk.Frame(
        body,
        bg=PANEL,
        padx=15,
        pady=15
    )
    chart_panel.pack(
        side="left",
        fill="both",
        expand=True,
        padx=(0, 8)
    )

    label(
        chart_panel,
        "LOGIN ACTIVITY",
        11,
        WHITE,
        True
    ).pack(anchor="w", pady=(0, 10))

    chart = tk.Canvas(
        chart_panel,
        bg=PANEL,
        highlightthickness=0,
        height=220
    )
    chart.pack(fill="both", expand=True)

    chart.bind(
        "<Configure>",
        lambda e: draw_chart(chart)
    )

    draw_chart(chart)

    # Threat summary
    risk_panel = tk.Frame(
        body,
        bg=PANEL,
        width=260,
        padx=16,
        pady=15
    )
    risk_panel.pack(
        side="right",
        fill="y",
        padx=(8, 0)
    )
    risk_panel.pack_propagate(False)

    label(
        risk_panel,
        "THREAT SUMMARY",
        11,
        WHITE,
        True
    ).pack(anchor="w", pady=(0, 15))

    if alerts:
        for alert in alerts:
            label(
                risk_panel,
                "● HIGH RISK",
                10,
                RED,
                True
            ).pack(anchor="w", pady=4)

            label(
                risk_panel,
                f"{alert['username']} | {alert['ip']}",
                9,
                WHITE
            ).pack(anchor="w", pady=4)
    else:
        label(
            risk_panel,
            "✓ No threshold alert",
            10,
            ACCENT
        ).pack(anchor="w", pady=10)

    label(
        risk_panel,
        "RECOMMENDATION",
        10,
        ACCENT,
        True
    ).pack(anchor="w", pady=(22, 7))

    recommendation = (
        "Review authentication history, verify whether "
        "the activity is legitimate, and investigate "
        "the source system. No automatic blocking performed."
    )

    tk.Label(
        risk_panel,
        text=recommendation,
        font=("Segoe UI", 9),
        fg=MUTED,
        bg=PANEL,
        wraplength=215,
        justify="left"
    ).pack(anchor="w")

    label(
        content,
        "RECENT AUTHENTICATION EVENTS",
        11,
        WHITE,
        True
    ).pack(anchor="w", pady=(5, 10))

    table = make_table(content, 5)
    fill_table(table)


# ==================================================
# LIVE ALERTS PAGE
# ==================================================

def render_alerts():
    section_title(
        content,
        "Live Alerts",
        "Failed authentication events and suspicious patterns."
    )

    info = tk.Frame(
        content,
        bg=PANEL,
        padx=15,
        pady=15
    )
    info.pack(fill="x", pady=12)

    label(
        info,
        f"{len(alerts)} detection(s) | "
        f"Threshold: {THRESHOLD} attempts in {WINDOW} seconds",
        11,
        RED if alerts else ACCENT,
        True
    ).pack(anchor="w")

    table = make_table(content, 14)
    fill_table(table)

    def show_details(event):
        selected = table.selection()

        if not selected:
            return

        values = table.item(
            selected[0],
            "values"
        )

        username = values[0]
        ip = values[1]

        matching = [
            a for a in alerts
            if a["username"] == username
            and a["ip"] == ip
        ]

        attempts = (
            matching[0]["count"]
            if matching else 1
        )

        messagebox.showinfo(
            "Security Alert Investigation",
            f"USERNAME: {username}\n\n"
            f"SOURCE IP: {ip}\n\n"
            f"EVENT ID: 4625\n\n"
            f"TIMESTAMP: {values[2]}\n\n"
            f"FAILED ATTEMPTS: {attempts}\n\n"
            f"RISK LEVEL: "
            f"{'HIGH' if matching else 'UNDER THRESHOLD'}\n\n"
            "RECOMMENDATION:\n"
            "Review authentication history, verify "
            "the source and investigate suspicious "
            "login behaviour.\n\n"
            "No automatic blocking performed."
        )

    table.bind(
        "<<TreeviewSelect>>",
        show_details
    )


# ==================================================
# ANALYTICS PAGE
# ==================================================

def render_analytics():
    section_title(
        content,
        "Security Analytics",
        "Summary of available failed-login activity."
    )

    stats = tk.Frame(content, bg=BG)
    stats.pack(fill="x", pady=15)

    unique_users = len(
        set(e["username"] for e in events)
    )

    unique_ips = len(
        set(e["ip"] for e in events)
    )

    card(
        stats,
        "TOTAL EVENTS",
        str(len(events)),
        "Collected failed logins",
        BLUE
    )

    card(
        stats,
        "UNIQUE USERS",
        str(unique_users),
        "Distinct account names",
        ACCENT
    )

    card(
        stats,
        "SOURCE IPS",
        str(unique_ips),
        "Distinct source addresses",
        YELLOW
    )

    panel = tk.Frame(
        content,
        bg=PANEL,
        padx=20,
        pady=20
    )
    panel.pack(fill="both", expand=True, pady=12)

    label(
        panel,
        "EVENT DISTRIBUTION",
        12,
        WHITE,
        True
    ).pack(anchor="w", pady=(0, 20))

    counts = defaultdict(int)

    for event in events:
        counts[event["username"]] += 1

    if not counts:
        label(
            panel,
            "No events available.",
            10,
            MUTED
        ).pack(anchor="w")

    for username, count in counts.items():
        label(
            panel,
            f"{username} — {count} failed login(s)",
            10,
            WHITE
        ).pack(anchor="w", pady=5)

        bar = tk.Canvas(
            panel,
            height=12,
            bg=PANEL2,
            highlightthickness=0
        )
        bar.pack(fill="x", pady=(0, 12))

        bar.update_idletasks()

        maximum = max(counts.values()) or 1
        width = bar.winfo_width()

        bar.create_rectangle(
            0,
            0,
            width * count / maximum,
            12,
            fill=ACCENT,
            outline=""
        )


# ==================================================
# DETECTION RULES PAGE
# ==================================================

def render_rules():
    section_title(
        content,
        "Detection Rules",
        "Configuration used by the Python detection engine."
    )

    rules = [
        (
            "Failed Login Event",
            "Windows authentication failure",
            "4625"
        ),
        (
            "Wazuh Base Rule",
            "Failed Windows login alert",
            "60122"
        ),
        (
            "Failure Threshold",
            "Attempts before generating an alert",
            "3"
        ),
        (
            "Time Window",
            "Correlation window in seconds",
            "120"
        ),
        (
            "Grouping",
            "Events grouped by username and source IP",
            "Enabled"
        ),
        (
            "Automatic Blocking",
            "The system does not block accounts or IPs",
            "Disabled"
        )
    ]

    for title, description, value in rules:
        panel = tk.Frame(
            content,
            bg=PANEL,
            padx=18,
            pady=13
        )
        panel.pack(fill="x", pady=5)

        label(
            panel,
            title,
            10,
            WHITE,
            True
        ).pack(anchor="w")

        label(
            panel,
            description,
            9,
            MUTED
        ).pack(anchor="w", pady=4)

        label(
            panel,
            value,
            11,
            ACCENT,
            True
        ).pack(anchor="e")


# ==================================================
# SETTINGS PAGE
# ==================================================

def render_settings():
    section_title(
        content,
        "Settings",
        "Current project configuration."
    )

    panel = tk.Frame(
        content,
        bg=PANEL,
        padx=20,
        pady=20
    )
    panel.pack(fill="x", pady=10)

    settings = [
        ("Alert source", ALERT_FILE),
        ("Failure threshold", str(THRESHOLD)),
        ("Time window", f"{WINDOW} seconds"),
        ("Detection engine", "Python rule-based"),
        ("Data source", "Wazuh JSON alerts"),
        ("Automatic response", "Not enabled")
    ]

    for title, value in settings:
        label(
            panel,
            title,
            9,
            MUTED
        ).pack(anchor="w", pady=(8, 2))

        label(
            panel,
            value,
            11,
            WHITE,
            True
        ).pack(anchor="w")


# ==================================================
# NAVIGATION
# ==================================================

def render_page():
    clear_content()

    page_heading.config(text=active_page)

    if active_page == "Overview":
        render_overview()

    elif active_page == "Live Alerts":
        render_alerts()

    elif active_page == "Analytics":
        render_analytics()

    elif active_page == "Detection Rules":
        render_rules()

    elif active_page == "Settings":
        render_settings()


def navigate(page):
    global active_page
    active_page = page

    for name, btn in nav_buttons.items():
        btn.configure(
            bg=PANEL if name == page else SIDEBAR,
            fg=ACCENT if name == page else MUTED
        )

    render_page()


# ==================================================
# REFRESH
# ==================================================

def refresh(demo=False):
    try:
        load_data(demo)

        status.config(
            text="● DEMO DATA" if demo else "● LOCAL DATA",
            fg=YELLOW if demo else ACCENT
        )

        render_page()

    except Exception as error:
        messagebox.showerror(
            "Data Error",
            str(error)
        )


# ==================================================
# SIDEBAR NAVIGATION BUTTONS
# ==================================================

for name, symbol in [
    ("Overview", "▦"),
    ("Live Alerts", "◉"),
    ("Analytics", "▥"),
    ("Detection Rules", "⚙"),
    ("Settings", "☷")
]:
    btn = tk.Button(
        sidebar,
        text=f"  {symbol}    {name}",
        anchor="w",
        bg=SIDEBAR,
        fg=MUTED,
        activebackground=PANEL,
        activeforeground=ACCENT,
        relief="flat",
        bd=0,
        padx=14,
        pady=13,
        font=("Segoe UI", 10, "bold"),
        cursor="hand2",
        command=lambda p=name: navigate(p)
    )

    btn.pack(
        fill="x",
        padx=10,
        pady=2
    )

    nav_buttons[name] = btn


tk.Frame(
    sidebar,
    bg="#293850",
    height=1
).pack(fill="x", padx=18, pady=20)

label(
    sidebar,
    "DETECTION ENGINE",
    8,
    MUTED,
    True
).pack(anchor="w", padx=20)

label(
    sidebar,
    "● Python engine ready",
    9,
    ACCENT
).pack(anchor="w", padx=20, pady=10)


# ==================================================
# TOP BAR BUTTONS
# ==================================================

button(
    top_right,
    "↻ REFRESH",
    lambda: refresh(False)
).pack(side="left")


# ==================================================
# DEMO MODE BUTTON
# ==================================================

button(
    sidebar,
    "▶ LOAD DEMO DATA",
    lambda: refresh(True),
    BLUE
).pack(side="bottom", fill="x", padx=12, pady=20)


# ==================================================
# TREEVIEW STYLE
# ==================================================

style = ttk.Style()
style.theme_use("clam")

style.configure(
    "Treeview",
    background=PANEL,
    fieldbackground=PANEL,
    foreground=WHITE,
    rowheight=30,
    borderwidth=0,
    font=("Segoe UI", 9)
)

style.configure(
    "Treeview.Heading",
    background=PANEL2,
    foreground=ACCENT,
    font=("Segoe UI", 9, "bold")
)

style.map(
    "Treeview",
    background=[("selected", "#29445d")],
    foreground=[("selected", WHITE)]
)


# ==================================================
# START APPLICATION
# ==================================================

refresh(False)
navigate("Overview")

root.mainloop()
