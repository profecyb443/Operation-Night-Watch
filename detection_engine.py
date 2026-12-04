"""Operation Night Watch: batch authentication detection."""
import pandas as pd
from datetime import timedelta, datetime
from ipaddress import ip_address

COLUMNS = ['timestamp','user','ip','event','city']
LOGIN_SUCCESS = 'LOGIN_SUCCESS'
LOGIN_FAILED = 'LOGIN_FAILED'
ADMIN_USER = 'admin'
SEVERITY_LEVELS = {'CRITICAL':3,'HIGH':2,'MEDIUM':1}

def load_logs(source):
    df = pd.read_csv(source, header=None, dtype=str, keep_default_na=False)
    if df.shape[1] != 5:
        raise ValueError('Expected five CSV columns: timestamp, user, ip, event, city')
    df.columns = COLUMNS
    if len(df) and df.iloc[0].str.lower().tolist() == COLUMNS:
        df = df.iloc[1:].copy()
    if df.empty or len(df)>100000:
        raise ValueError('Provide between 1 and 100,000 events.')
    for col in COLUMNS:
        df[col] = df[col].str.strip()
    if (df == '').any().any():
        raise ValueError('Empty fields are not allowed.')
    df['timestamp'] = pd.to_datetime(df['timestamp'], errors='raise', utc=True)
    if not df.event.isin([LOGIN_SUCCESS, LOGIN_FAILED]).all():
        raise ValueError('Invalid authentication event type.')
    for ip in df.ip.unique():
        ip_address(ip)
    return df.sort_values('timestamp', kind='stable').reset_index(drop=True)

def detect(soc_df, brute_threshold=10, brute_window=5, spray_threshold=10, spray_window=30, travel_window=60):
    BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_WINDOW = brute_threshold, brute_window
    PASSWORD_SPRAY_THRESHOLD, PASSWORD_SPRAY_WINDOW = spray_threshold, spray_window
    IMPOSSIBLE_TRAVEL_WINDOW = travel_window
    OFF_HOURS_START, OFF_HOURS_END = 0, 5
    # ============================================================
    # CELL 8: D1 - BRUTE FORCE DETECTION
    # ============================================================

    # Initialise the central alert storage

    alerts = []

    # Extract failed authentication events

    failed_events = soc_df[
        soc_df["event"] == LOGIN_FAILED
    ].copy()

    # Group failed logins by IP address and username

    for (ip, user), group in failed_events.groupby(["ip", "user"]):

        group = group.sort_values("timestamp")

        timestamps = group["timestamp"].tolist()

        left = 0

        for right in range(len(timestamps)):

            # Maintain a five-minute sliding window

            while timestamps[right] - timestamps[left] > timedelta(
                minutes=BRUTE_FORCE_WINDOW
            ):
                left += 1

            attempt_count = right - left + 1

            # Check whether the threshold is reached

            if attempt_count >= BRUTE_FORCE_THRESHOLD:

                alerts.append({
                    "rule_id": "D1",
                    "attack": "Brute Force",
                    "severity": "HIGH",
                    "timestamp": timestamps[right],
                    "user": user,
                    "ip": ip,
                    "details": f"{attempt_count} failed logins within {BRUTE_FORCE_WINDOW} minutes"
                })

                # Prevent repeated alerts for this IP-user pair

                break


    # ============================================================
    # CELL 9: D2 - PASSWORD SPRAYING DETECTION
    # ============================================================

    # Remove previous D2 alerts if this cell is rerun

    alerts = [
        alert for alert in alerts
        if alert["rule_id"] != "D2"
    ]

    password_spray_alerts = []

    # Group failed authentication events by IP address

    for ip, group in failed_events.groupby("ip"):

        group = group.sort_values("timestamp")

        timestamps = group["timestamp"].tolist()
        usernames = group["user"].tolist()

        left = 0

        for right in range(len(timestamps)):

            # Maintain a 30-minute sliding window

            while timestamps[right] - timestamps[left] > timedelta(
                minutes=PASSWORD_SPRAY_WINDOW
            ):
                left += 1

            # Count distinct targeted accounts

            targeted_users = set(usernames[left:right + 1])

            unique_users = len(targeted_users)

            # Check detection threshold

            if unique_users >= PASSWORD_SPRAY_THRESHOLD:

                alert = {
                    "rule_id": "D2",
                    "attack": "Password Spraying",
                    "severity": "HIGH",
                    "timestamp": timestamps[right],
                    "user": ", ".join(sorted(targeted_users)),
                    "ip": ip,
                    "details": f"{unique_users} distinct users targeted within {PASSWORD_SPRAY_WINDOW} minutes"
                }

                password_spray_alerts.append(alert)
                alerts.append(alert)

                break


    # ============================================================
    # CELL 10: D3 - LIKELY ACCOUNT COMPROMISE
    # ============================================================

    # Remove previous D3 alerts if rerun

    alerts = [
        alert for alert in alerts
        if alert["rule_id"] != "D3"
    ]

    compromise_alerts = []

    # Identify successful authentication events

    successful_events = soc_df[
        soc_df["event"] == LOGIN_SUCCESS
    ].copy()

    # Retrieve previously detected suspicious activity

    suspicious_alerts = [
        alert for alert in alerts
        if alert["rule_id"] in ["D1", "D2"]
    ]

    detected_pairs = set()

    # Correlate suspicious activity with successful logins

    for suspicious in suspicious_alerts:

        ip = suspicious["ip"]
        detection_time = suspicious["timestamp"]

        matching_logins = successful_events[
            (successful_events["ip"] == ip) &
            (successful_events["timestamp"] > detection_time)
        ]

        for _, login in matching_logins.iterrows():

            user = login["user"]

            # Confirm previous failures against the same user

            previous_failures = failed_events[
                (failed_events["ip"] == ip) &
                (failed_events["user"] == user) &
                (failed_events["timestamp"] < login["timestamp"])
            ]

            if previous_failures.empty:
                continue

            # Avoid duplicate alerts

            if (ip, user) in detected_pairs:
                continue

            alert = {
                "rule_id": "D3",
                "attack": "Likely Account Compromise",
                "severity": "CRITICAL",
                "timestamp": login["timestamp"],
                "user": user,
                "ip": ip,
                "details": (
                    f"Successful login following "
                    f"{len(previous_failures)} failed attempts"
                )
            }

            compromise_alerts.append(alert)
            alerts.append(alert)

            detected_pairs.add((ip, user))


    # ============================================================
    # CELL 11: D4 - IMPOSSIBLE TRAVEL DETECTION
    # ============================================================

    # Remove previous D4 alerts if rerun

    alerts = [
        alert for alert in alerts
        if alert["rule_id"] != "D4"
    ]

    travel_alerts = []

    # Group successful logins by username

    for user, group in successful_events.groupby("user"):

        group = group.sort_values("timestamp")

        records = group.to_dict("records")

        # Compare consecutive successful logins

        for i in range(1, len(records)):

            previous = records[i - 1]
            current = records[i]

            # Ignore unknown locations

            if "Unknown" in [previous["city"], current["city"]]:
                continue

            # Calculate time difference in minutes

            time_difference = (
                current["timestamp"] - previous["timestamp"]
            ).total_seconds() / 60

            # Check for suspicious travel

            if (
                previous["city"] != current["city"]
                and time_difference < IMPOSSIBLE_TRAVEL_WINDOW
            ):

                alert = {
                    "rule_id": "D4",
                    "attack": "Impossible Travel",
                    "severity": "HIGH",
                    "timestamp": current["timestamp"],
                    "user": user,
                    "ip": current["ip"],
                    "details": (
                        f"Login from {previous['city']} to "
                        f"{current['city']} within "
                        f"{time_difference:.1f} minutes"
                    )
                }

                travel_alerts.append(alert)
                alerts.append(alert)




    alerts = [
        alert for alert in alerts
        if alert["rule_id"] != "D5"
    ]

    off_hours_alerts = []

    # Identify successful administrator logins during off-hours

    suspicious_admin_logins = successful_events[
        (successful_events["user"] == ADMIN_USER) &
        (successful_events["timestamp"].dt.hour >= OFF_HOURS_START) &
        (successful_events["timestamp"].dt.hour < OFF_HOURS_END)
    ]

    # Generate security alerts

    for _, login in suspicious_admin_logins.iterrows():

        alert = {
            "rule_id": "D5",
            "attack": "Off-hours Privileged Access",
            "severity": "HIGH",
            "timestamp": login["timestamp"],
            "user": login["user"],
            "ip": login["ip"],
            "details": (
                f"Privileged login at "
                f"{login['timestamp'].strftime('%H:%M:%S')}"
            )
        }

        off_hours_alerts.append(alert)
        alerts.append(alert)


    result = pd.DataFrame(alerts, columns=['rule_id','attack','severity','timestamp','user','ip','details'])
    result['_priority'] = result.severity.map(SEVERITY_LEVELS)
    result = result.sort_values(['_priority','timestamp'], ascending=False).drop(columns='_priority').reset_index(drop=True)
    result.insert(0,'alert_id',[f'NW-{i+1:04d}' for i in range(len(result))])
    return result

recommendations = {
    "D1": "Investigate source IP, enforce rate limiting and MFA.",
    "D2": "Review targeted accounts and enforce MFA.",
    "D3": "Revoke active sessions, reset credentials and investigate account activity.",
    "D4": "Verify login locations and investigate possible account takeover.",
    "D5": "Verify administrator activity and review privileged access logs."
}

def incident_report(df, alerts):
    lines = ['OPERATION NIGHT WATCH | SECURITY INCIDENT REPORT', f'Generated: {datetime.now():%Y-%m-%d %H:%M:%S}', f'Events analysed: {len(df)}', f'Alerts: {len(alerts)}', '']
    for a in alerts.to_dict('records'):
        lines.extend([f"{a['alert_id']} | {a['rule_id']} | {a['severity']} | {a['attack']}", f"Time: {a['timestamp']} | User: {a['user']} | IP: {a['ip']}", a['details'], recommendations[a['rule_id']], ''])
    lines.extend(['LIMITATIONS', 'Batch analysis, fixed thresholds, single log source. City changes are a heuristic, not proof of impossible travel. Naive timestamps are interpreted as UTC. Alerts require investigation.'])
    return '\n'.join(lines)