"""Sliding windows for normalized authentication records."""
from collections import Counter, defaultdict, deque
from datetime import timedelta

RULES = {
    "AUTH-001": ("Repeated failed logins", "Medium"),
    "AUTH-002": ("Potential brute force", "High"),
    "AUTH-003": ("Successful login after failures", "High"),
    "AUTH-004": ("Potential password spraying", "High"),
}


def group_key(event, rule):
    user = event["account"]
    ip = event["source_ip"]
    if not user or user == "-" or (rule != "AUTH-001" and not ip):
        return None
    host = (event["hostname"] or "").casefold()
    account = None if rule == "AUTH-004" else user
    return (event["source_type"], host, account, None if rule == "AUTH-001" else ip)


def detect(events, rule, threshold, minutes):
    """Input is chronological, with successes first at identical timestamps."""
    groups = defaultdict(list)
    for event in events:
        if event["event_type"] == "successful_login" and rule != "AUTH-003":
            continue
        key = group_key(event, rule)
        if key:
            groups[key].append(event)

    duration = timedelta(minutes=minutes)
    for group in groups.values():
        failures = deque()
        users = Counter()
        for event in group:
            now = event["time"]
            # Keep failures exactly on the time limit. Drop anything older.
            while failures and now - failures[0]["time"] > duration:
                old = failures.popleft()["account"]
                users[old] -= 1
                if not users[old]:
                    del users[old]

            if rule == "AUTH-003":
                if event["event_type"] == "failed_login":
                    failures.append(event)
                    users[event["account"]] += 1
                    continue
                if len(failures) >= threshold:
                    yield finding(rule, minutes, [*failures, event],
                                  f"{len(failures)} failures followed by a successful login for the same account and IP")
                # A second success shouldn't reuse failures from the previous login.
                failures.clear()
                users.clear()
                continue

            # For spraying, ten attempts against one user still count as one account.
            spray = rule == "AUTH-004"
            before = len(users) if spray else len(failures)
            failures.append(event)
            users[event["account"]] += 1
            after = len(users) if spray else len(failures)
            # Emit only when crossing the threshold from below.
            if before < threshold <= after:
                if spray:
                    reason = f"One IP failed to authenticate to {after} distinct accounts"
                else:
                    reason = f"{after} failed logins for one account"
                    if rule == "AUTH-002":
                        reason += " from one IP"
                yield finding(rule, minutes, failures, reason)


def finding(rule, minutes, evidence, reason):
    last = evidence[-1]
    name, severity = RULES[rule]
    return {
        "rule_id": rule, "name": name, "severity": severity,
        "timestamp": last["timestamp"], "source_type": last["source_type"],
        "hostname": last["hostname"],
        "accounts": sorted({e["username"] for e in evidence}),
        "source_ips": sorted({e["source_ip"] for e in evidence if e["source_ip"]}),
        "event_ids": [e["event_id"] for e in evidence],
        "explanation": f"{reason} within {minutes} minutes.",
    }
