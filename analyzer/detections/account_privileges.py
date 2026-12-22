"""Administrative findings from normalized Windows and Linux events."""
from datetime import datetime, timedelta

OPTIONS = {
    "ACCT-001": {"expected_creators", "expected_accounts"},
    "PRIV-001": {"groups"},
    "PRIV-002": {"minutes"},
    "AUDIT-001": set(),
}

RULES = {
    "ACCT-001": ("Unexpected account creation", "Medium"),
    "PRIV-001": ("Privileged group membership change", "High"),
    "PRIV-002": ("Potential privilege escalation after account creation", "Medium"),
    "AUDIT-001": ("Security audit log cleared", "High"),
}


def finding(rule, event, account, reason, previous=None):
    name, severity = RULES[rule]
    ids = [event["event_id"]]
    if previous is not None:
        ids.insert(0, previous)
    return {
        "rule_id": rule, "name": name, "severity": severity,
        "timestamp": event["timestamp"], "hostname": event["hostname"],
        "source_type": event["source_type"], "actor_username": event.get("actor_username"),
        "accounts": [account] if account else [], "target_group": event.get("target_group"),
        "source_ips": [], "event_ids": ids, "explanation": reason,
    }


def clean(value):
    return None if value in ("", "-", None) else value


def detect(events, settings):
    created = {}
    groups = {g.casefold() for g in settings.get("PRIV-001", {}).get("groups", [])}
    for event in sorted(events, key=lambda row: (row["timestamp"], row["event_id"])):
        kind = event["event_type"]
        source = event["source_type"]
        user = clean(event.get("username"))
        actor = clean(event.get("actor_username"))
        group = clean(event.get("target_group"))
        host = clean(event["hostname"])
        normalize = str.casefold if source == "windows" else str

        if kind == "audit_log_cleared" and "AUDIT-001" in settings:
            yield finding("AUDIT-001", event, actor, "Windows recorded a security audit log clear.")
        elif kind in ("group_member_added", "group_member_removed"):
            if group and group.casefold() in groups:
                action = "added to" if kind == "group_member_added" else "removed from"
                yield finding("PRIV-001", event, user, f"A member was {action} a monitored privileged group.")
        elif kind == "account_created":
            # Even an approved account can pick up unexpected privileges later.
            if user and host:
                key = (source, host.casefold(), normalize(user))
                created[key] = (datetime.fromisoformat(event["timestamp"]), event["event_id"])
            if not user or "ACCT-001" not in settings:
                continue
            policy = settings["ACCT-001"]
            if normalize(user) in map(normalize, policy["expected_accounts"]):
                continue
            if actor and normalize(actor) in map(normalize, policy["expected_creators"]):
                continue
            reason = "Account creation requires review because no expected accounts or creators are configured."
            if any(policy.values()):
                reason = "Neither the new account nor its recorded creator matched configured exceptions."
            yield finding("ACCT-001", event, user, reason)
        elif "PRIV-002" in settings and actor and host:
            if source == "windows" and kind == "special_privileges_assigned":
                activity = "a special-privilege logon"
            elif source == "linux" and kind == "sudo_command" and user == "root":
                activity = "a sudo command targeting root"
            else:
                continue
            key = (source, host.casefold(), normalize(actor))
            if key not in created:
                continue
            start, previous = created[key]
            elapsed = datetime.fromisoformat(event["timestamp"]) - start
            minutes = settings["PRIV-002"]["minutes"]
            if timedelta(0) < elapsed <= timedelta(minutes=minutes):
                yield finding("PRIV-002", event, actor,
                              f"New account appeared in {activity} on the same host within {minutes} minutes.",
                              previous)
                # Only flag the first qualifying action after this account was created.
                del created[key]
