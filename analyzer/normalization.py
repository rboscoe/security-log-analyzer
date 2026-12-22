"""Shared event fields and conversions."""
from datetime import datetime, timezone
from ipaddress import ip_address

COLUMNS = [
    "timestamp", "source_type", "source_event_id", "event_type", "hostname",
    "username", "actor_username", "source_ip", "outcome", "target_group", "message",
]

WINDOWS_TYPES = {
    "4624": "successful_login", "4625": "failed_login", "4720": "account_created",
    "4728": "group_member_added", "4732": "group_member_added",
    "4756": "group_member_added", "4672": "special_privileges_assigned",
    "1102": "audit_log_cleared",
    "4729": "group_member_removed", "4733": "group_member_removed",
    "4757": "group_member_removed",
}


def parse_time(value, offset):
    if isinstance(value, datetime):
        stamp = value
    else:
        try:
            if "T" not in value and " " not in value:
                raise ValueError
            stamp = datetime.fromisoformat(value)
        except ValueError:
            for pattern in ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S"):
                try:
                    stamp = datetime.strptime(value, pattern)
                    break
                except ValueError:
                    continue
            else:
                raise ValueError("Missing or invalid timestamp") from None
    # Use the supplied offset only when the log leaves out its time zone.
    if stamp.tzinfo is None:
        if offset is None:
            raise ValueError("UTC offset required for local time")
        stamp = stamp.replace(tzinfo=offset)
    return stamp.astimezone(timezone.utc).isoformat()


def normalize(fields, offset):
    event = {key: fields.get(key) or None for key in COLUMNS}
    event["timestamp"] = parse_time(fields.get("timestamp", ""), offset)
    if event["source_ip"] == "-":
        event["source_ip"] = None
    if event["source_ip"]:
        try:
            event["source_ip"] = str(ip_address(event["source_ip"]))
        except ValueError:
            raise ValueError("Invalid source IP") from None
    kind = event["event_type"]
    # An invalid user is a failed outcome, but stays separate from a password failure.
    if kind in ("failed_login", "invalid_user"):
        event["outcome"] = "failure"
    elif kind == "successful_login":
        event["outcome"] = "success"
    else:
        event["outcome"] = "unknown"
    return event
