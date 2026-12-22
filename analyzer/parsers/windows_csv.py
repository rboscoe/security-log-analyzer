"""Windows CSV adapter and shared Windows field mapping."""
import csv
import io
import re

from ..normalization import WINDOWS_TYPES

DATES = ("timestamp", "timecreated", "date and time", "systemtime")
IDS = ("eventid", "event id", "id")


def windows_event(row):
    def get(*keys):
        return next((row[k] for k in keys if row.get(k)), "")

    code = get(*IDS)
    if not re.fullmatch(r"[0-9]{1,5}", code) or int(code) > 65535:
        return "Invalid event ID"
    code = str(int(code))
    kind = WINDOWS_TYPES.get(code, "other")
    message = get("message", "description")
    user = get("targetusername", "username")
    ip = get("ipaddress", "source ip", "source_ip")
    actor = get("subjectusername")
    group = get("target_group")
    # For group changes, TargetUserName names the group. The member is in a separate field.
    if kind in ("group_member_added", "group_member_removed"):
        group = get("targetusername", "target_group")
        user = get("membername")
        if not user or user == "-":
            user = get("membersid", "username")
    if code in ("4624", "4625"):
        section = re.search(r"(?im)^[ \t]*(?:New Logon|Account For Which Logon Failed):\s*"
                            r"(?:Security ID:[^\r\n]*\r?\n[ \t]*)?Account Name:[ \t]*([^\r\n]+)", message)
        address = re.search(r"(?im)^[ \t]*Source Network Address:[ \t]*([^\r\n]+)", message)
        # Prefer structured fields when the export includes both fields and a message.
        if section and not user:
            user = section[1].strip()
        if address and not ip:
            ip = address[1].strip()
    return dict(timestamp=get(*DATES), source_type="windows", source_event_id=code,
                event_type=kind, hostname=get("computer", "hostname", "machinename"),
                username=user, actor_username=actor, source_ip=ip,
                target_group=group, message=message)


def rows(text, year):
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    try:
        headers = [key.strip().lower() for key in next(reader)]
        if not headers:
            raise ValueError("Missing CSV header on the first line")
        # Event Viewer can leave the final description column unnamed.
        if headers[-1] == "" and "task category" in headers:
            headers[-1] = "description"
        if not set(headers).intersection(DATES) or not set(headers).intersection(IDS):
            raise ValueError("Missing timestamp or event ID column")
        if len(headers) != len(set(headers)):
            raise ValueError("Duplicate CSV headers")
        for values in reader:
            if len(values) != len(headers):
                yield "Wrong column count"
            else:
                yield windows_event(dict(zip(headers, (v.strip() for v in values))))
    except csv.Error:
        raise ValueError("Malformed CSV or oversized field") from None
