"""Recognize selected OpenSSH, sudo and useradd syslog messages."""
import re
from io import StringIO
from datetime import datetime

PREFIX = re.compile(
    r"(?P<time>[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) "
    r"(?P<host>\S+) (?P<service>sshd|sudo|useradd)(?:\[\d+\])?:\s*(?P<body>.+)"
)
LOGIN = re.compile(r"(Accepted|Failed) (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)")


def rows(text, year):
    for raw in StringIO(text, newline=None):
        line = raw.rstrip("\n")
        if not line.strip():
            continue
        match = PREFIX.fullmatch(line)
        if not match:
            yield "Unsupported syslog entry"
            continue
        stamp, host, service, body = match.groups()
        # Traditional syslog dates start with a month and leave out the year.
        if stamp[0].isalpha():
            if year is None:
                yield "Year required"
                continue
            try:
                stamp = datetime.strptime(f"{year} {stamp}", "%Y %b %d %H:%M:%S")
            except ValueError:
                yield "Invalid syslog date"
                continue
        fields = dict(timestamp=stamp, hostname=host, source_type="linux", message=line)
        if service == "sshd" and (login := LOGIN.match(body)):
            kind = "successful_login" if login[1] == "Accepted" else "failed_login"
            fields.update(event_type=kind, username=login[2], source_ip=login[3])
        elif service == "sshd" and (invalid := re.match(r"Invalid user (\S+) from (\S+)", body)):
            fields.update(event_type="invalid_user", username=invalid[1], source_ip=invalid[2])
        elif service == "sudo" and (sudo := re.match(r"(\S+)\s*:.*?;\s*USER=(\S+)\s*;\s*COMMAND=", body)):
            # Keep track of who ran sudo and which account they requested.
            fields.update(event_type="sudo_command", actor_username=sudo[1], username=sudo[2])
        elif service == "useradd" and (user := re.match(r"new user: name=([^,\s]+)", body)):
            fields.update(event_type="account_created", username=user[1])
        else:
            yield "Unsupported authentication message"
            continue
        yield fields
