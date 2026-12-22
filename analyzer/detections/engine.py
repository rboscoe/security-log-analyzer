"""Run security rules without storing findings."""
import argparse
from datetime import datetime
import json
import sqlite3
from tempfile import NamedTemporaryFile
from pathlib import Path

from analyzer import config
from analyzer.validation import parse_log
from .authentication import RULES, detect
from . import account_privileges

SETTINGS = config.ROOT / "config" / "detection_rules.json"
LOCAL = config.ROOT / "data" / "rules.local.json"
NAMES = RULES | account_privileges.RULES
SEVERITIES = ("Low", "Medium", "High", "Critical")


def unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate configuration key")
    return result


def load_rules(path=None):
    if path is None:
        path = LOCAL if LOCAL.exists() else SETTINGS
    try:
        settings = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_keys)
    except RecursionError:
        raise ValueError("Excessive configuration nesting") from None
    validate(settings)
    for rule, options in settings.items():
        options.setdefault("enabled", True)
        options.setdefault("severity", NAMES[rule][1])
    return settings


def validate(settings):
    if not isinstance(settings, dict) or settings.keys() != RULES.keys() | account_privileges.OPTIONS.keys():
        raise ValueError("Expected all eight detection rule IDs")
    for rule, options in settings.items():
        keys = account_privileges.OPTIONS.get(rule, {"minutes", "threshold"})
        if not isinstance(options, dict) or options.keys() - {"enabled", "severity"} != keys:
            raise ValueError(f"Invalid options for {rule}")
        for key, value in options.items():
            if key == "enabled":
                if type(value) is not bool:
                    raise ValueError(f"Invalid {rule} enabled flag")
            elif key == "severity":
                if value not in SEVERITIES:
                    raise ValueError(f"Invalid {rule} severity")
            elif key in ("minutes", "threshold"):
                if type(value) is not int or not 1 <= value <= 1_000_000:
                    raise ValueError(f"Invalid {rule} {key}")
            elif (not isinstance(value, list) or (key == "groups" and not value)
                  or any(not isinstance(v, str) or not v.strip() or v != v.strip() or v == "-" for v in value)):
                raise ValueError(f"Invalid {rule} {key} list")


def save_rules(settings):
    validate(settings)
    LOCAL.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=LOCAL.parent, delete=False) as temp:
        path = Path(temp.name)
    try:
        path.write_text(json.dumps(settings, indent=2), encoding="utf-8")
        # Swap in the finished file so a failed write leaves the last good settings intact.
        path.replace(LOCAL)
    finally:
        path.unlink(missing_ok=True)


def restore_defaults():
    load_rules(SETTINGS)
    LOCAL.unlink(missing_ok=True)


def analyze(records, settings=None):
    if settings is None:
        settings = load_rules()
    settings = {rule: options for rule, options in settings.items() if options.get("enabled", True)}
    events = []
    admin = []
    for row in records:
        if row["event_type"] not in ("failed_login", "successful_login"):
            admin.append(dict(row))
            continue
        user = row["username"] or ""
        account = user.casefold() if row["source_type"] == "windows" else user
        events.append(dict(row, time=datetime.fromisoformat(row["timestamp"]), account=account))
    # Handle successes first on a tie. We can't tell which event happened first.
    events.sort(key=lambda e: (e["time"], e["event_type"] != "successful_login", e["event_id"]))
    results = list(account_privileges.detect(admin, settings))
    for rule, options in settings.items():
        if rule in RULES:
            results.extend(detect(events, rule, options["threshold"], options["minutes"]))
    for item in results:
        item["severity"] = settings[item["rule_id"]].get("severity", item["severity"])
    return sorted(results, key=lambda item: datetime.fromisoformat(item["timestamp"]))


def stored_events():
    uri = config.DATABASE.resolve().as_uri() + "?mode=ro"
    db = sqlite3.connect(uri, uri=True)
    try:
        db.row_factory = sqlite3.Row
        return list(db.execute("""
            SELECT event_id, timestamp, source_type, hostname, username, source_ip,
                   event_type, actor_username, target_group
            FROM events WHERE event_type IN ('failed_login', 'successful_login',
              'account_created', 'group_member_added', 'group_member_removed',
              'special_privileges_assigned', 'sudo_command', 'audit_log_cleared')
        """))
    finally:
        db.close()


def sample_events(filename="synthetic_authentication.csv"):
    path = config.SAMPLES / filename
    result = parse_log(path.name, path.read_bytes(), "windows_csv")
    if result.errors:
        raise ValueError("Invalid synthetic records")
    return [dict(row, event_id=i) for i, row in enumerate(result.events.to_dict("records"), 1)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    samples = parser.add_mutually_exclusive_group()
    samples.add_argument("--sample", action="store_true", help="Synthetic authentication events")
    samples.add_argument("--admin-sample", action="store_true", help="Synthetic administrative events")
    args = parser.parse_args()
    try:
        if args.admin_sample:
            records = sample_events("synthetic_admin.csv")
        else:
            records = sample_events() if args.sample else stored_events()
        print(json.dumps(analyze(records), indent=2))
    except (ValueError, OSError, sqlite3.Error) as error:
        parser.error(f"Check rule settings and input. Import logs first or use --sample. {error}")


if __name__ == "__main__":
    main()
