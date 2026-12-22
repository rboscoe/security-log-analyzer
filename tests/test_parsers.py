from datetime import timezone
from pathlib import Path

from analyzer.validation import parse_log

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


def sample(name, source):
    result = parse_log(name, (SAMPLES / name).read_bytes(), source,
                       year=2026, offset=timezone.utc)
    assert not result.errors
    return result.events


def test_windows_samples():
    csv = sample("synthetic_windows_events.csv", "windows_csv")
    xml = sample("synthetic_windows_events.xml", "windows_xml")
    assert len(csv) == len(xml) == 2
    # Both samples describe the same login, but only the CSV includes a message.
    assert csv.iloc[0].drop("message").equals(xml.iloc[0].drop("message"))
    assert list(csv.outcome) == ["failure", "success"]
    group = xml.iloc[1]
    assert (group.actor_username, group.username, group.target_group) == (
        "demo.admin", "demo.user", "Administrators")


def test_linux_sample():
    events = sample("synthetic_linux_auth.log", "linux_auth")
    assert list(events.event_type) == [
        "invalid_user", "failed_login", "successful_login", "sudo_command", "account_created"]
    assert events.iloc[2].source_ip == "2001:db8::1"
    assert events.iloc[3].actor_username == "demo"
    assert events.iloc[3].outcome == "unknown"


def test_event_viewer():
    text = ('Level,Date and Time,Event ID,Task Category,\n'
            'Information,1/15/2026 2:30:00 PM,4625,Logon,"Account For Which Logon Failed:\n'
            '  Security ID: NULL SID\n  Account Name: demo\n  Source Network Address: 192.0.2.1"')
    result = parse_log("lab.csv", text.encode("utf-16"), "windows_csv", offset=timezone.utc)
    assert result.events.iloc[0].username == "demo"
    assert result.events.iloc[0].source_ip == "192.0.2.1"


def test_linux_mixed():
    data = (b"junk\n2026-01-01T00:00:00Z lab sshd: Accepted password for a from ::1\n"
            b"Jan  1 00:00:00 lab sshd: Failed password for b from ::1")
    result = parse_log("auth.log", data, "linux_auth")
    assert len(result.events) == 1
    assert len(result.errors) == 2


def test_single_xml():
    data = b'<Event><System><TimeCreated SystemTime="2026-01-01T00:00:00Z"/><EventID>1102</EventID></System></Event>'
    event = parse_log("test.xml", data, "windows_xml").events.iloc[0]
    assert event.event_type == "audit_log_cleared"
    assert event.username is None
