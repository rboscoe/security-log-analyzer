import pytest

from analyzer import validation


@pytest.mark.parametrize("data", [
    b"", b"\x00", b"\xff", b"<Events>", b"<bad/>", b"<Events/>",
    b'<!DOCTYPE Event [<!ENTITY x "test">]><Event>&x;</Event>',
])
def test_bad_xml(data):
    with pytest.raises(ValueError):
        validation.parse_log("test.xml", data, "windows_xml")


@pytest.mark.parametrize("data", [
    b"wrong,columns", b"timestamp,id,id", b'timestamp,id\n"unfinished,4625',
])
def test_bad_csv(data):
    with pytest.raises(ValueError):
        validation.parse_log("test.csv", data, "windows_csv")


def test_rejections():
    data = (b"timestamp,id,ipaddress\nbad,4624,-\n2026-01-01T00:00:00Z,x,-\n"
            b"2026-01-01T00:00:00Z,4624,bad\nshort\n2026-01-01T00:00:00Z,4624,-")
    result = validation.parse_log("test.csv", data, "windows_csv")
    assert len(result.errors) == 4
    assert result.events.iloc[0].source_ip is None


def test_limits(monkeypatch):
    data = b"timestamp,id\nbad,0\nbad,1"
    with pytest.raises(ValueError, match="extension"):
        validation.parse_log("lab.exe", data, "windows_csv")
    monkeypatch.setattr(validation, "MAX_RECORDS", 1)
    with pytest.raises(ValueError, match="records"):
        validation.parse_log("lab.csv", data, "windows_csv")
    monkeypatch.setattr(validation, "MAX_BYTES", 1)
    with pytest.raises(ValueError, match="bytes"):
        validation.parse_log("lab.csv", data, "windows_csv")
