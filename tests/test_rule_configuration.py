import pytest
from streamlit.testing.v1 import AppTest

from analyzer import config
from analyzer.detections import engine


@pytest.mark.parametrize("rule", engine.NAMES)
def test_disabled(rule):
    settings = engine.load_rules()
    settings[rule]["enabled"] = False
    engine.save_rules(settings)
    events = engine.sample_events() + engine.sample_events("synthetic_admin.csv")
    assert {item["rule_id"] for item in engine.analyze(events)} == set(engine.NAMES) - {rule}


@pytest.mark.parametrize("field,value", [("severity", "urgent"), ("enabled", 1), ("threshold", 0)])
def test_bad_update(field, value):
    settings = engine.load_rules()
    engine.save_rules(settings)
    old = engine.LOCAL.read_bytes()
    settings["AUTH-001"][field] = value
    with pytest.raises(ValueError):
        engine.save_rules(settings)
    assert engine.LOCAL.read_bytes() == old


def test_ui():
    app = AppTest.from_file(str(config.ROOT / "app.py"), default_timeout=15).run()
    app.radio[0].set_value("Detection Rules").run()
    app.number_input[0].set_value(6)
    app.selectbox[1].select("Critical")
    app.button[0].click().run()
    assert not app.exception
    finding = engine.analyze(engine.sample_events())[0]
    assert finding["severity"] == "Critical"
    assert len(finding["event_ids"]) == 6
    app.checkbox[-1].check().run()
    app.button[-1].click().run()
    assert not app.exception
    assert not engine.LOCAL.exists()
    assert app.number_input[0].value == 5


def test_mapping_scope():
    app = AppTest.from_string("""
from views.detection_rules import show_mapping
show_mapping("PRIV-001", {"group_member_removed"})
show_mapping("PRIV-001", {"group_member_added"})
""").run()
    # Only the group addition should produce a technique link.
    assert len(app.markdown) == 1
    assert "T1098/007/" in app.markdown[0].value


def test_recover_invalid_local():
    engine.LOCAL.parent.mkdir()
    engine.LOCAL.write_text("{")
    app = AppTest.from_file(str(config.ROOT / "app.py"), default_timeout=15).run()
    app.radio[0].set_value("Detection Rules").run()
    assert app.error
    app.checkbox[-1].check().run()
    app.button[-1].click().run()
    assert not app.error and not app.exception
    assert engine.load_rules() == engine.load_rules(engine.SETTINGS)


def test_group_editor():
    app = AppTest.from_file(str(config.ROOT / "app.py"), default_timeout=15).run()
    app.radio[0].set_value("Detection Rules").run()
    app.selectbox[0].select("PRIV-001").run()
    app.text_area[0].set_value("")
    app.button[0].click().run()
    assert app.error and not engine.LOCAL.exists()
    app.text_area[0].set_value("Readers")
    app.button[0].click().run()
    results = engine.analyze(engine.sample_events("synthetic_admin.csv"))
    assert [r["event_ids"] for r in results if r["rule_id"] == "PRIV-001"] == [[5]]
