"""Edit one detection rule at a time."""
import streamlit as st

from analyzer.detections import engine
from analyzer.detections.catalog import GUIDANCE, mapping_for, RATIONALE


def show_mapping(rule, evidence=None):
    mapping = mapping_for(rule, evidence)
    if mapping:
        code, name, tactic = mapping
        url = "https://attack.mitre.org/techniques/" + code.replace(".", "/") + "/"
        st.markdown(f"Possible MITRE ATT&CK match · [{code} · {name}]({url}) · {tactic}")
    else:
        st.caption("No MITRE ATT&CK mapping")
    st.caption(RATIONALE.get(rule, "Review supporting events."))


def editor(settings):
    rule = st.selectbox("Rule", list(engine.NAMES),
                        format_func=lambda key: f"{key} · {engine.NAMES[key][0]}")
    options = settings[rule]
    description, benign = GUIDANCE[rule]
    st.write(description)
    st.caption(f"Possible false positive · {benign}")
    show_mapping(rule)
    # After a reset, new widget keys keep Streamlit from bringing back old values.
    prefix = f"{rule}_{st.session_state.get('rule_version', 0)}"
    with st.form(prefix):
        options["enabled"] = st.checkbox("Enabled", options["enabled"], key=prefix + "enabled")
        options["severity"] = st.selectbox("Severity", engine.SEVERITIES,
            index=engine.SEVERITIES.index(options["severity"]), key=prefix + "severity")
        for key in ("threshold", "minutes"):
            if key in options:
                label = "Window in minutes" if key == "minutes" else (
                    "Distinct accounts" if rule == "AUTH-004" else "Failed attempts")
                options[key] = st.number_input(label, 1, 1_000_000, options[key], key=prefix + key)
        for key in ("expected_creators", "expected_accounts", "groups"):
            if key in options:
                text = st.text_area(key.replace("_", " ").capitalize() + " (one per line)",
                                    "\n".join(options[key]), key=prefix + key)
                options[key] = [line.strip() for line in text.splitlines() if line.strip()]
        if st.form_submit_button("Save rule", type="primary"):
            engine.save_rules(settings)
            st.success(f"{rule} saved. Run detection to apply changes.")


def render():
    st.header("Detection Rules")
    st.caption("Save before switching rules. Changes affect future scans. Existing alerts keep their severity.")
    if st.session_state.pop("restored", False):
        st.success("Restored all rule defaults.")
    try:
        editor(engine.load_rules())
    except ValueError as error:
        st.error(f"Invalid settings. {error}")
    except OSError:
        st.error("Unable to read or save local settings.")
    with st.expander("Restore all defaults"):
        confirmed = st.checkbox("Discard local settings for all eight rules")
        if st.button("Restore defaults", disabled=not confirmed):
            try:
                engine.restore_defaults()
            except (OSError, ValueError):
                st.error("Cannot restore defaults. Check the base configuration and file permissions.")
                return
            st.session_state.rule_version = st.session_state.get("rule_version", 0) + 1
            st.session_state.restored = True
            st.rerun()
