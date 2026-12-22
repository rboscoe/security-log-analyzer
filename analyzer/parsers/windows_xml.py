"""Read a single Event or an Events collection, with or without namespaces."""
from io import StringIO

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

from .windows_csv import windows_event


def elements(text):
    """Release each completed record and bound the size of one event tree."""
    depth = 0
    nodes = 0
    try:
        stream = ElementTree.iterparse(StringIO(text), events=("start", "end"), forbid_dtd=True)
        for action, node in stream:
            if action == "start":
                depth += 1
                nodes += 1
                node.tag = node.tag.rsplit("}", 1)[-1]
                if depth == 1:
                    if node.tag not in ("Event", "Events"):
                        raise ValueError("Expected Event or Events")
                    root = node
                    record_depth = 1 if node.tag == "Event" else 2
                    nodes = int(record_depth == 1)
                if depth > 64 or nodes > 4096:
                    raise ValueError("XML event exceeds nesting or element limits")
            else:
                if depth == record_depth:
                    yield node
                    if record_depth == 2:
                        # Release each finished record instead of keeping the whole file in memory.
                        root.remove(node)
                    node.clear()
                    nodes = 0
                depth -= 1
    except (ElementTree.ParseError, DefusedXmlException):
        raise ValueError("Malformed or unsafe XML") from None


def rows(text, year):
    for event in elements(text):
        if event.tag != "Event":
            yield "Unexpected XML element"
            continue
        time = event.find("System/TimeCreated")
        fields = {node.get("Name", "").lower(): (node.text or "").strip()
                  for node in event.findall("EventData/Data")
                  if node.get("Name", "").lower() in {
                      "targetusername", "subjectusername", "ipaddress", "membername", "membersid"
                  }}
        if event.findtext("System/EventID", "").strip() == "1102":
            # Audit clear events can put the operator's name under UserData.
            actor = event.findtext("UserData/LogFileCleared/SubjectUserName", "").strip()
            if actor:
                fields["subjectusername"] = actor
        fields.update(eventid=event.findtext("System/EventID", "").strip(),
                      timestamp=time.get("SystemTime", "") if time is not None else "",
                      computer=event.findtext("System/Computer", ""),
                      message=event.findtext("RenderingInfo/Message", ""))
        yield windows_event(fields)
