"""Parse Sysmon Event ID 1 (Process Creation) events from XML into JSON."""

import argparse
import json
import xml.etree.ElementTree as ET
from typing import List, Optional

try:
    from src.models import ProcessCreationEvent
except ImportError:
    from models import ProcessCreationEvent

NAMESPACE = {"ns": "http://schemas.microsoft.com/win/2004/08/events/event"}


def _find_data_value(event_data: ET.Element, name: str) -> Optional[str]:
    """Return the text of the <Data Name="{name}"> child of an EventData element, if present."""
    for data in event_data.findall("ns:Data", NAMESPACE):
        if data.get("Name") == name:
            return data.text
    return None


def parse_event(event: ET.Element) -> Optional[ProcessCreationEvent]:
    """Convert a single <Event> element into a ProcessCreationEvent, or None if it isn't EventID 1."""
    system = event.find("ns:System", NAMESPACE)
    event_id_el = system.find("ns:EventID", NAMESPACE)
    if event_id_el is None or event_id_el.text != "1":
        return None

    computer_el = system.find("ns:Computer", NAMESPACE)
    computer = computer_el.text if computer_el is not None else None

    event_data = event.find("ns:EventData", NAMESPACE)

    return ProcessCreationEvent(
        event_id=1,
        utc_time=_find_data_value(event_data, "UtcTime"),
        image=_find_data_value(event_data, "Image"),
        command_line=_find_data_value(event_data, "CommandLine"),
        user=_find_data_value(event_data, "User"),
        integrity_level=_find_data_value(event_data, "IntegrityLevel"),
        parent_image=_find_data_value(event_data, "ParentImage"),
        parent_command_line=_find_data_value(event_data, "ParentCommandLine"),
        computer=computer,
        hashes=_find_data_value(event_data, "Hashes"),
    )


def parse_file(path: str) -> List[ProcessCreationEvent]:
    """Parse a Sysmon XML export and return every Event ID 1 event it contains."""
    root = ET.parse(path).getroot()

    events = root.findall("ns:Event", NAMESPACE)
    if not events and root.tag.endswith("Event"):
        events = [root]

    parsed = (parse_event(event) for event in events)
    return [event for event in parsed if event is not None]


def main() -> None:
    arg_parser = argparse.ArgumentParser(
        description="Extract Sysmon Event ID 1 (Process Creation) events as JSON."
    )
    arg_parser.add_argument("sysmon_file", help="Path to a Sysmon XML export")
    args = arg_parser.parse_args()

    events = [event.model_dump() for event in parse_file(args.sysmon_file)]
    output = events[0] if len(events) == 1 else events
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
