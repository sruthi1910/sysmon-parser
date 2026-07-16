"""Parse Sysmon Event ID 1 (Process Creation) events from XML into JSON."""

import argparse
import csv
import io
import json
import xml.etree.ElementTree as ET
from collections import Counter
from typing import List, Optional

try:
    from src.models import ProcessCreationEvent
except ImportError:
    from models import ProcessCreationEvent

NAMESPACE = {"ns": "http://schemas.microsoft.com/win/2004/08/events/event"}

VALID_INTEGRITY_LEVELS = ["Low", "Medium", "High", "System"]

FIELD_TO_SYSMON_NAME = {
    "event_id": "EventID",
    "utc_time": "UtcTime",
    "image": "Image",
    "command_line": "CommandLine",
    "user": "User",
    "integrity_level": "IntegrityLevel",
    "parent_image": "ParentImage",
    "parent_command_line": "ParentCommandLine",
    "computer": "Computer",
    "hashes": "Hashes",
}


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


def filter_events(
    events: List[ProcessCreationEvent],
    image_contains: Optional[str] = None,
    user: Optional[str] = None,
    integrity_level: Optional[str] = None,
) -> List[ProcessCreationEvent]:
    """Filter events by Image substring, exact User, and/or exact IntegrityLevel (all case-insensitive)."""
    if image_contains is not None:
        needle = image_contains.lower()
        events = [e for e in events if e.image is not None and needle in e.image.lower()]
    if user is not None:
        target = user.lower()
        events = [e for e in events if e.user is not None and e.user.lower() == target]
    if integrity_level is not None:
        target = integrity_level.lower()
        events = [e for e in events if e.integrity_level is not None and e.integrity_level.lower() == target]
    return events


def format_json(events: List[ProcessCreationEvent]) -> str:
    """Render events as an indented JSON array (always an array, even for zero or one event)."""
    return json.dumps([event.model_dump() for event in events], indent=2)


def format_jsonl(events: List[ProcessCreationEvent]) -> str:
    """Render events as newline-delimited JSON (one compact object per line, no indentation)."""
    return "\n".join(json.dumps(event.model_dump()) for event in events)


def format_csv(events: List[ProcessCreationEvent]) -> str:
    """Render events as CSV with a Sysmon-style header row (EventID, UtcTime, ...)."""
    fieldnames = list(ProcessCreationEvent.model_fields.keys())
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(FIELD_TO_SYSMON_NAME[name] for name in fieldnames)
    for event in events:
        data = event.model_dump()
        writer.writerow(data[name] for name in fieldnames)
    return buffer.getvalue().rstrip("\n")


def compute_stats(events: List[ProcessCreationEvent]) -> dict:
    """Compute summary statistics (counts, unique processes/users, IntegrityLevel breakdown) over events."""
    integrity_counts = Counter(e.integrity_level for e in events if e.integrity_level is not None)
    breakdown = {
        level: integrity_counts[level]
        for level in VALID_INTEGRITY_LEVELS
        if integrity_counts[level] > 0
    }
    return {
        "total_events": len(events),
        "unique_processes": len({e.image for e in events if e.image is not None}),
        "unique_users": len({e.user for e in events if e.user is not None}),
        "events_by_integrity_level": breakdown,
    }


def _integrity_level_type(value: str) -> str:
    """Argparse type that case-insensitively validates an IntegrityLevel, returning its canonical casing."""
    match = next((level for level in VALID_INTEGRITY_LEVELS if level.lower() == value.lower()), None)
    if match is None:
        raise argparse.ArgumentTypeError(
            f"invalid choice: {value!r} (choose from {', '.join(VALID_INTEGRITY_LEVELS)})"
        )
    return match


def main() -> None:
    arg_parser = argparse.ArgumentParser(
        description="Extract Sysmon Event ID 1 (Process Creation) events as JSON."
    )
    arg_parser.add_argument("sysmon_file", help="Path to a Sysmon XML export")
    arg_parser.add_argument(
        "--image-contains",
        help="Filter to events whose Image contains this substring (case-insensitive)",
    )
    arg_parser.add_argument(
        "--user",
        help="Filter to events with this exact User (case-insensitive)",
    )
    arg_parser.add_argument(
        "--integrity-level",
        type=_integrity_level_type,
        help=f"Filter to events with this exact IntegrityLevel (case-insensitive; one of {', '.join(VALID_INTEGRITY_LEVELS)})",
    )
    arg_parser.add_argument(
        "--format",
        choices=["json", "jsonl", "csv"],
        default="json",
        help="Output format for events: json (indented array), jsonl (one compact object per line), "
        "or csv (default: json)",
    )
    arg_parser.add_argument(
        "--stats",
        action="store_true",
        help="Print summary statistics for the filtered events instead of the events themselves "
        "(ignores --format)",
    )
    args = arg_parser.parse_args()

    events = filter_events(
        parse_file(args.sysmon_file),
        image_contains=args.image_contains,
        user=args.user,
        integrity_level=args.integrity_level,
    )

    if args.stats:
        print(json.dumps(compute_stats(events), indent=2))
        return

    formatters = {"json": format_json, "jsonl": format_jsonl, "csv": format_csv}
    print(formatters[args.format](events))


if __name__ == "__main__":
    main()
