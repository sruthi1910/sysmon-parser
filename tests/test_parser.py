"""Tests for the Sysmon Event ID 1 parser."""

from pathlib import Path

from src.parser import parse_file

FIXTURE = Path(__file__).parent / "fixtures" / "sample_events.xml"


def test_parses_process_creation_event():
    events = parse_file(str(FIXTURE))
    assert len(events) == 1

    event = events[0]
    assert event.event_id == 1
    assert event.utc_time == "2024-01-15 10:30:00.123"
    assert event.image == r"C:\Windows\System32\cmd.exe"
    assert event.command_line == "cmd.exe /c whoami"
    assert event.user == r"DESKTOP-1\Administrator"
    assert event.integrity_level == "High"
    assert event.parent_image == r"C:\Windows\explorer.exe"
    assert event.parent_command_line == r"C:\Windows\Explorer.EXE"
    assert event.computer == "DESKTOP-1.contoso.com"
    assert event.hashes.startswith("MD5=")


def test_ignores_non_process_creation_events():
    events = parse_file(str(FIXTURE))
    assert all(event.event_id == 1 for event in events)
