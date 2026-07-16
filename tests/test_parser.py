"""Tests for the Sysmon Event ID 1 parser."""

import argparse
from pathlib import Path

import pytest

from src.parser import _integrity_level_type, filter_events, parse_file

FIXTURE = Path(__file__).parent / "fixtures" / "sample_events.xml"
MULTI_FIXTURE = Path(__file__).parent / "fixtures" / "multi_events.xml"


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


def test_filter_by_image_contains_is_case_insensitive():
    events = parse_file(str(FIXTURE))
    assert len(filter_events(events, image_contains="cmd")) == 1
    assert len(filter_events(events, image_contains="CMD")) == 1
    assert len(filter_events(events, image_contains="notepad")) == 0


def test_filter_by_user_is_case_insensitive_exact_match():
    events = parse_file(str(FIXTURE))
    assert len(filter_events(events, user=r"DESKTOP-1\Administrator")) == 1
    assert len(filter_events(events, user=r"desktop-1\administrator")) == 1
    assert len(filter_events(events, user=r"DESKTOP-1\Guest")) == 0


def test_filter_by_integrity_level_is_case_insensitive():
    events = parse_file(str(FIXTURE))
    assert len(filter_events(events, integrity_level="High")) == 1
    assert len(filter_events(events, integrity_level="high")) == 1
    assert len(filter_events(events, integrity_level="Low")) == 0


def test_filter_combines_criteria_across_multiple_events():
    events = parse_file(str(MULTI_FIXTURE))
    assert len(events) == 3

    assert len(filter_events(events, user="corp\\agarcia")) == 2

    combined = filter_events(events, user="corp\\agarcia", image_contains="powershell")
    assert len(combined) == 1
    assert combined[0].image.endswith("powershell.exe")

    low_integrity = filter_events(events, integrity_level="Low")
    assert len(low_integrity) == 1
    assert low_integrity[0].user == r"CORP\rwhite"


def test_integrity_level_type_normalizes_case():
    assert _integrity_level_type("high") == "High"
    assert _integrity_level_type("SYSTEM") == "System"


def test_integrity_level_type_rejects_invalid_value():
    with pytest.raises(argparse.ArgumentTypeError):
        _integrity_level_type("Critical")
