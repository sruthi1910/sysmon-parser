"""Tests for the Sysmon Event ID 1 parser."""

import argparse
import csv
import io
import json
import sys
from pathlib import Path

import pytest

from src.models import ProcessCreationEvent
from src.parser import (
    FIELD_TO_SYSMON_NAME,
    _integrity_level_type,
    compute_stats,
    filter_events,
    format_csv,
    format_json,
    format_jsonl,
    main,
    parse_file,
)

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


def test_format_json_returns_array_even_for_single_event():
    events = parse_file(str(FIXTURE))
    parsed = json.loads(format_json(events))
    assert isinstance(parsed, list)
    assert len(parsed) == 1


def test_format_json_returns_array_for_multiple_events():
    events = parse_file(str(MULTI_FIXTURE))
    assert len(json.loads(format_json(events))) == 3


def test_format_json_returns_empty_array_for_no_events():
    events = filter_events(parse_file(str(FIXTURE)), image_contains="notepad")
    assert json.loads(format_json(events)) == []


def test_format_jsonl_one_object_per_line():
    events = parse_file(str(MULTI_FIXTURE))
    lines = format_jsonl(events).split("\n")
    assert len(lines) == 3
    for line in lines:
        assert "  " not in line
        json.loads(line)


def test_format_jsonl_empty_events_returns_empty_string():
    assert format_jsonl([]) == ""


def test_format_csv_header_uses_sysmon_names_in_model_field_order():
    events = parse_file(str(FIXTURE))
    header = next(csv.reader(io.StringIO(format_csv(events))))
    assert header == list(FIELD_TO_SYSMON_NAME.values())


def test_format_csv_round_trips_field_values():
    events = parse_file(str(FIXTURE))
    row = next(csv.DictReader(io.StringIO(format_csv(events))))
    assert row["Image"] == r"C:\Windows\System32\cmd.exe"
    assert row["User"] == r"DESKTOP-1\Administrator"
    assert row["Hashes"].startswith("MD5=")


def test_format_csv_renders_none_as_empty_string():
    event = ProcessCreationEvent(event_id=1, image="cmd.exe", computer=None)
    row = next(csv.DictReader(io.StringIO(format_csv([event]))))
    assert row["Computer"] == ""


def test_format_csv_quotes_command_lines_with_commas():
    event = ProcessCreationEvent(event_id=1, command_line='cmd.exe /c "a, b, c"')
    row = next(csv.DictReader(io.StringIO(format_csv([event]))))
    assert row["CommandLine"] == 'cmd.exe /c "a, b, c"'


def test_format_csv_handles_zero_events():
    header = next(csv.reader(io.StringIO(format_csv([]))))
    assert header == list(FIELD_TO_SYSMON_NAME.values())
    assert format_csv([]).count("\n") == 0


def test_compute_stats_counts_total_events():
    events = parse_file(str(MULTI_FIXTURE))
    assert compute_stats(events)["total_events"] == 3


def test_compute_stats_counts_unique_processes_and_users():
    events = parse_file(str(MULTI_FIXTURE))
    stats = compute_stats(events)
    assert stats["unique_processes"] == 3
    assert stats["unique_users"] == 2


def test_compute_stats_breaks_down_by_integrity_level_in_canonical_order():
    events = parse_file(str(MULTI_FIXTURE))
    breakdown = compute_stats(events)["events_by_integrity_level"]
    assert breakdown == {"Low": 1, "Medium": 2}
    assert list(breakdown.keys()) == ["Low", "Medium"]


def test_compute_stats_excludes_none_from_unique_counts_and_breakdown():
    events = parse_file(str(FIXTURE)) + [
        ProcessCreationEvent(event_id=1, image=None, user=None, integrity_level=None)
    ]
    stats = compute_stats(events)
    assert stats["total_events"] == 2
    assert stats["unique_processes"] == 1
    assert stats["unique_users"] == 1
    assert stats["events_by_integrity_level"] == {"High": 1}


def test_compute_stats_on_empty_events():
    assert compute_stats([]) == {
        "total_events": 0,
        "unique_processes": 0,
        "unique_users": 0,
        "events_by_integrity_level": {},
    }


def test_main_defaults_to_json_array_output(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["parser.py", str(FIXTURE)])
    main()
    output = json.loads(capsys.readouterr().out)
    assert isinstance(output, list)
    assert len(output) == 1


def test_main_stats_flag_ignores_format(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["parser.py", str(MULTI_FIXTURE), "--stats", "--format", "csv"])
    main()
    output = json.loads(capsys.readouterr().out)
    assert output["total_events"] == 3
