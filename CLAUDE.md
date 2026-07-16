# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

Sysmon Event ID 1 Parser — a Python tool that extracts key fields from Sysmon Event ID 1 (Process Creation) XML events and outputs them as JSON.

## Key Fields to Extract

- EventID
- UtcTime
- Image (process path)
- CommandLine
- User
- IntegrityLevel
- ParentImage
- ParentCommandLine
- Computer
- Hashes

## Output Format

- `--format json` (default): a JSON array of event objects — **always an array now, even for a single
  matching event.** (Breaking change: prior versions printed a bare JSON object when exactly one event
  matched; every version now prints an array unconditionally, for consistent downstream parsing.)
- `--format jsonl`: one compact JSON object per line, no indentation — for streaming/piping.
- `--format csv`: CSV with a header row using Sysmon's original field names (`EventID`, `UtcTime`,
  `Image`, `CommandLine`, `User`, `IntegrityLevel`, `ParentImage`, `ParentCommandLine`, `Computer`,
  `Hashes`), in `ProcessCreationEvent`'s declared field order.
- `--stats`: instead of printing events, prints a single indented JSON object of summary statistics
  computed over the filtered event set — total events, unique processes, unique users, and an
  IntegrityLevel breakdown ordered `Low → Medium → High → System` (only levels present in the data are
  included). `--stats` always prints JSON regardless of `--format`, since `--format` describes
  event-row shape and a stats summary isn't a row.
- `None`-valued fields render as JSON `null` in `json`/`jsonl` output and as an empty string in `csv`.

## Commands

- `python -m pytest` — run tests
- `python src/parser.py <sysmon_file>` — parse a Sysmon XML file and print JSON (array) to stdout
- `python src/parser.py <sysmon_file> --format csv` — print as CSV with Sysmon-style headers
- `python src/parser.py <sysmon_file> --format jsonl` — print newline-delimited JSON
- `python src/parser.py <sysmon_file> --stats` — print summary statistics instead of events

## Conventions

- Type hints on all functions
- Comprehensive docstrings
- Pydantic models for data validation

## Architecture

- `src/models.py` — `ProcessCreationEvent`, the Pydantic model for a parsed event (the key fields above).
- `src/parser.py` — parsing logic plus the CLI entrypoint.
  - `parse_file(path)` loads a Sysmon XML export and returns every Event ID 1 event as a `ProcessCreationEvent`, filtering out all other event IDs.
  - `parse_event(event)` converts one `<Event>` XML element, reading `EventID`/`Computer` from `<System>` and the rest from `<EventData>` (`<Data Name="...">` children), matched by the `Name` attribute.
  - Sysmon XML uses the Windows Event Log namespace (`http://schemas.microsoft.com/win/2004/08/events/event`); all element lookups go through the `NAMESPACE` map in `parser.py`.
  - `parser.py` is runnable both as a script (`python src/parser.py`) and as a module during tests (`from src.parser import ...`) — it uses a try/except import for `models` to support both entry points.
  - `format_json(events)`, `format_jsonl(events)`, `format_csv(events)` render a filtered event list
    into output text (no trailing newline); `compute_stats(events)` computes summary statistics as a
    plain dict. `main()` dispatches to one of these based on `--format`/`--stats` and prints the
    result — it contains no formatting logic itself.
- `tests/test_parser.py` — exercises `parse_file` against `tests/fixtures/sample_events.xml`, a fixture containing one Event ID 1 event and one Event ID 3 (network connection) event, to check both field extraction and event-ID filtering.
- `samples/` — real-shaped sample Sysmon XML for manual/CLI testing (as opposed to the pytest fixtures under `tests/fixtures/`).
- A root-level `conftest.py` (empty) exists so pytest adds the project root to `sys.path`, making the `src` package importable from tests without installing the project.

## Architectural Decisions

- **XML parsing** uses the stdlib `xml.etree.ElementTree` rather than a third-party library (e.g. `lxml`) — Sysmon exports are well-formed, and this avoids adding a dependency.
- **Pydantic models** (`ProcessCreationEvent`) validate every parsed event's fields rather than passing around raw dicts.
- **JSON output format**: `--format json` (the default) always prints a JSON array, even for a single
  matching event. **This is a breaking change** from the prior behavior of printing a bare object for
  exactly one match — array-always was chosen for predictable downstream parsing.
- **Filtering** (`filter_events` in `src/parser.py`) is case-insensitive across all criteria and combines multiple filters with AND logic (narrowing, not OR) — there's no "match any" mode.
- **IntegrityLevel validation** happens at argparse startup via a custom `type=` function (`_integrity_level_type`), not `choices=` (which is case-sensitive). An invalid `--integrity-level` value is rejected before the file is parsed, rather than silently producing zero results.
- **`--format` uses plain `choices=`**, not the `_integrity_level_type` case-insensitive-custom-type
  pattern — `--format`'s values are an internal CLI vocabulary, not case-varying data mirrored from
  Sysmon XML, so there's no casing inconsistency to normalize.
- **CSV** uses the stdlib `csv` module rather than manual string joining, so embedded commas/quotes in
  fields like `CommandLine` are escaped correctly. Headers use Sysmon's original PascalCase field names
  (not snake_case) for compatibility with existing Sysmon-oriented tooling.
- **`--stats`** computes over the already-filtered event set and always prints as a single indented
  JSON object regardless of `--format`, silently ignoring `--format` if both are passed.
- **`compute_stats` excludes `None` values** from `unique_processes`, `unique_users`, and the
  `events_by_integrity_level` breakdown (though such events still count toward `total_events`), and
  orders the breakdown by canonical severity (`Low → Medium → High → System`) rather than alphabetically.
- **Current limitation**: the whole XML file is parsed into memory at once (`ET.parse`, not a streaming/iterparse approach). Acceptable for typical Sysmon export sizes; would need revisiting for very large files.
