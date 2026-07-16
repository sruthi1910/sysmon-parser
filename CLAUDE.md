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

JSON — a single object when one event is parsed, an array when multiple events are parsed.

## Commands

- `python -m pytest` — run tests
- `python src/parser.py <sysmon_file>` — parse a Sysmon XML file and print JSON to stdout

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
- `tests/test_parser.py` — exercises `parse_file` against `tests/fixtures/sample_events.xml`, a fixture containing one Event ID 1 event and one Event ID 3 (network connection) event, to check both field extraction and event-ID filtering.
- `samples/` — real-shaped sample Sysmon XML for manual/CLI testing (as opposed to the pytest fixtures under `tests/fixtures/`).
- A root-level `conftest.py` (empty) exists so pytest adds the project root to `sys.path`, making the `src` package importable from tests without installing the project.

## Architectural Decisions

- **XML parsing** uses the stdlib `xml.etree.ElementTree` rather than a third-party library (e.g. `lxml`) — Sysmon exports are well-formed, and this avoids adding a dependency.
- **Pydantic models** (`ProcessCreationEvent`) validate every parsed event's fields rather than passing around raw dicts.
- **JSON output format**: a single JSON object when exactly one event matches, a JSON array when zero or multiple events match.
- **Filtering** (`filter_events` in `src/parser.py`) is case-insensitive across all criteria and combines multiple filters with AND logic (narrowing, not OR) — there's no "match any" mode.
- **IntegrityLevel validation** happens at argparse startup via a custom `type=` function (`_integrity_level_type`), not `choices=` (which is case-sensitive). An invalid `--integrity-level` value is rejected before the file is parsed, rather than silently producing zero results.
- **Current limitation**: the whole XML file is parsed into memory at once (`ET.parse`, not a streaming/iterparse approach). Acceptable for typical Sysmon export sizes; would need revisiting for very large files.
