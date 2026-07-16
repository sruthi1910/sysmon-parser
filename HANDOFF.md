# HANDOFF

Status and continuation notes for the Sysmon Event ID 1 Parser project.

## What it does

A Python CLI tool that extracts Sysmon Event ID 1 (Process Creation) events from Windows Event Log XML exports and outputs them as JSON. It pulls out the fields that matter for investigating process execution: `EventID`, `UtcTime`, `Image`, `CommandLine`, `User`, `IntegrityLevel`, `ParentImage`, `ParentCommandLine`, `Computer`, `Hashes`.

### Features built so far

- **XML parsing** — reads a Sysmon XML export (one or more `<Event>` elements under an `<Events>` root, or a single bare `<Event>`), filters to Event ID 1 only, and validates each event through a Pydantic model.
- **Multi-event support** — a file can contain any number of Event ID 1 events; non-Event-ID-1 events (e.g. network connections, EventID 3) are silently skipped.
- **Filtering** — results can be narrowed by:
  - `--image-contains` — substring match against `Image`
  - `--user` — exact match against `User`
  - `--integrity-level` — exact match against `IntegrityLevel`, restricted to `Low`, `Medium`, `High`, `System`
  
  All three can be combined (AND logic), and all matching is case-insensitive.
- **Output formats** (`--format`) — `json` (default, a JSON array — **always an array, even for a
  single event**, a breaking change from earlier versions that printed a bare object for exactly one
  match), `jsonl` (one compact JSON object per line, for streaming/piping), and `csv` (header row using
  Sysmon's original field names — `EventID`, `UtcTime`, etc.).
- **Stats** (`--stats`) — prints summary statistics over the filtered event set instead of the events
  themselves: total events, unique processes, unique users, and an IntegrityLevel breakdown ordered
  `Low → Medium → High → System`. Always JSON, regardless of `--format`.

## How to use it

```bash
# Parse a file, no filtering
python src/parser.py samples/event1.xml

# Parse a multi-event file
python src/parser.py samples/multi_events.xml

# Filter to events whose Image contains "powershell"
python src/parser.py samples/multi_events.xml --image-contains powershell

# Filter to a specific user (case-insensitive exact match)
python src/parser.py samples/multi_events.xml --user "corp\agarcia"

# Filter to a specific integrity level
python src/parser.py samples/multi_events.xml --integrity-level low

# Combine filters (AND logic)
python src/parser.py samples/multi_events.xml --user "CORP\agarcia" --image-contains cmd

# Invalid --integrity-level values are rejected before the file is even parsed
python src/parser.py samples/multi_events.xml --integrity-level Critical
# -> error: argument --integrity-level: invalid choice: 'Critical' (choose from Low, Medium, High, System)

# Newline-delimited JSON, for streaming/piping
python src/parser.py samples/multi_events.xml --format jsonl

# CSV with Sysmon-style headers
python src/parser.py samples/multi_events.xml --format csv

# Summary statistics instead of events (always JSON, ignores --format)
python src/parser.py samples/multi_events.xml --stats
```

Run the test suite:

```bash
python -m pytest -v
```

## Architecture and design decisions

- **`src/models.py`** — `ProcessCreationEvent`, a Pydantic `BaseModel` holding the extracted fields. All fields except `event_id` are `Optional[str]`, since Sysmon events don't always populate every field.
- **`src/parser.py`** — all parsing, filtering, and the CLI entrypoint:
  - `parse_event(event)` converts one `<Event>` XML element into a `ProcessCreationEvent`, or `None` if it isn't Event ID 1. `EventID`/`Computer` come from `<System>`; everything else comes from `<EventData>/<Data Name="...">` children, looked up by the `Name` attribute via `_find_data_value`.
  - `parse_file(path)` loads the whole document and maps `parse_event` over every `<Event>`, dropping the `None`s.
  - `filter_events(events, image_contains=None, user=None, integrity_level=None)` applies the three optional filters as a plain Python list comprehension chain — no external filtering library, since the criteria are simple substring/equality checks. Each filter step is skipped entirely (not applied as a no-op) when its argument is `None`, and events with a `None` value for the relevant field never match a filter.
  - `_integrity_level_type(value)` is a custom `argparse` `type=` function rather than `choices=[...]`, because `choices` compares case-sensitively and we wanted `--integrity-level low` to work and normalize to `Low`. It raises `argparse.ArgumentTypeError` on an unrecognized value, which makes argparse reject the input **before** `parse_file` ever runs — fast, clear failure instead of a silent empty result.
  - `format_json`/`format_jsonl`/`format_csv` each take a filtered event list and return output text (no trailing newline); `compute_stats` returns a summary dict. `main()` just dispatches to one of these — it holds no formatting logic itself.
  - `--format` uses plain `choices=` (unlike `--integrity-level`) since its values are an internal CLI vocabulary, not case-varying data from Sysmon XML.
  - `format_csv` uses the stdlib `csv` module (not manual string joining) so embedded commas/quotes in fields like `CommandLine` are escaped correctly; headers come from a `FIELD_TO_SYSMON_NAME` mapping (PascalCase) rather than the snake_case model field names, for compatibility with existing Sysmon tooling.
  - `compute_stats` excludes `None` values from `unique_processes`/`unique_users`/`events_by_integrity_level` (though such events still count toward `total_events`), and orders the IntegrityLevel breakdown by canonical severity (`Low → Medium → High → System`), omitting levels with zero matches rather than showing them as `0`.
  - **`xml.etree.ElementTree`** (stdlib) is used for XML parsing rather than a third-party library (e.g. `lxml`) — Sysmon exports are well-formed, standard-library parsing is sufficient, and it avoids adding a dependency.
  - **Namespace handling**: Sysmon/Windows Event Log XML declares the namespace `http://schemas.microsoft.com/win/2004/08/events/event`. All element lookups go through the single `NAMESPACE` dict so the namespace URI isn't repeated throughout the code.
  - **Case-insensitivity**: implemented with `.lower()` comparisons rather than `re.IGNORECASE`, since all three filters are plain substring/equality checks, not regex.
  - **AND logic**: filters compose by narrowing the `events` list sequentially — there's no OR mode. This matches the common investigative use case ("this user AND this process") and keeps the filter function simple.
  - `parser.py` supports being run both as a script (`python src/parser.py`) and imported as a module in tests (`from src.parser import ...`) via a `try/except ImportError` around the `models` import.
- **`tests/test_parser.py`** — covers field extraction, Event-ID filtering, each of the three filters individually (case sensitivity included), combined-filter AND logic across multiple events, and the `_integrity_level_type` validator (both normalization and rejection).
- **`tests/fixtures/`** — XML fixtures used only by pytest (`sample_events.xml` — one Event ID 1 + one Event ID 3; `multi_events.xml` — three Event ID 1 events across two users).
- **`samples/`** — hand-crafted XML for manual CLI testing, separate from the pytest fixtures (`event1.xml` — single event; `multi_events.xml` — three events, used in the filtering examples above).
- **`conftest.py`** (empty, at repo root) — exists solely so pytest adds the project root to `sys.path`, making `src` importable in tests without installing the package.

## What's left to do

No formal spec exists yet for further numbered sections (e.g. "2.7", "2.8") — nothing under that naming currently lives in this repo or its git history (`git log` shows only sections 2.3–2.5 so far). Treat any such numbering as coming from an external tracker, not this codebase. Reasonable next steps based on the current state:

- **Real Sysmon input**: everything has been tested against hand-crafted fixtures/samples. Validate against actual Sysmon exports (e.g. from `wevtutil epl` or Event Viewer's "Save Filtered Log As XML"), which may include quirks (e.g. multiple `RuleName` formats, missing fields, different root element shapes) not yet covered.
- **Additional filters**: e.g. time-range filtering on `UtcTime`, `ParentImage` substring matching, `Hashes` lookup.
- **Output-to-file**: `--output <path>` to write to a file instead of only stdout (currently every format is print-to-stdout only).
- **Error handling at the CLI boundary**: currently a malformed XML file or missing file will raise an unhandled `xml.etree.ElementTree.ParseError` / `FileNotFoundError` with a raw Python traceback rather than a clean CLI error message.
- **Packaging**: `pyproject.toml` currently only declares dependencies; there's no `[project.scripts]` entry point, so the tool is only run via `python src/parser.py`, not as an installed command.

## Continuing development in Claude Code

- Repo: `https://github.com/sruthi1910/sysmon-parser`, single branch `main`.
- `CLAUDE.md` at the repo root documents the architecture for Claude Code sessions — keep it in sync when adding new modules or CLI flags.
- Local dev setup: a `.venv` virtualenv already exists in the repo (gitignored) with `pydantic` and `pytest` installed. Activate it or call `.venv/bin/python` directly.
- Commit convention so far has been one commit per numbered "section" of work (see `git log`), with a message describing what was verified/added in that section — follow the same pattern for new work unless told otherwise.
- Before committing, run `python -m pytest -v` and manually exercise `src/parser.py` against a file in `samples/` to confirm CLI behavior, not just unit tests.
