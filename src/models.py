"""Pydantic models for parsed Sysmon events."""

from typing import Optional

from pydantic import BaseModel


class ProcessCreationEvent(BaseModel):
    """A Sysmon Event ID 1 (Process Creation) event."""

    event_id: int
    utc_time: Optional[str] = None
    image: Optional[str] = None
    command_line: Optional[str] = None
    user: Optional[str] = None
    integrity_level: Optional[str] = None
    parent_image: Optional[str] = None
    parent_command_line: Optional[str] = None
    computer: Optional[str] = None
    hashes: Optional[str] = None
