"""Reserved ingest API for future companion VPN APK (section 12)."""
from ..events import Event
def ingest_event(payload: dict) -> Event:
    if payload.get("source") != "device_apk":
        raise ValueError("ingest accepts source=device_apk only")
    return Event.from_dict(payload)
