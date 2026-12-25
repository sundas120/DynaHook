"""Static findings input (section 10), validated, unknown fields reported."""
from __future__ import annotations
from dataclasses import dataclass, field

TYPES = {"weak_crypto","hardcoded_secret","cleartext_http","insecure_storage",
         "exported_component","webview_misconfig","ssl_validation_disabled",
         "sensitive_logging","other"}

@dataclass
class Finding:
    id: str
    type: str
    class_name: str = ""
    method: str = ""
    line: int | None = None
    string_values: list = field(default_factory=list)
    component_name: str = ""
    owasp: str = ""
    severity: str = ""
    category: str = ""
    title: str = ""
    cwe: str = ""

    @classmethod
    def from_dict(cls, d):
        d = dict(d)
        if "class" in d:
            d["class_name"] = d.pop("class")
        unknown = set(d) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"finding {d.get('id')}: unknown fields {sorted(unknown)}")
        f = cls(**d)
        if f.type not in TYPES:
            raise ValueError(f"finding {f.id}: bad type {f.type!r}")
        return f

def load_findings(path):
    import json, pathlib
    data = json.loads(pathlib.Path(path).read_text())
    if not isinstance(data, list):
        raise ValueError("findings file must be a JSON list")
    return [Finding.from_dict(d) for d in data]
