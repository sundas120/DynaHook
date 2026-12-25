"""UI explorer + scenarios (G2/G10): uiautomator dump parsing,
DFS with UI-state hashing, rule-based input, YAML scenario steps."""
from __future__ import annotations
import hashlib, re
import xml.etree.ElementTree as ET

def parse_ui_dump(xml_text):
    root = ET.fromstring(xml_text)
    nodes = []
    for n in root.iter("node"):
        a = n.attrib
        nodes.append({"text": a.get("text",""), "resource_id": a.get("resource-id",""),
                      "class": a.get("class",""), "clickable": a.get("clickable") == "true",
                      "bounds": a.get("bounds",""), "package": a.get("package","")})
    return nodes

def state_hash(nodes):
    sig = "|".join(sorted(f"{n['resource_id']}:{n['text']}" for n in nodes))
    return hashlib.sha256(sig.encode()).hexdigest()[:16]

def input_for(node):
    rid = (node["resource_id"] + " " + node["text"]).lower()
    if "email" in rid: return "tester@example.com"
    if "pass" in rid: return "Test1234!"
    if "phone" in rid or "mobile" in rid: return "03001234567"
    if "zip" in rid or "postal" in rid: return "54000"
    if "age" in rid or "number" in rid or "otp" in rid: return "1234"
    if "name" in rid: return "Test User"
    if "url" in rid: return "https://example.com"
    return "test"

def tap_command(node):
    m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node["bounds"])
    if not m:
        return None
    x1,y1,x2,y2 = map(int, m.groups())
    return ["shell","input","tap",str((x1+x2)//2),str((y1+y2)//2)]

class Explorer:
    """Depth-first exploration plan over observed UI states (host logic;
    device execution feeds dumps in). Fixed seed => repeatable."""
    def __init__(self, max_depth=6, max_states=200, control=None,
                 on_blocked=None):
        self.max_depth, self.max_states = max_depth, max_states
        self.visited = set(); self.actions = []
        # Manual-control integration: when the app blocks auto
        # exploration, pause and hand over to the user; resume after.
        self.control = control
        self.on_blocked = on_blocked
        self.paused = False
        self.blocked_reason = None
        self._repeat_states = 0

    def pause(self, reason="manual"):
        self.paused = True
        self.blocked_reason = reason
        if self.control is not None:
            try:
                self.control.blocked(reason)
            except Exception:
                pass
        if self.on_blocked is not None:
            self.on_blocked(reason)
        return self.paused

    def resume(self):
        self.paused = False
        self.blocked_reason = None
        self._repeat_states = 0
        if self.control is not None:
            try:
                self.control.resume_auto()
            except Exception:
                pass
        return self.paused

    def check_blocked(self, logcat_text="", ui_text="", died_early=False):
        """Detect a block; pause + notify. Returns reason or None."""
        from ..manual import detect_blocked
        reason = detect_blocked(logcat_text, ui_text, died_early=died_early,
                                no_progress=self._repeat_states >= 3)
        if reason:
            self.pause(reason)
        return reason
    def observe(self, nodes, depth=0):
        if self.paused:
            return []
        h = state_hash(nodes)
        if h in self.visited:
            self._repeat_states += 1
            if self._repeat_states >= 3:
                self.check_blocked()
            return []
        self._repeat_states = 0
        if depth > self.max_depth or len(self.visited) >= self.max_states:
            return []
        self.visited.add(h)
        plan = []
        for n in nodes:
            if "EditText" in n["class"]:
                plan.append({"action":"input","resource_id":n["resource_id"],
                             "value":input_for(n)})
            elif n["clickable"] and n["text"]:
                cmd = tap_command(n)
                if cmd: plan.append({"action":"tap","text":n["text"],"cmd":cmd})
        self.actions.extend(plan)
        return plan

def parse_scenario(text, env=None):
    """YAML scenario subset: steps list of flat maps. Credentials only
    from environment variables (${VAR}); redacted in logs."""
    import os
    env = env if env is not None else os.environ
    steps, current = [], None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.strip().startswith("#") or line.startswith("steps:"):
            continue
        if line.lstrip().startswith("- "):
            current = {}; steps.append(current)
            rest = line.lstrip()[2:]
            if ":" in rest:
                k,v = rest.split(":",1); current[k.strip()] = v.strip()
            continue
        if ":" in line and current is not None:
            k,v = line.split(":",1); current[k.strip()] = v.strip()
    for s in steps:
        for k,v in list(s.items()):
            for var in re.findall(r"\$\{(\w+)\}", str(v)):
                if var not in env:
                    raise ValueError(f"scenario env var {var} not set")
                s[k] = str(v).replace(f"${{{var}}}", env[var])
                s[k+"_redacted"] = True
    return steps
