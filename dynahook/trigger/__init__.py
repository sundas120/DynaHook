"""Finding-driven trigger plans (G1): fixed rule table, deterministic."""
from __future__ import annotations

def plan_for(finding, pkg, manifest=None):
    """Return list of adb command arg-lists (benign probes only)."""
    manifest = manifest or {}
    comp = finding.component_name
    if finding.type == "exported_component" and comp:
        kind = manifest.get("components", {}).get(comp, {}).get("kind", "activity")
        if kind == "activity":
            return [["shell","am","start","-n",f"{pkg}/{comp}"]]
        if kind == "service":
            return [["shell","am","start-foreground-service","-n",f"{pkg}/{comp}"]]
        if kind == "receiver":
            actions = manifest.get("components",{}).get(comp,{}).get("actions") or ["android.intent.action.BOOT_COMPLETED"]
            return [["shell","am","broadcast","-n",f"{pkg}/{comp}","-a",a] for a in actions]
        if kind == "provider":
            auth = manifest.get("components",{}).get(comp,{}).get("authority", pkg)
            return [["shell","content","query","--uri",f"content://{auth}/"],
                    ["shell","content","query","--uri",f"content://{auth}/'"],
                    ["shell","content","query","--uri",f"content://{auth}/../"]]
    links = manifest.get("deep_links", [])
    if links:
        return [["shell","am","start","-a","android.intent.action.VIEW","-d",u] for u in links]
    # crypto/storage/url findings: biased UI exploration (host runs explorer)
    return [["ui-explore","--bias-class", finding.class_name or pkg]]

def plan_all(findings, pkg, manifest=None):
    return {f.id: plan_for(f, pkg, manifest) for f in findings}
