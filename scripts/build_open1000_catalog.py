#!/usr/bin/env python3
"""Select ~1000 smallest diverse open-source APKs from F-Droid index-v2."""
import json, collections, pathlib, sys

index_path = sys.argv[1] if len(sys.argv) > 1 else "/tmp/open1000/index-v2.json"
out_path = pathlib.Path.home() / "workspace/DynaHook/benchmarks/open1000/catalog.json"
d = json.load(open(index_path))
cands = []
for pkg, info in d["packages"].items():
    versions = info.get("versions", {})
    if not versions:
        continue
    # latest version = max versionCode
    best = None
    for v in versions.values():
        vc_i = v.get("manifest", {}).get("versionCode", 0)
        if best is None or vc_i > best[0]:
            best = (vc_i, v)
    if not best:
        continue
    vc, v = best
    manifest = v.get("manifest", {})
    uses_sdk = manifest.get("usesSdk", {})
    min_sdk = uses_sdk.get("minSdkVersion")
    native = manifest.get("nativecode", []) or []
    file_info = v.get("file", {})
    size = file_info.get("size")
    name = file_info.get("name", "")
    sha = file_info.get("sha256")
    if not size or not name.endswith(".apk"):
        continue
    if min_sdk is not None and min_sdk > 30:
        continue
    if native and "x86_64" not in native:
        continue
    meta = info.get("metadata", {})
    cats = meta.get("categories", []) or ["Unknown"]
    en_name = ""
    nm = meta.get("name", {})
    if isinstance(nm, dict):
        en_name = nm.get("en-US") or next(iter(nm.values()), pkg)
    else:
        en_name = str(nm or pkg)
    cands.append({
        "package": pkg, "name": en_name,
        "version": manifest.get("versionName", ""), "version_code": vc,
        "url": "https://f-droid.org/repo/" + name.lstrip("/"),
        "size": size, "sha256": sha,
        "category": cats[0], "categories": cats,
        "min_sdk": min_sdk, "target_sdk": uses_sdk.get("targetSdkVersion"),
        "nativecode": native, "license": meta.get("license", ""),
        "source": "F-Droid",
    })

print("candidates", len(cands))
for cap in (1_000_000, 2_000_000, 3_000_000, 5_000_000, 10_000_000):
    print(cap, sum(1 for c in cands if c["size"] < cap))

# diverse: round-robin by category, smallest first within category, prefer <3MB
cands.sort(key=lambda c: c["size"])
by_cat = collections.defaultdict(list)
for c in cands:
    by_cat[c["category"]].append(c)
selected, seen = [], set()
# first pass <3MB round robin, then relax
for cap in (3_000_000, 5_000_000, 10_000_000, 30_000_000):
    idx = 0
    while len(selected) < 1000:
        progressed = False
        for cat in sorted(by_cat):
            lst = by_cat[cat]
            # find next under cap not seen
            while idx < len(lst) and (lst[idx]["package"] in seen or lst[idx]["size"] >= cap):
                if lst[idx]["size"] >= cap and lst[idx]["package"] not in seen:
                    break
                idx += 1
            # simpler: scan
            for c in lst:
                if c["package"] not in seen and c["size"] < cap:
                    selected.append(c); seen.add(c["package"]); progressed = True
                    break
            if len(selected) >= 1000:
                break
        if not progressed:
            break
    print("cap", cap, "selected", len(selected))
    if len(selected) >= 1000:
        break

selected = selected[:1000]
out_path.parent.mkdir(parents=True, exist_ok=True)
out = {"source": "F-Droid official repo index-v2",
       "count": len(selected),
       "criteria": "smallest diverse (round-robin category), prefer <3MB, minSdk<=30, nativecode empty or x86_64",
       "total_bytes": sum(c["size"] for c in selected),
       "max_size": max(c["size"] for c in selected),
       "categories": dict(collections.Counter(c["category"] for c in selected)),
       "apks": selected}
out_path.write_text(json.dumps(out, indent=1))
print("selected", len(selected), "total MB", round(out["total_bytes"]/1e6,1),
      "max MB", round(out["max_size"]/1e6,2), "cats", len(out["categories"]))
print(out["categories"])
