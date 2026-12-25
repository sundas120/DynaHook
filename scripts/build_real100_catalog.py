"""Build benchmarks/real100/catalog.json: 100 real open-source APKs from F-Droid.

Selection: <30MB, minSdk<=30, nativecode empty or includes x86_64,
diverse categories (round-robin), recently updated first.
Source: https://f-droid.org/repo/index-v2.json (official F-Droid repo).
"""
import json, sys, urllib.request
from collections import defaultdict

INDEX_URL = "https://f-droid.org/repo/index-v2.json"
MAX_SIZE = 30 * 1024 * 1024

def load_index(path=None):
    if path:
        return json.load(open(path))
    with urllib.request.urlopen(INDEX_URL, timeout=300) as r:
        return json.load(r)

def candidates(index):
    out = []
    for pkg, entry in index["packages"].items():
        meta = entry.get("metadata", {})
        best = None
        for ver in entry.get("versions", {}).values():
            man = ver.get("manifest", {})
            sdk = man.get("usesSdk", {})
            native = man.get("nativecode") or []
            f = ver.get("file", {})
            if not f.get("name", "").endswith(".apk"):
                continue
            if f.get("size", 0) > MAX_SIZE or f.get("size", 0) < 100_000:
                continue
            if sdk.get("minSdkVersion", 99) > 30:
                continue
            if native and "x86_64" not in native:
                continue
            if best is None or man.get("versionCode", 0) > best[0]:
                best = (man.get("versionCode", 0), ver)
        if not best:
            continue
        ver = best[1]; man = ver["manifest"]; f = ver["file"]
        name = meta.get("name", {})
        if isinstance(name, dict):
            name = name.get("en-US") or next(iter(name.values()), pkg)
        cats = meta.get("categories") or ["Uncategorized"]
        out.append({
            "package": pkg, "name": name,
            "version": man.get("versionName", ""),
            "version_code": man.get("versionCode", 0),
            "url": "https://f-droid.org/repo" + f["name"],
            "size": f["size"], "sha256": f["sha256"],
            "category": cats[0], "categories": cats,
            "min_sdk": man.get("usesSdk", {}).get("minSdkVersion"),
            "target_sdk": man.get("usesSdk", {}).get("targetSdkVersion"),
            "nativecode": man.get("nativecode") or [],
            "license": meta.get("license", ""),
            "last_updated": meta.get("lastUpdated", 0),
            "source": "F-Droid",
        })
    return out

def select(cands, n=100):
    by_cat = defaultdict(list)
    for c in sorted(cands, key=lambda x: -x["last_updated"]):
        by_cat[c["category"]].append(c)
    picked, seen = [], set()
    cats = sorted(by_cat, key=lambda c: -len(by_cat[c]))
    while len(picked) < n:
        progressed = False
        for cat in cats:
            while by_cat[cat] and by_cat[cat][0]["package"] in seen:
                by_cat[cat].pop(0)
            if by_cat[cat] and len(picked) < n:
                c = by_cat[cat].pop(0)
                picked.append(c); seen.add(c["package"]); progressed = True
        if not progressed:
            break
    return picked

def main():
    index = load_index(sys.argv[1] if len(sys.argv) > 1 else None)
    picked = select(candidates(index), 100)
    assert len(picked) == 100, len(picked)
    import os
    os.makedirs("benchmarks/real100", exist_ok=True)
    doc = {"source": "F-Droid official repo index-v2", "count": 100,
           "criteria": "<30MB, minSdk<=30, nativecode empty or x86_64, diverse categories",
           "apks": picked}
    with open("benchmarks/real100/catalog.json", "w") as fh:
        json.dump(doc, fh, indent=1)
    from collections import Counter
    print(Counter(c["category"] for c in picked))
    print("size MB min/max", min(c["size"] for c in picked)/1e6, max(c["size"] for c in picked)/1e6)

if __name__ == "__main__":
    main()
