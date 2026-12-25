"""Our own APK parsers: zip entries, dex header class count, manifest strings.

Binary AndroidManifest full AXML parsing is P6 work; v1 extracts
package/permissions/components heuristically from manifest strings and
says so. No third-party tools.
"""
from __future__ import annotations
import hashlib, re, struct, zipfile

def apk_info(path):
    data = open(path, "rb").read()
    z = zipfile.ZipFile(path)
    names = z.namelist()
    dex = [n for n in names if re.match(r"classes\d*\.dex$", n)]
    class_count = 0
    for n in dex:
        head = z.read(n)[:64]
        if head[:4] == b"dex\n":
            class_count += struct.unpack_from("<I", head, 96 - 64 + 0)[0] if False else 0
            # class_defs_size at offset 96 in dex header
            full = z.read(n)[:112]
            class_count += struct.unpack_from("<I", full, 96)[0]
    manifest_strings = []
    if "AndroidManifest.xml" in names:
        raw = z.read("AndroidManifest.xml")
        manifest_strings = re.findall(rb"[ -~]{4,}", raw)
        manifest_strings = [s.decode() for s in manifest_strings]
        utf16 = re.findall(rb"(?:[ -~]\x00){4,}", raw)
        manifest_strings += [s.decode("utf-16-le", "ignore") for s in utf16]
    perms = sorted({s for s in manifest_strings if s.startswith("android.permission.")})
    libs = sorted({n.split("/")[2] for n in names if n.startswith("lib/") and n.endswith(".so")})
    framework = ("flutter" if "libflutter.so" in libs else
                 "react_native" if "libreactnativejni.so" in libs or "libhermes.so" in libs else
                 "xamarin" if "libmonodroid.so" in libs else "native")
    return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
            "dex_files": dex, "dex_class_count": class_count,
            "permissions": perms, "native_libs": libs, "framework": framework,
            "manifest_parser": "string-heuristic v1 (full AXML parser pending P6)"}
