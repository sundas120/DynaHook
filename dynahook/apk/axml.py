"""Our own binary AndroidManifest (AXML) parser.

Parses the string pool (UTF-8 and UTF-16) and start-element chunks to
extract package, permissions, components, intent actions and deep
links. Written from the public AXML format; no third-party tools.
"""
from __future__ import annotations
import struct, zipfile

def _string_pool(data, off):
    # ResChunk_header(8) + ResStringPool_header(20)
    _type, _hsize, _size = struct.unpack_from("<HHI", data, off)
    count, _styles, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", data, off+8)
    utf8 = bool(flags & (1 << 8))
    offsets = struct.unpack_from(f"<{count}I", data, off+28)
    base = off + strings_start
    out = []
    for o in offsets:
        p = base + o
        if utf8:
            # u8 char len (maybe 2 bytes), u8 byte len (maybe 2 bytes)
            for _ in range(2):
                b = data[p]; p += 1
                if b & 0x80:
                    p += 1
            end = data.index(b"\x00", p)
            out.append(data[p:end].decode("utf-8", "replace"))
        else:
            (ln,) = struct.unpack_from("<H", data, p); p += 2
            if ln & 0x8000:
                (lo,) = struct.unpack_from("<H", data, p); p += 2
                ln = ((ln & 0x7FFF) << 16) | lo
            out.append(data[p:p+ln*2].decode("utf-16-le", "replace"))
    return out

def parse_axml(data):
    if len(data) < 8 or struct.unpack_from("<H", data)[0] != 0x0003:
        raise ValueError("not AXML (bad magic)")
    strings, elements = [], []
    off = 8
    while off + 8 <= len(data):
        ctype, hsize, size = struct.unpack_from("<HHI", data, off)
        if size < 8:
            break
        if ctype == 0x0001:  # string pool
            strings = _string_pool(data, off)
        elif ctype == 0x0102:  # start element
            # header(16) + attrExt: ns,name,attrStart,attrSize,attrCount,...
            _ns, name_idx = struct.unpack_from("<II", data, off+16)
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, off+24)
            attrs = {}
            aoff = off + 16 + attr_start
            for i in range(attr_count):
                ans, aname, araw = struct.unpack_from("<III", data, aoff + i*attr_size)
                _vsize, _zero, vtype, vdata = struct.unpack_from("<HBBI", data, aoff + i*attr_size + 12)
                key = strings[aname] if aname < len(strings) else str(aname)
                if vtype == 0x03 and vdata < len(strings):
                    val = strings[vdata]
                elif vtype == 0x12:
                    val = bool(vdata)
                else:
                    val = vdata
                attrs[key] = val
            elements.append({"tag": strings[name_idx] if name_idx < len(strings) else str(name_idx),
                             "attrs": attrs})
        off += size
    return strings, elements

def manifest_info(apk_path):
    with zipfile.ZipFile(apk_path) as z:
        data = z.read("AndroidManifest.xml")
    _strings, elements = parse_axml(data)
    info = {"package": "", "permissions": [], "activities": [],
            "components": {}, "deep_links": []}
    current = None
    for el in elements:
        tag, a = el["tag"], el["attrs"]
        if tag == "manifest":
            info["package"] = a.get("package", "")
        elif tag in ("uses-permission", "uses-permission-sdk-23"):
            if a.get("name"): info["permissions"].append(a["name"])
        elif tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            name = a.get("name", "")
            if name.startswith("."):
                name = info["package"] + name
            kind = "activity" if tag.startswith("activity") else tag
            current = name
            info["components"][name] = {
                "kind": kind, "exported": a.get("exported"),
                "authority": a.get("authorities", ""), "actions": []}
            if kind == "activity":
                info["activities"].append(name)
        elif tag == "action" and current:
            if a.get("name"):
                info["components"][current]["actions"].append(a["name"])
        elif tag == "data":
            scheme, host, path = a.get("scheme"), a.get("host"), a.get("path") or a.get("pathPrefix") or ""
            if scheme and host:
                info["deep_links"].append(f"{scheme}://{host}{path or '/probe'}")
    info["permissions"] = sorted(set(info["permissions"]))
    return info
