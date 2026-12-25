#pragma once
#include <cstdint>
#include <string>
// Length-prefixed JSON protocol (section 3.6), our own.
namespace dynahook {
inline std::string json_escape(const std::string& s) {
  std::string out;
  for (char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if ((unsigned char)c < 0x20) { char b[8]; snprintf(b,8,"\\u%04x",c); out += b; }
        else out += c;
    }
  }
  return out;
}
inline std::string event_json(const char* module, const char* api,
                              const std::string& args_json, bool sensitive) {
  return std::string("{\"type\":\"event_batch\",\"events\":[{") +
    "\"module\":\"" + module + "\",\"api\":\"" + api + "\",\"args\":" +
    args_json + ",\"sensitive\":" + (sensitive ? "true" : "false") + "}]}";
}
// Minimal field extraction for control messages (no JSON library).
inline bool json_get_string(const std::string& s, const char* key, std::string* out) {
  std::string pat = std::string("\"") + key + "\":\"";
  size_t p = s.find(pat);
  if (p == std::string::npos) return false;
  p += pat.size();
  size_t e = s.find('"', p);
  if (e == std::string::npos) return false;
  *out = s.substr(p, e - p);
  return true;
}
}  // namespace dynahook
