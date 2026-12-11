// Read-only Windows process/token observer for defensive lab inventory.
// It queries its own token and enumerates Chromium-family process IDs only.
// It does not open other processes' tokens, adjust privileges or inject code.
#include <windows.h>
#include <tlhelp32.h>
#include <algorithm>
#include <cwctype>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

namespace {
std::string ToUtf8(const std::wstring& value) {
    if (value.empty()) return {};
    const int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.c_str(),
                                          static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (count <= 0) return "<invalid-unicode>";
    std::string result(static_cast<size_t>(count), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.c_str(),
                            static_cast<int>(value.size()), result.data(), count, nullptr, nullptr) != count) {
        return "<invalid-unicode>";
    }
    return result;
}

std::string JsonQuote(const std::string& input) {
    const char* hex = "0123456789abcdef";
    std::string output = "\"";
    for (unsigned char c : input) {
        switch (c) {
            case '"': output += "\\\""; break;
            case '\\': output += "\\\\"; break;
            case '\n': output += "\\n"; break;
            case '\r': output += "\\r"; break;
            case '\t': output += "\\t"; break;
            default:
                if (c < 0x20) {
                    output += "\\u00";
                    output += hex[c >> 4];
                    output += hex[c & 0x0f];
                } else {
                    output += static_cast<char>(c);
                }
        }
    }
    return output + '"';
}

const char* IntegrityLabel(DWORD rid) {
    if (rid < SECURITY_MANDATORY_LOW_RID) return "untrusted";
    if (rid < SECURITY_MANDATORY_MEDIUM_RID) return "low";
    if (rid < SECURITY_MANDATORY_HIGH_RID) return "medium";
    if (rid < SECURITY_MANDATORY_SYSTEM_RID) return "high";
    if (rid < SECURITY_MANDATORY_PROTECTED_PROCESS_RID) return "system";
    return "protected";
}

struct TokenSnapshot {
    bool available = false;
    bool elevated = false;
    bool app_container = false;
    bool se_debug_enabled = false;
    std::string integrity = "unknown";
};

TokenSnapshot ReadOwnToken() {
    TokenSnapshot result;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return result;
    result.available = true;
    DWORD returned = 0;

    TOKEN_ELEVATION elevation{};
    if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &returned)) {
        result.elevated = elevation.TokenIsElevated != 0;
    }
    DWORD app_container = 0;
    if (GetTokenInformation(token, TokenIsAppContainer, &app_container, sizeof(app_container), &returned)) {
        result.app_container = app_container != 0;
    }

    returned = 0;
    if (!GetTokenInformation(token, TokenIntegrityLevel, nullptr, 0, &returned) &&
        GetLastError() == ERROR_INSUFFICIENT_BUFFER && returned > 0 && returned < 65536) {
        std::vector<BYTE> buffer(returned);
        if (GetTokenInformation(token, TokenIntegrityLevel, buffer.data(), returned, &returned)) {
            const auto* label = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(buffer.data());
            if (IsValidSid(label->Label.Sid)) {
                const UCHAR count = *GetSidSubAuthorityCount(label->Label.Sid);
                if (count > 0) {
                    result.integrity = IntegrityLabel(*GetSidSubAuthority(label->Label.Sid, count - 1));
                }
            }
        }
    }

    returned = 0;
    if (!GetTokenInformation(token, TokenPrivileges, nullptr, 0, &returned) &&
        GetLastError() == ERROR_INSUFFICIENT_BUFFER && returned > 0 && returned < 65536) {
        std::vector<BYTE> buffer(returned);
        if (GetTokenInformation(token, TokenPrivileges, buffer.data(), returned, &returned)) {
            const auto* privileges = reinterpret_cast<const TOKEN_PRIVILEGES*>(buffer.data());
            for (DWORD i = 0; i < privileges->PrivilegeCount; ++i) {
                WCHAR name[128]{};
                DWORD name_length = static_cast<DWORD>(std::size(name));
                LUID luid = privileges->Privileges[i].Luid;
                if (LookupPrivilegeNameW(nullptr, &luid, name, &name_length) &&
                    std::wstring(name) == L"SeDebugPrivilege" &&
                    (privileges->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED) != 0) {
                    result.se_debug_enabled = true;
                    break;
                }
            }
        }
    }
    CloseHandle(token);
    return result;
}

bool IsChromiumFamily(std::wstring name) {
    std::transform(name.begin(), name.end(), name.begin(),
                   [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    return name == L"chrome.exe" || name == L"msedge.exe" ||
           name == L"brave.exe" || name == L"vivaldi.exe" || name == L"opera.exe";
}

void EmitOwnToken() {
    const TokenSnapshot token = ReadOwnToken();
    std::cout << "{\"type\":\"own_token\",\"available\":" << (token.available ? "true" : "false")
              << ",\"integrity\":" << JsonQuote(token.integrity)
              << ",\"elevated\":" << (token.elevated ? "true" : "false")
              << ",\"appcontainer\":" << (token.app_container ? "true" : "false")
              << ",\"se_debug_enabled\":" << (token.se_debug_enabled ? "true" : "false") << "}\n";
}

void EmitOsVersion() {
    OSVERSIONINFOW version{};
    version.dwOSVersionInfoSize = sizeof(version);
    // GetVersionEx is intentionally avoided; use RtlGetVersion from ntdll.
    using RtlGetVersionFn = LONG(WINAPI*)(OSVERSIONINFOW*);
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return;
    const auto get_version = reinterpret_cast<RtlGetVersionFn>(GetProcAddress(ntdll, "RtlGetVersion"));
    if (get_version && get_version(&version) == 0) {
        std::cout << "{\"type\":\"os_version\",\"major\":" << version.dwMajorVersion
                  << ",\"minor\":" << version.dwMinorVersion << ",\"build\":" << version.dwBuildNumber
                  << ",\"patch_status\":\"not_determined\"}\n";
    }
}

void EmitBrowserProcesses() {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (IsChromiumFamily(entry.szExeFile)) {
                std::cout << "{\"type\":\"browser_process\",\"pid\":" << entry.th32ProcessID
                          << ",\"parent_pid\":" << entry.th32ParentProcessID
                          << ",\"name\":" << JsonQuote(ToUtf8(entry.szExeFile)) << "}\n";
            }
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
}
}  // namespace

int main() {
    EmitOwnToken();
    EmitOsVersion();
    EmitBrowserProcesses();
    return 0;
}
