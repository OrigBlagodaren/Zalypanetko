#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <cstdint>
#include <cstring>

#pragma comment(lib, "ws2_32.lib")

static const char* TARGET_IP = "80.242.59.112";
static const uint16_t TARGET_PORT = 5925;

// Проксирование стандартных функций системной version.dll
static HMODULE hOrigVersion = nullptr;

static void LoadOrigVersion() {
    if (hOrigVersion) return;
    char sysPath[MAX_PATH]{};
    GetSystemDirectoryA(sysPath, MAX_PATH);
    std::strcat(sysPath, "\\version.dll");
    hOrigVersion = LoadLibraryA(sysPath);
}

#define FORWARD_FUNC(name) \
    extern "C" __declspec(dllexport) void* __stdcall name(void* a1, void* a2, void* a3, void* a4, void* a5, void* a6, void* a7, void* a8) { \
        LoadOrigVersion(); \
        using fn_t = void*(__stdcall*)(void*, void*, void*, void*, void*, void*, void*, void*); \
        auto fn = reinterpret_cast<fn_t>(GetProcAddress(hOrigVersion, #name)); \
        return fn ? fn(a1, a2, a3, a4, a5, a6, a7, a8) : nullptr; \
    }

FORWARD_FUNC(GetFileVersionInfoA)
FORWARD_FUNC(GetFileVersionInfoByHandle)
FORWARD_FUNC(GetFileVersionInfoExA)
FORWARD_FUNC(GetFileVersionInfoExW)
FORWARD_FUNC(GetFileVersionInfoSizeA)
FORWARD_FUNC(GetFileVersionInfoSizeExA)
FORWARD_FUNC(GetFileVersionInfoSizeExW)
FORWARD_FUNC(GetFileVersionInfoSizeW)
FORWARD_FUNC(GetFileVersionInfoW)
FORWARD_FUNC(VerFindFileA)
FORWARD_FUNC(VerFindFileW)
FORWARD_FUNC(VerInstallFileA)
FORWARD_FUNC(VerInstallFileW)
FORWARD_FUNC(VerLanguageNameA)
FORWARD_FUNC(VerLanguageNameW)
FORWARD_FUNC(VerQueryValueA)
FORWARD_FUNC(VerQueryValueW)

// Перехват sendto и WSASendTo через IAT процесса игры
using sendto_t = int (WSAAPI*)(SOCKET, const char*, int, int, const struct sockaddr*, int);
using WSASendTo_t = int (WSAAPI*)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, const struct sockaddr*, int, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);

static sendto_t orig_sendto = nullptr;
static WSASendTo_t orig_WSASendTo = nullptr;

static void RedirectSockaddr(const struct sockaddr* to, int tolen, struct sockaddr_in& out_addr, const struct sockaddr*& final_to, int& final_len) {
    if (to && tolen >= static_cast<int>(sizeof(sockaddr_in)) && to->sa_family == AF_INET) {
        const auto* in = reinterpret_cast<const struct sockaddr_in*>(to);
        uint16_t port = ntohs(in->sin_port);
        // Подменяем все игровые порты (от 5000 до 30000), не трогая DNS (53) и HTTPS (443)
        if (port >= 5000 && port <= 30000) {
            std::memcpy(&out_addr, in, sizeof(sockaddr_in));
            inet_pton(AF_INET, TARGET_IP, &out_addr.sin_addr);
            out_addr.sin_port = htons(TARGET_PORT);
            final_to = reinterpret_cast<const struct sockaddr*>(&out_addr);
            final_len = sizeof(sockaddr_in);
            return;
        }
    }
    final_to = to;
    final_len = tolen;
}

static int WSAAPI hooked_sendto(SOCKET s, const char* buf, int len, int flags, const struct sockaddr* to, int tolen) {
    sockaddr_in mod_addr{};
    const struct sockaddr* final_to = nullptr;
    int final_len = 0;
    RedirectSockaddr(to, tolen, mod_addr, final_to, final_len);
    return orig_sendto(s, buf, len, flags, final_to, final_len);
}

static int WSAAPI hooked_WSASendTo(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesSent, DWORD dwFlags, const struct sockaddr* lpTo, int iTolen, LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    sockaddr_in mod_addr{};
    const struct sockaddr* final_to = nullptr;
    int final_len = 0;
    RedirectSockaddr(lpTo, iTolen, mod_addr, final_to, final_len);
    return orig_WSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags, final_to, final_len, lpOverlapped, lpCompletionRoutine);
}

static void PatchIAT(HMODULE hMod) {
    if (!hMod) return;
    auto* base = reinterpret_cast<uint8_t*>(hMod);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;

    DWORD impRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!impRva) return;

    auto* imp = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + impRva);
    for (; imp->Name; ++imp) {
        const char* dllName = reinterpret_cast<const char*>(base + imp->Name);
        if (_stricmp(dllName, "WS2_32.dll") != 0) continue;

        auto* origThunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + imp->OriginalFirstThunk);
        auto* firstThunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + imp->FirstThunk);

        for (; origThunk->u1.AddressOfData; ++origThunk, ++firstThunk) {
            if (origThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG64) continue;
            auto* byName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + origThunk->u1.AddressOfData);
            const char* funcName = reinterpret_cast<const char*>(byName->Name);

            DWORD oldProt = 0;
            if (std::strcmp(funcName, "sendto") == 0) {
                VirtualProtect(&firstThunk->u1.Function, sizeof(void*), PAGE_READWRITE, &oldProt);
                orig_sendto = reinterpret_cast<sendto_t>(firstThunk->u1.Function);
                firstThunk->u1.Function = reinterpret_cast<ULONGLONG>(&hooked_sendto);
                VirtualProtect(&firstThunk->u1.Function, sizeof(void*), oldProt, &oldProt);
            } else if (std::strcmp(funcName, "WSASendTo") == 0) {
                VirtualProtect(&firstThunk->u1.Function, sizeof(void*), PAGE_READWRITE, &oldProt);
                orig_WSASendTo = reinterpret_cast<WSASendTo_t>(firstThunk->u1.Function);
                firstThunk->u1.Function = reinterpret_cast<ULONGLONG>(&hooked_WSASendTo);
                VirtualProtect(&firstThunk->u1.Function, sizeof(void*), oldProt, &oldProt);
            }
        }
    }
}

static DWORD WINAPI InitThread(LPVOID) {
    Sleep(1500);
    PatchIAT(GetModuleHandleA(nullptr));
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
        LoadOrigVersion();
        CreateThread(nullptr, 0, InitThread, nullptr, 0, nullptr);
    }
    return TRUE;
}
