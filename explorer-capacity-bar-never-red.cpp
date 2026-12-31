// ==WindhawkMod==
// @id              explorer-capacity-bar-never-red
// @name            Explorer capacity bar: never red
// @description     Keeps the drive capacity bar in "This PC" blue, even when a drive is more than 90% full
// @version         1.0
// @author          local
// @include         explorer.exe
// ==/WindhawkMod==

// ==WindhawkModReadme==
/*...*/
// ==/WindhawkModReadme==

#include <windows.h>

// and edi, r15d / mov ecx, 0Dh / cmp dword ptr [rsi+38h], 5Ah / ja
static const BYTE kPattern[] = {0x41, 0x23, 0xFF, 0xB9, 0x0D, 0x00, 0x00,
                                0x00, 0x83, 0x7E, 0x38, 0x5A, 0x77};

static BYTE* g_patchAddress = nullptr;
static BYTE g_originalByte = 0;

static BYTE* FindJumpOffsetByte() {
    HMODULE shell32 = GetModuleHandleW(L"shell32.dll");
    if (!shell32) {
        shell32 = LoadLibraryW(L"shell32.dll");
    }
    if (!shell32) {
        return nullptr;
    }

    BYTE* base = (BYTE*)shell32;
    auto* dos = (IMAGE_DOS_HEADER*)base;
    auto* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    auto* section = IMAGE_FIRST_SECTION(nt);

    BYTE* match = nullptr;
    int matches = 0;

    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++, section++) {
        if (!(section->Characteristics & IMAGE_SCN_MEM_EXECUTE)) {
            continue;
        }

        BYTE* start = base + section->VirtualAddress;
        SIZE_T size = section->Misc.VirtualSize;
        if (size < sizeof(kPattern) + 1) {
            continue;
        }

        for (SIZE_T j = 0; j <= size - sizeof(kPattern) - 1; j++) {
            if (memcmp(start + j, kPattern, sizeof(kPattern)) == 0) {
                match = start + j + sizeof(kPattern);
                matches++;
            }
        }
    }

    // Refuse to patch unless the pattern identifies exactly one place.
    if (matches != 1) {
        Wh_Log(L"Pattern matched %d times, expected 1; not patching", matches);
        return nullptr;
    }

    return match;
}

static bool WriteByte(BYTE* address, BYTE value) {
    DWORD oldProtect;
    if (!VirtualProtect(address, 1, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        return false;
    }

    *address = value;

    DWORD unused;
    VirtualProtect(address, 1, oldProtect, &unused);
    FlushInstructionCache(GetCurrentProcess(), address, 1);
    return true;
}

BOOL Wh_ModInit() {
    BYTE* address = FindJumpOffsetByte();
    if (!address) {
        // Stay loaded but inactive, so a failed match is visible in the log
        // without Windhawk reporting the mod as broken on every start.
        return TRUE;
    }

    g_originalByte = *address;
    if (g_originalByte == 0x00) {
        Wh_Log(L"Already patched at %p", address);
        return TRUE;
    }

    if (!WriteByte(address, 0x00)) {
        Wh_Log(L"VirtualProtect failed: %u", GetLastError());
        return TRUE;
    }

    g_patchAddress = address;
    Wh_Log(L"Patched %p (was 0x%02X)", address, g_originalByte);
    return TRUE;
}

void Wh_ModUninit() {
    if (g_patchAddress) {
        WriteByte(g_patchAddress, g_originalByte);
        Wh_Log(L"Restored %p", g_patchAddress);
    }
}
