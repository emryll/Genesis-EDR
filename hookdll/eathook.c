#include <windows.h>
#include <winternl.h>
#include "hook.h"

int SetTrampolinesInModule(char* modName) {
    size_t amt = 0;
    HookEntry** hooksInMod = GetHooksInModule(modName, &amt);
    if (hooksInMod == NULL) return 0;

    if (amt > MAX_HOOKS_PER_MOD) {
        free(hooksInMod);
        return ERROR_TOO_MANY_HOOKS;
    }

    HMODULE modBase = GetModuleHandleA(modName);
    if (modBase == NULL) {
        free(hooksInMod)
        return ERROR_MODULE_NOT_FOUND;
    }

    //* find page for trampolines
    PVOID buffer = NULL;
    ULONG_PTR searchMax = (ULONG_PTR)modBase + 0xFFFFFFFF;
    if (searchMax > UM_MAX_ADDRESS || searchMax < modBase) {
        searchMax = UM_MAX_ADDRESS;
    }

    // alloc granularity is a page (4KiB)
    ULONG_PTR step = 0x10000;
    size_t bufSize = TRAMPOLINE_SIZE * amt;

    for (ULONG_PTR addr = modBase; addr < searchMax; addr += step) {
        buffer = VirtualAlloc((PVOID)addr, bufSize,
            MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (buffer != NULL) break;
    }

    if (buffer == NULL) {
        free(hooksInMod);
        return ERROR_NO_SPACE_FOR_STUB;
    }

    //* write trampoline stubs
    for (size_t i = 0; i < amt; i++) {
        BYTE* trampoline = BuildTrampolineStub(hooksInMod[i]);
        ULONG_PTR offset = TRAMPOLINE_SIZE * i;
        memcpy(buffer + offset, trampoline, TRAMPOLINE_SIZE);
        free(trampoline);
    }
    free(hooksInMod);

    DWORD oldProtect; // unused, call fails without
    if (!VirtualProtect(buffer, bufSize, PAGE_EXECUTE_READ, &oldProtect)) {
        VirtualFree(buffer, 0, MEM_RELEASE);
        return ERROR_FAILED_PROTECT;
    }

    FlushInstructionCache(GetCurrentProcess(), buffer, bufSize);
    return 0;
}

BYTE* BuildTrampolineStub(HookEntry* hook) {
    BYTE* buf = (BYTE*)malloc(TRAMPOLINE_SIZE);
    if (buf == NULL) return NULL;

    buf[0] = 0x48;
    buf[1] = 0xB8; // mov rax, imm64
    *(ULONG_PTR*)(buf+2) = (ULONG_PTR)hook.handler;
    buf[10] = 0xFF;
    buf[11] = 0xE0 // jmp rax

    return buf;
}
