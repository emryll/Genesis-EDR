#include <windows.h>
#include <winternl.h>
#include "hook.h"

// Hook helper structures must be
// initialized before calling this function.
int InitializeEatHooks() {
    for (size_t j = 0; j < NumTrackedModules; j++) {
        LPVOID trampolines = NULL;
        // this will set trampoline stubs for
        // every hook, all on one page contiguously
        SetTrampolinesInModule(TrackedModules[j], &trampolines);
        if (trampolines == NULL) {
            //TODO: LogError
            continue;
        }
        TrackedModules[j].trampolines = trampolines;

        //? EAT entries hold an RVA, thats why hook stubs
        //? are needed in the module so you can point to them

        LPVOID moduleBase = TrackedModules[j].base;
        DWORD trampolinesRVA = (DWORD)((ULONG_PTR)trampolines - (ULONG_PTR)moduleBase);

        //* Parse PE headers to find EAT of given module
        PIMAGE_DOS_HEADER dosHeaders = (PIMAGE_DOS_HEADER)moduleBase;
        PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)((ULONG_PTR)moduleBase + dosHeaders->e_lfanew);
        if (ntHeaders->Signature != PE_SIGNATURE) {
            printf("[!] Incorrect PE signature!\n");
            continue;
        }

        PIMAGE_EXPORT_DIRECTORY exportsDirectory = (PIMAGE_EXPORT_DIRECTORY)(
            (ULONG_PTR)moduleBase + ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
        if (!exportsDirectory) {
            printf("[!] No export directory found.\n");
            continue;
        }

        DWORD NumberOfNames = exportsDirectory->NumberOfNames;
        PDWORD AddressOfFunctions = (PDWORD)((ULONG_PTR)moduleBase+(ULONG_PTR)exportsDirectory->AddressOfFunctions);
        PDWORD AddressOfNames = (PDWORD)((ULONG_PTR)moduleBase+(ULONG_PTR)exportsDirectory->AddressOfNames);
        PDWORD AddressOfNameOrdinals = (PDWORD)((ULONG_PTR)moduleBase+(ULONG_PTR)exportsDirectory->AddressOfNameOrdinals);


        //? Loop through AddressOfNames until you find funcName (at AddressOfNames[i])
        //? The address of the function can be found at AddressOfFunctions[ordinal], with ordinal at AddressOfNameOrdinals[i]
        for (DWORD i = 0; i < NumberOfNames; i++) {
            char* fName = (char*)((unsigned char*)moduleBase + AddressOfNames[i]);

            HookEntry* hook = FindHookEntry(TrackedModules[j].name, fName);
            if (hook == NULL) continue;

            //? AddressOf_[n] does not work, have to do it this way
            WORD ordinal = *((WORD*)((ULONG_PTR)AddressOfNameOrdinals + i*sizeof(WORD)));
		    DWORD* pfRVA = ((DWORD*)((ULONG_PTR)AddressOfFunctions + ordinal*sizeof(DWORD)));

            DWORD oldProtect;
            if (!VirtualProtect(pfRVA, sizeof(DWORD), PAGE_READWRITE, &oldProtect)) {
                //TODO: LogError
                continue;
            }
            // point export address to correct trampoline
            *pfRVA = trampolinesRVA + hook->indexInMod * TRAMPOLINE_SIZE;
            hook->trampoline = trampolines + hook->indexInMod * TRAMPOLINE_SIZE;
            
            if (!VirtualProtect(pfRVA, sizeof(DWORD), oldProtect, &oldProtect)) {
                printf("[!] failed to restore protection (error code: 0x%X)\n", GetLastError());
            }

            printf("[*] EAT Hook set!\n");
        }
    }
}

int UninstallEatHooks() {
    for (size_t j = 0; j < NumTrackedModules; j++) {
        LPVOID moduleBase = TrackedModules[j].base;

        //* Parse PE headers to find EAT of given module
        PIMAGE_DOS_HEADER dosHeaders = (PIMAGE_DOS_HEADER)moduleBase;
        PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)((ULONG_PTR)moduleBase + dosHeaders->e_lfanew);
        if (ntHeaders->Signature != PE_SIGNATURE) {
            printf("[!] Incorrect PE signature!\n");
            continue;
        }

        PIMAGE_EXPORT_DIRECTORY exportsDirectory = (PIMAGE_EXPORT_DIRECTORY)(
            (ULONG_PTR)moduleBase + ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
        if (!exportsDirectory) {
            printf("[!] No export directory found.\n");
            continue;
        }

        DWORD NumberOfNames = exportsDirectory->NumberOfNames;
        PDWORD AddressOfFunctions = (PDWORD)((ULONG_PTR)moduleBase+(ULONG_PTR)exportsDirectory->AddressOfFunctions);
        PDWORD AddressOfNames = (PDWORD)((ULONG_PTR)moduleBase+(ULONG_PTR)exportsDirectory->AddressOfNames);
        PDWORD AddressOfNameOrdinals = (PDWORD)((ULONG_PTR)moduleBase+(ULONG_PTR)exportsDirectory->AddressOfNameOrdinals);


        //? Loop through AddressOfNames until you find funcName (at AddressOfNames[i])
        //? The address of the function can be found at AddressOfFunctions[ordinal], with ordinal at AddressOfNameOrdinals[i]
        for (DWORD i = 0; i < NumberOfNames; i++) {
            char* fName = (char*)((unsigned char*)moduleBase + AddressOfNames[i]);

            HookEntry* hook = FindHookEntry(TrackedModules[j].name, fName);
            if (hook == NULL) continue;

            //? AddressOf_[n] does not work, have to do it this way
            WORD ordinal = *((WORD*)((ULONG_PTR)AddressOfNameOrdinals + i*sizeof(WORD)));
		    DWORD* pfRVA = ((DWORD*)((ULONG_PTR)AddressOfFunctions + ordinal*sizeof(DWORD)));

            DWORD oldProtect;
            if (!VirtualProtect(pfRVA, sizeof(DWORD), PAGE_READWRITE, &oldProtect)) {
                //TODO: LogError
                continue;
            }
            // restore original function RVA
            *pfRVA = (DWORD)((ULONG_PTR)moduleBase - (ULONG_PTR)hook->originalFunc);
            hook->trampoline = NULL;
            
            if (!VirtualProtect(pfRVA, sizeof(DWORD), oldProtect, &oldProtect)) {
                printf("[!] failed to restore protection (error code: 0x%X)\n", GetLastError());
            }

        }
        VirtualFree(TrackedModules[j].trampolines, 0, MEM_RELEASE);
        TrackedModules[j].trampolines = NULL;
    }
}

int SetTrampolinesInModule(char* modName, LPVOID* stubsBase) {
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

// Creates a trampoline stub for the given hook.
// Caller must free the returned buffer with free.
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
