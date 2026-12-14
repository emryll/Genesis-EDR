#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include "hook.h"

//?============================================================================+
//?  This file contains the implementation of IAT hooking of API functions.    |
//?  Function declarations, prototypes, and related enums are in the header.   |
//?============================================================================+

int InitializeIatHookByName(LPVOID moduleBase, LPCSTR funcToHook, FARPROC handler) {
    //* Parse PE header to find Import Address Table and change function address to point to handler
    PIMAGE_DOS_HEADER dosHeaders = (PIMAGE_DOS_HEADER)moduleBase;
    PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)((ULONG_PTR)moduleBase + dosHeaders->e_lfanew);
    if (ntHeaders->Signature != PE_SIGNATURE) {
        return -1;
    }

	PIMAGE_IMPORT_DESCRIPTOR importDescriptor = NULL;
	IMAGE_DATA_DIRECTORY importsDirectory = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
	importDescriptor = (PIMAGE_IMPORT_DESCRIPTOR)(importsDirectory.VirtualAddress + (DWORD_PTR)moduleBase);
	LPCSTR libraryName = NULL;
	PIMAGE_IMPORT_BY_NAME functionName = NULL; 
    
    while (importDescriptor->Name != 0) {
        // is it the correct module's IAT?
		libraryName = (LPCSTR)((DWORD_PTR)importDescriptor->Name + (DWORD_PTR)moduleBase);
        if (strcmp(libraryName, "") == 0) {
            break;
        }
        
        PIMAGE_THUNK_DATA originalFirstThunk = NULL, firstThunk = NULL;
        originalFirstThunk = (PIMAGE_THUNK_DATA)((DWORD_PTR)moduleBase + importDescriptor->OriginalFirstThunk);
        firstThunk = (PIMAGE_THUNK_DATA)((DWORD_PTR)moduleBase + importDescriptor->FirstThunk);
        
        while (originalFirstThunk->u1.AddressOfData != 0) {
            //? do you need to check if originalFirstThunk or firstThunk is NULL?
            functionName = (PIMAGE_IMPORT_BY_NAME)((DWORD_PTR)moduleBase + originalFirstThunk->u1.AddressOfData);

            // skip null function entry
            if (firstThunk->u1.Function == 0) {
                originalFirstThunk++;
                firstThunk++;
                continue;
            }
           
            // replace address if its the one we want to hook
            if (strcmp(functionName->Name, funcToHook) == 0) {
                DWORD oldProtect;
                VirtualProtect((LPVOID)(&firstThunk->u1.Function), 8, PAGE_READWRITE, &oldProtect);
                firstThunk->u1.Function = (DWORD_PTR)handler;
                return 0;
            }
            originalFirstThunk++;
            firstThunk++;
        }
        importDescriptor++;
    }
    return 1;
}

//! currently very inefficient. will optimize it later, temporarily doing seperate parsing for each function 
int InitializeIatHooksByHookList() {
    int failed = 0;
    for (size_t i = 0; i < HookListSize; i++) {
        //? the iat is in main module, because youre going through modules imported by main module!
        int result = InitializeIatHookByName((LPVOID)GetModuleHandle(NULL), HookList[i].funcName, HookList[i].handler);
        if (result != 0) {
            // return value 1 is to be expected if the tracked program does not import this function
            fprintf(stderr, "failed to hook %s (return value %d)\n", HookList[i].funcName, result);
            failed++;
        }
    }
    return failed;
}

int InitializeIatHooks() {
    PPEB pPeb = getPEB();
    PEB_LDR_DATA* Ldr = pPeb->Ldr;
 
    PLIST_ENTRY firstFlink = Ldr->InMemoryOrderModuleList.Flink;
    PLIST_ENTRY currentFlink = firstFlink;

    LDR_DATA_TABLE_ENTRY* firstEntry = (LDR_DATA_TABLE_ENTRY*)((ULONG_PTR)firstFlink - 0x10);
    LDR_DATA_TABLE_ENTRY* currentEntry = firstEntry;

    UNICODE_STRING* modNameUc = (UNICODE_STRING*)((ULONG_PTR)firstEntry + 0x58); // BaseDllName

    do {
        LPVOID moduleBase = *(LPVOID*)((ULONG_PTR)currentEntry + 0x30); // DllBase
        InitializeIatHooksInModule(moduleBase);

        currentFlink = currentFlink->Flink;
        currentEntry = (LDR_DATA_TABLE_ENTRY*)((ULONG_PTR)currentFlink - 0x10);
    } while (currentFlink != firstFlink);

    return 0;
}

int InitializeIatHooksInModule(LPVOID moduleBase) {
    PIMAGE_IMPORT_DESCRIPTOR importDescriptor = GetImportDescriptor(moduleBase);
    if (importDescriptor == NULL) return -1;

	LPCSTR libraryName = NULL;
	PIMAGE_IMPORT_BY_NAME functionName = NULL;
    
    while (importDescriptor->Name != 0) {
		moduleName = (LPCSTR)((DWORD_PTR)importDescriptor->Name + (DWORD_PTR)moduleBase);
        
        PIMAGE_THUNK_DATA originalFirstThunk = NULL, firstThunk = NULL;
        originalFirstThunk = (PIMAGE_THUNK_DATA)((DWORD_PTR)moduleBase + importDescriptor->OriginalFirstThunk);
        firstThunk = (PIMAGE_THUNK_DATA)((DWORD_PTR)moduleBase + importDescriptor->FirstThunk);
        
        while (originalFirstThunk->u1.AddressOfData != 0) {
            //? do you need to check if originalFirstThunk or firstThunk is NULL?
            functionName = (PIMAGE_IMPORT_BY_NAME)((DWORD_PTR)moduleBase + originalFirstThunk->u1.AddressOfData);

            // skip null function entry
            if (firstThunk->u1.Function == 0) {
                originalFirstThunk++;
                firstThunk++;
                continue;
            }
           
            // unhook if its hooked
            HookEntry* hook = FindHookEntry(moduleName, functionName);
            if (hook != NULL) {
                DWORD oldProtect;
                VirtualProtect((LPVOID)(&firstThunk->u1.Function), 8, PAGE_READWRITE, &oldProtect);
                firstThunk->u1.Function = (DWORD_PTR)hook.originalFunc;
                VirtualProtect((LPVOID)(&firstThunk->u1.Function), 8, oldProtect, &oldProtect);
            }

            originalFirstThunk++;
            firstThunk++;
        }
        importDescriptor++;
    }
    return 0;
}

int UninstallIatHooks() {
    PPEB pPeb = getPEB();
    PEB_LDR_DATA* Ldr = pPeb->Ldr;
 
    PLIST_ENTRY firstFlink = Ldr->InMemoryOrderModuleList.Flink;
    PLIST_ENTRY currentFlink = firstFlink;

    LDR_DATA_TABLE_ENTRY* firstEntry = (LDR_DATA_TABLE_ENTRY*)((ULONG_PTR)firstFlink - 0x10);
    LDR_DATA_TABLE_ENTRY* currentEntry = firstEntry;

    UNICODE_STRING* modNameUc = (UNICODE_STRING*)((ULONG_PTR)firstEntry + 0x58); // BaseDllName

    do {
        LPVOID moduleBase = *(LPVOID*)((ULONG_PTR)currentEntry + 0x30); // DllBase
        UninstallIatHooksInModule(moduleBase);

        currentFlink = currentFlink->Flink;
        currentEntry = (LDR_DATA_TABLE_ENTRY*)((ULONG_PTR)currentFlink - 0x10);
    } while (currentFlink != firstFlink);

    return 0;
}

int UninstallIatHooksInModule(LPVOID moduleBase) {
    PIMAGE_IMPORT_DESCRIPTOR importDescriptor = GetImportDescriptor(moduleBase);
    if (importDescriptor == NULL) return -1;

	LPCSTR libraryName = NULL;
	PIMAGE_IMPORT_BY_NAME functionName = NULL;
    
    while (importDescriptor->Name != 0) {
		moduleName = (LPCSTR)((DWORD_PTR)importDescriptor->Name + (DWORD_PTR)moduleBase);
        if (!IsModuleTracked(moduleName)) {
            importDescriptor++;
            continue;
        }
        
        PIMAGE_THUNK_DATA originalFirstThunk = NULL, firstThunk = NULL;
        originalFirstThunk = (PIMAGE_THUNK_DATA)((DWORD_PTR)moduleBase + importDescriptor->OriginalFirstThunk);
        firstThunk = (PIMAGE_THUNK_DATA)((DWORD_PTR)moduleBase + importDescriptor->FirstThunk);
        
        while (originalFirstThunk->u1.AddressOfData != 0) {
            //? do you need to check if originalFirstThunk or firstThunk is NULL?
            functionName = (PIMAGE_IMPORT_BY_NAME)((DWORD_PTR)moduleBase + originalFirstThunk->u1.AddressOfData);

            // skip null function entry
            if (firstThunk->u1.Function == 0) {
                originalFirstThunk++;
                firstThunk++;
                continue;
            }
           
            // unhook if its hooked
            HookEntry* hook = FindHookEntry(moduleName, functionName);
            if (hook != NULL) {
                DWORD oldProtect;
                VirtualProtect((LPVOID)(&firstThunk->u1.Function), 8, PAGE_READWRITE, &oldProtect);
                firstThunk->u1.Function = (DWORD_PTR)hook.originalFunc;
                VirtualProtect((LPVOID)(&firstThunk->u1.Function), 8, oldProtect, &oldProtect);
            }

            originalFirstThunk++;
            firstThunk++;
        }
        importDescriptor++;
    }
    return 0;
}

PIMAGE_IMPORT_DESCRIPTOR GetImportDescriptor(LPVOID moduleBase) {
    PIMAGE_DOS_HEADER dosHeaders = (PIMAGE_DOS_HEADER)moduleBase;
    PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)((ULONG_PTR)moduleBase + dosHeaders->e_lfanew);
    if (ntHeaders->Signature != PE_SIGNATURE) {
        return NULL;
    }

	PIMAGE_IMPORT_DESCRIPTOR importDescriptor = NULL;
	IMAGE_DATA_DIRECTORY importsDirectory = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
	importDescriptor = (PIMAGE_IMPORT_DESCRIPTOR)(importsDirectory.VirtualAddress + (DWORD_PTR)moduleBase);
	
    return importDescriptor;
}
