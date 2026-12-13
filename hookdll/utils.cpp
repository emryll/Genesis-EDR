#include <unordered_map>
#include <unordered_set>
#include <string>
#include "hook.h"

// c++ just for maps and sets, used for setting up hooks

//? std::string used instead of LPCSTR, so that the comparison happens
//? on the string content, instead of comparing pointer addresses

static std::unordered_map<std::string, unordered_map<std::string, HookEntry*> hookMap;
static std::unordered_set<std::string> iatHookedModules;

extern "C" {
    void InitializeHookMap(void) {
        hookMap.clear();
        for (size_t i = 0; i < HookListSize; i++) {
            std::string modKey = HookList[i].moduleName;
            std::string funcKey = HookList[i].funcName;
            hookMap[modKey][funcKey] = &HookList[i];
        }
    }

    // Caller must free the result
    HookEntry** GetHooksInModule(LPCSTR modName) {
        std::string modKey = modName;
        auto modEntryIt = hookMap.find(modKey);
        if (modEntryIt == hookMap.end()) return NULL;

        size_t count = modEntryIt->second.size();
        if (count == 0) return NULL;

        size_t i = 0;
        HookEntry** result = malloc(count * sizeof(HookEntry*));
        for (const auto& [key, val] : modEntryIt->second) {
            result[i++] = val;
        }

        return result;
    }

    HookEntry* FindHookEntry(LPCSTR modName, LPCSTR funcName) {
        std::string modKey = modName;
        std::string funcKey = funcName;
        auto modEntryIt = hookMap.find(modKey);
        if (modEntryIt == hookMap.end()) return NULL;

        auto funcEntryIt = modEntryIt->second.find(funcKey);
        if (funcEntryIt != modEntryIt->second.end()) {
            return funcEntryIt->second;
        }
        return NULL;
    }

    BOOL IsModuleTracked(LPCSTR modName) {
        std::string key = modName;
        auto modEntryIt = hookMap.find(key);
        if (modEntryIt == hookMap.end()) return FALSE;
        return TRUE;
    }

    BOOL ModHasIatHooksSet(LPCSTR modName) {
        std::string key = modName;
        auto it = iatHookedModules.find(key);
        if (it != iatHookedModules.end()) {
            return TRUE;
        }
        return FALSE;
    }

    void MarkModuleIatAsHooked(LPCSTR modName) {
        std::string key = modName;
        iatHookedModules.insert(key);
    }
}
