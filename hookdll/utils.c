#include <windows.h>
#include <openssl/evp.h>
#include "hook.h"

//?===========================================================+
//?   This file contains miscellaneous utility functions.     |
//?===========================================================+

char* LOG_FILE_PATH = NULL;
FILE* LOG_FILE_HANDLE = NULL;

void InitializeLog() {
    char buf[1024];
    DWORD len = GetEnvironmentVariable("APPDATA", buf, 1024);
    if (len == 0) {
        fprintf(stderr, "[WARNING] Failed to get env var for appdata! (error code %d)\n",
                GetLastError());
        return;
    }

    size_t bufSize = len + strlen(LOG_FILE_REL_PATH) + 1;
    if (buf[len-1] != "\\") bufSize++; 
    LOG_FILE_PATH = malloc(bufSize);

    memcpy(LOG_FILE_PATH, buf, len);
    size_t relPathOffset = len;
    if (buf[len-1] != "\\") {
        LOG_FILE_PATH[len] = "\\";
        relPathoffset++;
    }
    memcpy(LOG_FILE_PATH + relPathOffset,
           LOG_FILE_REL_PATH, strlen(LOG_FILE_REL_PATH));

    LOG_FILE = fopen(LOG_FILE_PATH, "w");
    if (LOG_FILE == NULL) {
        fprintf(stderr, "[WARNING] Failed to open log file! (error code %d)\n", GetLastError());
        free(LOG_FILE_PATH);
        return;
    }
}

void LogError(char* tag, char* msg, ...) {
    //TODO get image name
    DWORD pid = GetCurrentProcessId();

    va_list args;
    va_start(args, msg);

    va_list args_copy;
    va_copy(args_copy, args);

    if (LOG_FILE != NULL) {
        //TODO print image name after pid
        fprintf(LOG_FILE, "[PID %d]\n\t", pid);
        if (tag != NULL) fprintf(LOG_FILE, "%s ", tag);
        vfprintf(LOG_FILE, msg, args);
    }
    if (DEBUG_BUILD) {
        fprintf(stderr, "[PID %d]\n\t", pid);
        if (tag != NULL) fprintf(stderr, "%s ", tag);
        vfprintf(stderr, msg, args);
    }

    va_end(args);
    va_end(args_copy);
}


// data size is packet size - telemetry header
TELEMETRY_HEADER GetTelemetryHeader(DWORD type, size_t dataSize) {
    TELEMETRY_HEADER header;
    header.pid       = GetCurrentProcessId();
    header.tid = GetCurrentThreadId();
    header.type      = type;
    header.dataSize  = dataSize;
    header.timeStamp = time(NULL);
    return header;
}

// generic alert is in the following format:
// first comes a size_t (64-bits) telling you the size of the string
// after that comes a dynamically sized string capped at 1000
BYTE* GetGenericAlertPacket(LPCSTR description) {
    size_t size = 8 + strlen(description) + 1;
    if (size > 1000) {
        size = 1000;
    }
    BYTE* packet = (BYTE*)malloc(size);
    memcpy(packet, &size, sizeof(size_t));
    memcpy(packet+8, description, size-8-1);
    packet[size-1] = '\0';
    return packet;
}

// Sends a dll injection alert packet to the agent.
void SendDllInjectionAlert() {
    LPCSTR description = "DLL Injection detected! Detected thread creation attempt with LoadLibrary* as start routine. Access denied.";
    BYTE* alert = GetGenericAlertPacket(description);

    size_t packetSize = GetTelemetryPacketSize(TM_TYPE_GENERIC_ALERT, strlen(description));
    TELEMETRY_HEADER header = GetTelemetryHeader(TM_TYPE_GENERIC_ALERT, packetSize - sizeof(TELEMETRY_HEADER));
    BYTE* packet = (BYTE*)malloc(packetSize);
    memcpy(packet, &header, sizeof(header));
    memcpy(packet + sizeof(header), alert, packetSize - sizeof(header));
    
    DWORD dwBytesWritten;
    WriteFile(hTelemetry, packet, packetSize, &dwBytesWritten, NULL);
    free(alert);
    free(packet);
}

/*
void GetHookIntegrityTelemetryPacket(TELEMETRY* tm, int* mismatches, int mismatchCount) {
    tm.header.timeStamp = time(NULL);
    tm.header.pid = GetCurrentProcessId;
    tm.header.type = TM_TYPE_HOOK_INTEGRITY;

    tm.data.funcCheck.mismatchCount = mismatchCount;
    for (size_t i = 0; i < mismatchCount; i++) {
        strncpy(tm.data.funcCheck.mismatches[i], 
        HookList[mismatches[i]].funcName,
        sizeof(tm.data.funcCheck.mismatches[i]));
    }
    return;
}*/

// return pointer to the Process Environment Block
PPEB getPEB() {
    return (PPEB)__readgsqword(0x60);  // For x64
}

//TODO: get addresses of every function of module by walking EAT

// boilerplate code for iat parsing
PIMAGE_IMPORT_DESCRIPTOR GetIatImportDescriptor(LPVOID moduleBase) {
    PIMAGE_DOS_HEADER dosHeaders = (PIMAGE_DOS_HEADER)moduleBase;
    PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)((ULONG_PTR)moduleBase + dosHeaders->e_lfanew);
    if (ntHeaders->Signature != PE_SIGNATURE) {
        return NULL;
    }

	PIMAGE_IMPORT_DESCRIPTOR importDescriptor = NULL;
	IMAGE_DATA_DIRECTORY importsDirectory = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
	return (PIMAGE_IMPORT_DESCRIPTOR)(importsDirectory.VirtualAddress + (DWORD_PTR)moduleBase);
}

// Fill a given buffer with SHA256 hash taken of arbitrary location in memory.
// This is used to fill the original function hashes in the HookList at startup.
int FillFunctionHash(unsigned char* output, LPVOID address, size_t hashLen) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) {
        fprintf(stderr, "EVP_MD_CTX_new() failed\n");
        return -1;
    }

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) {
        fprintf(stderr, "Error initializing digest\n");
        EVP_MD_CTX_free(ctx);
        return -2;
    }

    if (EVP_DigestUpdate(ctx, address, hashLen) != 1) {
        fprintf(stderr, "Error updating digest\n");
        EVP_MD_CTX_free(ctx);
        return -3;
    }

    unsigned int len;
    if (EVP_DigestFinal_ex(ctx, output, &len) != 1) {
        fprintf(stderr, "Error finalizing digest\n");
        EVP_MD_CTX_free(ctx);
        return -3;
    }
    EVP_MD_CTX_free(ctx);

    fprintf(stderr, "[i] Hash:\n");
    for (int i = 0; i < len; i++) {
        fprintf(stderr, "%02X ", output[i]);
    }
    fprintf(stderr, "\n");

    return 0;
}

// wideStr must be null-terminated.
// Caller is responsible for freeing resulting string buffer
char* WideToAnsi(const wchar_t* wideStr) {
  if (!wideStr) return NULL;

  int len = WideCharToMultiByte(CP_UTF8, 0, wideStr, -1, NULL, 0, NULL, NULL);
  if (len <= 0) return NULL;

  char* out = (char*)malloc(len);
  if (!out) return NULL;

  WideCharToMultiByte(CP_UTF8, 0, wideStr, -1, out, len, NULL, NULL);
  return out;
}
