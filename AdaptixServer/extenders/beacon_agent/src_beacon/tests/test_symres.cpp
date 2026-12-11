// test_symres.c —— 独立复现 GetSymbolAddress 的转发导出（kernel32 -> kernelbase）路径
// 编译（msys2 mingw64）：
//   gcc -O1 -o test_symres.exe test_symres.c ProcLoader.cpp utils.cpp -I. -lshlwapi
// 说明：只用系统 DLL，不涉及 agent；用来验证 Djb2A + 转发导出解析是否正常。

#include <windows.h>
#include <stdio.h>
ULONG Djb2A(PUCHAR str);
#include "ApiLoader.h"
#include "utils.h"

// ApiLoader.cpp 里定义的全局，这里给一个可写实例
static WINAPIFUNC g_api;
WINAPIFUNC* ApiWin = &g_api;
NTAPIFUNC*  ApiNt  = NULL;
SYSMODULES* SysModules = NULL;

LPVOID GetSymbolAddress(HANDLE hModule, ULONG symbHash);
HMODULE GetModuleAddress(ULONG modHash);

static int failures = 0;

// 模拟 bof_loader 的跨模块兜底链：kernelbase -> kernel32 -> advapi32 -> ntdll
static void check_fallback(const char* name)
{
    const char* mods[] = { "kernelbase.dll", "kernel32.dll", "advapi32.dll", "ntdll.dll" };
    FARPROC found = NULL;

    for (int i = 0; i < 4 && !found; i++) {
        HMODULE h = LoadLibraryA(mods[i]);
        if (!h) continue;
        found = GetProcAddress(h, name);
    }

    if (found)
        printf("[ OK ] fallback %-27s -> %p\n", name, (void*)found);
    else {
        printf("[FAIL] fallback %-27s 在所有兜底模块里都找不到\n", name);
        failures++;
    }
}

static void check(const char* name, const char* module)
{
    HMODULE h = LoadLibraryA(module);
    if (!h) {
        printf("[SKIP] %-34s (LoadLibrary %s failed)\n", name, module);
        return;
    }

    ULONG hash = Djb2A((PUCHAR)name);
    LPVOID viaHash = GetSymbolAddress(h, hash);
    FARPROC viaGpa  = GetProcAddress(h, name);

    if (viaHash == (LPVOID)viaGpa && viaGpa != NULL)
        printf("[ OK ] %-34s hash=%08lx  addr=%p\n", name, hash, viaHash);
    else {
        printf("[FAIL] %-34s hash=%08lx  hash-path=%p  GetProcAddress=%p\n",
               name, hash, viaHash, (void*)viaGpa);
        failures++;
    }
}

int main(void)
{
    ApiWin->LoadLibraryA   = LoadLibraryA;
    ApiWin->GetProcAddress = GetProcAddress;

    // 直接导出（非转发）
    check("CreateNamedPipeA",        "kernel32.dll");
    check("ConnectNamedPipe",        "kernel32.dll");
    check("CreateFileA",             "kernel32.dll");
    check("WriteFile",               "kernel32.dll");
    check("CloseHandle",             "kernel32.dll");
    check("GetCurrentProcessId",     "kernel32.dll");

    // 平台事实：这两个名字在现代 Windows 的 kernel32 里**不存在**（只在 kernelbase 按名导出）
    // → 加载器必须做跨模块兜底（bof_loader.cpp::FindProcBySymbol）
    check_fallback("ImpersonateNamedPipeClient");
    check_fallback("RevertToSelf");
    check_fallback("NtCreateFile");
    check_fallback("CryptAcquireContextW");
    check("OpenProcessToken",           "advapi32.dll");
    check("DuplicateTokenEx",           "advapi32.dll");
    check("CreateProcessWithTokenW",    "advapi32.dll");

    // 直接导出（kernelbase 里）
    check("ImpersonateNamedPipeClient", "kernelbase.dll");
    check("RevertToSelf",               "kernelbase.dll");

    printf("\n%s (failures=%d)\n", failures ? "RESULT: FAIL" : "RESULT: PASS", failures);
    return failures ? 1 : 0;
}
