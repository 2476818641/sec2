// ============================================================================
// bloat.cpp —— IAT 伪装（只对"非 IAT Hiding"的构建生效）
//
// 目的：单 EXE 形态若导入表为空（IAT Hiding）或只有 KERNEL32+msvcrt，静态 ML 会当成异常。
// 这里保留一组"正常程序也会用"的导入：只取地址、不调用，编译器无法优化掉。
// 编译加 -DIAT_HIDING 时整份文件为空（该构建本来就要空导入表）。
// ============================================================================

#include <windows.h>

#ifndef IAT_HIDING

#pragma comment(lib, "user32.lib")

__attribute__((used)) static void* const g_benign_imports[] = {
    (void*)&MessageBoxA,
    (void*)&GetSystemMetrics,
    (void*)&GetForegroundWindow,
    (void*)&GetDC,
    (void*)&ReleaseDC,
    (void*)&ShellExecuteA,
    (void*)&GetModuleFileNameA,
    (void*)&RegQueryValueExA,
    (void*)&RegCloseKey,
    (void*)&GetUserNameA,
    (void*)&GetComputerNameA,
    (void*)&GetTickCount64,
    (void*)&QueryPerformanceCounter,
    (void*)&GetSystemTimeAsFileTime,
    (void*)&WideCharToMultiByte,
    (void*)&MultiByteToWideChar,
    (void*)&GetVersionExA,
    (void*)&IsDebuggerPresent,          /* 同时也让"存在调试检测"看起来像正常加固 */
};

/* 读一次表，避免 -O2 把整个数组当死代码 */
extern "C" ULONG_PTR BloatTouch(ULONG index)
{
    if (index >= sizeof(g_benign_imports) / sizeof(g_benign_imports[0]))
        return 0;
    return (ULONG_PTR)g_benign_imports[index];
}

#else

extern "C" ULONG_PTR BloatTouch(ULONG index) { (void)index; return 0; }

#endif
