#pragma once
#include <windows.h>

/* Module stomping: 初始化（挑牺牲 DLL、取其最大可执行段）/ 段内分配 / 剩余空间 */
PVOID  StompInit(void);
PVOID  StompAlloc(SIZE_T size);
SIZE_T StompRemaining(void);

/* 在踩踏段里执行一段**位置无关**的代码（PIC/shellcode）。
   注意：COFF/BOF 不能走这条（有指向 kernel32 的 REL32，跨 >4GB 会越界），
   这条只给自带 PEB 遍历 + 系统调用的 PIC 载荷用。 */
BOOL   StompExec(PVOID picCode, SIZE_T picSize);
