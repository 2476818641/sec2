#pragma once
#include <windows.h>

/* Module stomping: 初始化（挑牺牲 DLL、取其最大可执行段）/ 段内分配 / 剩余空间 */
PVOID  StompInit(void);
PVOID  StompAlloc(SIZE_T size);
SIZE_T StompRemaining(void);
