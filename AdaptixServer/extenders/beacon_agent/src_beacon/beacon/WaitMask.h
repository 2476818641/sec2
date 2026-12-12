#pragma once
#include <windows.h>

void WaitMask(ULONG worktime, ULONG sleepTime, ULONG jitter);
void WaitMaskWithEvent(HANDLE hEvent, ULONG worktime, ULONG sleepTime, ULONG jitter);
void mySleep(ULONG ms);

/* 睡眠掩码：把登记过的内存区在睡眠期间加密、醒来还原（对抗内存扫描/静止信标检出） */
void SleepObfInit(void);
void SleepObfTrackRegion(PVOID addr, SIZE_T size);

/* 登记当前进程的可写数据段（.data/.bss）。.text 不能登记：
   睡眠循环本身就在 .text 里执行，加密它会立刻崩。 */
void SleepObfEnableForOwnImage(void);
