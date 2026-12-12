#pragma once
#include <windows.h>

/* 安装 patchless AMSI/ETW 抑制（硬件断点 + VEH）。返回 TRUE 表示安装成功。 */
BOOL PatchlessAmsiEtw(void);

/* VEH 命中次数：用于验证机制真的生效（dbg 版会打日志）。 */
ULONG PatchlessGetHitCount(void);
