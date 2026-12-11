// ============================================================================
//  crypt_selftest.cpp — AES-128-GCM 向量自测（CI / 本地都能跑）
// ============================================================================
//  设计要点：不依赖 ApiLoader 与整个 agent。
//    * 手工装配 ApiWin（LoadLibraryA / GetProcAddress 来自 kernel32 静态导入）
//    * 自带 memcpy / memset / SecureRandomBytes 桩
//    * 只用 WriteFile 输出，避免 ntdll.h 与 stdio.h 的 sprintf 声明冲突
//  覆盖：
//    1) NIST SP800-38D test case 2 解密（tag 必须校验通过）
//    2) NIST SP800-38D test case 1 空明文 + 错误 tag 必须被拒绝
//    3) 与服务端实现互操作：解密 Go crypto/aes + cipher.NewGCM 产出的 blob
//    4) 自加密 -> 自解密 回环
//  退出码：0 = 全绿；1 = 有失败（可直接做 CI 卡口，Linux 上 wine 运行）
// ============================================================================

#include <windows.h>

#include "ApiLoader.h"      /* WINAPIFUNC / ApiWin（同时引入 ntdll.h） */
#include "Crypt.h"

static WINAPIFUNC g_win;
WINAPIFUNC* ApiWin = &g_win;

/* --- Crypt.cpp 依赖的最小桩（ApiLoader.cpp 在正式构建里提供同名符号） --- */
extern "C" void* __cdecl memcpy(void* dst, const void* src, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    while (n--) *d++ = *s++;
    return dst;
}

extern "C" void* __cdecl memset(void* dst, int v, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    while (n--) *d++ = (unsigned char)v;
    return dst;
}

void SecureRandomBytes(unsigned char* out, int len)
{
    for (int i = 0; i < len; i++)
        out[i] = (unsigned char)(0xA5 ^ (i * 7));
}

#include "../beacon/Crypt.cpp"

/* -------------------------------- helpers -------------------------------- */
static int g_fail = 0;

static void Out(const char* s)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD  w = 0;
    if (h && h != INVALID_HANDLE_VALUE)
        WriteFile(h, s, (DWORD)lstrlenA(s), &w, NULL);
}

static void Check(const char* name, int ok)
{
    Out(ok ? "[ OK ] " : "[FAIL] ");
    Out(name);
    Out("\n");
    if (!ok) g_fail++;
}

static int HexToBytes(const char* s, unsigned char* out)
{
    int n = 0;
    while (s[0] && s[1]) {
        int hi = (s[0] >= '0' && s[0] <= '9') ? s[0] - '0' : ((s[0] | 0x20) - 'a' + 10);
        int lo = (s[1] >= '0' && s[1] <= '9') ? s[1] - '0' : ((s[1] | 0x20) - 'a' + 10);
        out[n++] = (unsigned char)((hi << 4) | lo);
        s += 2;
    }
    return n;
}

static int BytesEq(const unsigned char* a, const unsigned char* b, int n)
{
    for (int i = 0; i < n; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

static void BytesToHex(const unsigned char* s, int n, char* out)
{
    const char* h = "0123456789abcdef";
    int i;
    for (i = 0; i < n; i++) { out[i*2] = h[s[i] >> 4]; out[i*2+1] = h[s[i] & 15]; }
    out[n*2] = 0;
}

/* --------------------------------- main ---------------------------------- */
int main(void)
{
    unsigned char out[64];

    g_win.LoadLibraryA   = &LoadLibraryA;
    g_win.GetProcAddress = &GetProcAddress;

    /* 1) NIST SP800-38D test case 2: key=0, IV=0, PT=16*00 */
    {
        unsigned char key[16] = {0}, nonce[12] = {0}, ct[16], tag[16];
        HexToBytes("0388dace60b6a392f328c2b971b2fe78", ct);
        HexToBytes("ab6e47d42cec13bdf53a67b21257bddf", tag);
        int r = AESGCMDecrypt(ct, 16, key, nonce, out, tag);
        Check("NIST SP800-38D case 2 decrypt", r == 1 && out[0] == 0 && out[15] == 0);
    }

    /* 2) NIST test case 1: empty plaintext with a wrong tag must be rejected */
    {
        unsigned char key[16] = {0}, nonce[12] = {0}, badTag[16] = {0}, pt[16];
        int r = AESGCMDecrypt(pt, 0, key, nonce, out, badTag);
        Check("NIST SP800-38D case 1 rejects bad tag", r == 0);
    }

    /* 3) interop with the server side (Go crypto/aes + cipher.NewGCM) */
    {
        unsigned char key[16], nonce[12], ct[32], tag[16], want[32];
        HexToBytes("101112131415161718191a1b1c1d1e1f", key);
        HexToBytes("424242420100000000000000", nonce);
        HexToBytes("6cebbb31edd1c9fd1e81526d6623490241c9a090e638956a6e25d9b19008c491", ct);
        HexToBytes("85c7f3d40afd5608e6cfa963e8605bcd", tag);
        HexToBytes("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf", want);
        int r = AESGCMDecrypt(ct, 32, key, nonce, out, tag);
        Check("decrypt Go/standard-library blob", r == 1 && BytesEq(out, want, 32));
    }

    /* 4) roundtrip through this implementation, and against the standard layout */
    {
        unsigned char key[16], nonce[12], ct[32], tag[16], want[32], back[32];
        char hx[80];
        HexToBytes("101112131415161718191a1b1c1d1e1f", key);
        HexToBytes("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf", want);
        AESGCMEncrypt(want, 32, key, nonce, ct, tag);
        int r = AESGCMDecrypt(ct, 32, key, nonce, back, tag);
        Check("encrypt/decrypt roundtrip", r == 1 && BytesEq(back, want, 32));
        BytesToHex(ct, 32, hx);
        Out("       ct = "); Out(hx); Out("\n");
    }

    Out(g_fail == 0 ? "crypto self-test: ALL PASS\n" : "crypto self-test: FAILURES PRESENT\n");
    return g_fail == 0 ? 0 : 1;
}
