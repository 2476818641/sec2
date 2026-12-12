/* BCrypt's AES-GCM surface (BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO,
   BCRYPT_CHAIN_MODE_GCM) is compiled in only for _WIN32_WINNT >= 0x0600.
   The agent targets Vista+ anyway; pin it so a cross toolchain defaulting to
   an older value cannot silently drop the GCM declarations. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#include "Crypt.h"
#include "utils.h"
#include "ApiLoader.h"
#include "ProcLoader.h"

#include <bcrypt.h>

#if !defined(BCRYPT_CHAIN_MODE_GCM) || !defined(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION)
#error "bcrypt.h without AES-GCM support: use mingw-w64 >= 3.0 or the Windows SDK"
#endif

// ---------------------------------------------------------------------------
// AES-128-GCM, implemented on top of Windows CNG (bcrypt.dll).
//
// Why: the previous hand-written AES/GCM core produced non-standard ciphertext
// (it failed NIST SP800-38D / FIPS-197 vectors), so agents could not decrypt
// their embedded profile nor talk to the server's Go crypto/aes + cipher.NewGCM.
//
// IAT policy: bcrypt.dll is loaded through the existing PEB/hash API loader
// (ApiWin->LoadLibraryA / GetProcAddress), so this file adds NO import entries.
// Both the regular build (KERNEL32/msvcrt) and the "-DIAT_HIDING" build
// (-nostdlib, empty import table) keep their current import fingerprint.
//
// Wire format (unchanged):
//   nonce (GCM_NONCE_SIZE bytes) || ciphertext || tag (GCM_TAG_SIZE bytes)
//   16-byte AES-128 key, 12-byte nonce, 16-byte tag.
// ---------------------------------------------------------------------------

#define CNG_SUCCESS(Status) ((LONG)(Status) >= 0)

typedef NTSTATUS(NTAPI* pfnBCryptOpenAlgorithmProvider)(BCRYPT_ALG_HANDLE*, LPCWSTR, LPCWSTR, ULONG);
typedef NTSTATUS(NTAPI* pfnBCryptCloseAlgorithmProvider)(BCRYPT_ALG_HANDLE, ULONG);
typedef NTSTATUS(NTAPI* pfnBCryptSetProperty)(BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG);
typedef NTSTATUS(NTAPI* pfnBCryptGenerateSymmetricKey)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE*, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
typedef NTSTATUS(NTAPI* pfnBCryptDestroyKey)(BCRYPT_KEY_HANDLE);
typedef NTSTATUS(NTAPI* pfnBCryptEncrypt)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, VOID*, PUCHAR, ULONG, PUCHAR, ULONG, ULONG*, ULONG);
typedef NTSTATUS(NTAPI* pfnBCryptDecrypt)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, VOID*, PUCHAR, ULONG, PUCHAR, ULONG, ULONG*, ULONG);
typedef NTSTATUS(NTAPI* pfnBCryptGenRandom)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, ULONG);

static pfnBCryptOpenAlgorithmProvider   fnOpen         = NULL;
static pfnBCryptCloseAlgorithmProvider  fnClose        = NULL;
static pfnBCryptSetProperty             fnSetProperty  = NULL;
static pfnBCryptGenerateSymmetricKey    fnGenKey       = NULL;
static pfnBCryptDestroyKey              fnDestroyKey   = NULL;
static pfnBCryptEncrypt                 fnEncrypt      = NULL;
static pfnBCryptDecrypt                 fnDecrypt      = NULL;
static pfnBCryptGenRandom               fnGenRandom    = NULL;

static BCRYPT_ALG_HANDLE g_AesAlg = NULL;

/* 0 = untouched, 1 = initialising, 2 = ready, 3 = unavailable */
static volatile LONG g_CngState = 0;

// --- GCM nonce construction -------------------------------------------------
// Per-process random prefix + 64-bit counter (NIST SP800-38D deterministic IV).
// Uniqueness never depends on RNG quality; the counter cannot wrap in practice.
static unsigned char   g_noncePrefix[4] = { 0, 0, 0, 0 };
static volatile LONG64 g_nonceCounter = 0;
static BOOL            g_nonceSeeded  = FALSE;

static void NextNonce(unsigned char* nonce12)
{
	if (!g_nonceSeeded) {
		if (fnGenRandom && g_AesAlg)
			fnGenRandom(NULL, g_noncePrefix, sizeof(g_noncePrefix), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
		else
			SecureRandomBytes(g_noncePrefix, sizeof(g_noncePrefix));
		g_nonceSeeded = TRUE;
	}
	LONG64 c = InterlockedIncrement64(&g_nonceCounter);
	memcpy(nonce12, g_noncePrefix, 4);
	memcpy(nonce12 + 4, (const void*)&c, 8);
}

// Returns 1 when CNG is ready, 0 when it can never be used on this host.
static int CngInitOnce(void)
{
	HMODULE hBcrypt;
	BCRYPT_ALG_HANDLE alg = NULL;
	char  dllName[12];

	if (!ApiWin || !ApiWin->LoadLibraryA || !ApiWin->GetProcAddress)
		return 0;

	/* 特征：不在二进制里留下 "bcrypt.dll" 与任何 BCrypt* 明文函数名。
	   DLL 名按 ApiLoader 的 HdChrA 逐字符编码（编译期折成异或后的常量），
	   函数名改成按 djb2 哈希从导出表里找（GetSymbolAddress，与 ApiLoader 同一套种子）。 */
	dllName[0]  = HdChrA('b'); dllName[1]  = HdChrA('c'); dllName[2]  = HdChrA('r');
	dllName[3]  = HdChrA('y'); dllName[4]  = HdChrA('p'); dllName[5]  = HdChrA('t');
	dllName[6]  = HdChrA('.'); dllName[7]  = HdChrA('d'); dllName[8]  = HdChrA('l');
	dllName[9]  = HdChrA('l'); dllName[10] = 0;
	for (int i = 0; i < 10; i++)   /* 只解 10 个有效字符，别把结尾的 0 也异或掉 */
		dllName[i] = HdChrA(dllName[i]);

	hBcrypt = ApiWin->LoadLibraryA(dllName);
	if (!hBcrypt)
		return 0;

	fnOpen        = (pfnBCryptOpenAlgorithmProvider)  GetSymbolAddress(hBcrypt, HASH_FUNC_BCRYPTOPENALGORITHMPROVIDER);
	fnClose       = (pfnBCryptCloseAlgorithmProvider) GetSymbolAddress(hBcrypt, HASH_FUNC_BCRYPTCLOSEALGORITHMPROVIDER);
	fnSetProperty = (pfnBCryptSetProperty)            GetSymbolAddress(hBcrypt, HASH_FUNC_BCRYPTSETPROPERTY);
	fnGenKey      = (pfnBCryptGenerateSymmetricKey)   GetSymbolAddress(hBcrypt, HASH_FUNC_BCRYPTGENERATESYMMETRICKEY);
	fnDestroyKey  = (pfnBCryptDestroyKey)             GetSymbolAddress(hBcrypt, HASH_FUNC_BCRYPTDESTROYKEY);
	fnEncrypt     = (pfnBCryptEncrypt)                GetSymbolAddress(hBcrypt, HASH_FUNC_BCRYPTENCRYPT);
	fnDecrypt     = (pfnBCryptDecrypt)                GetSymbolAddress(hBcrypt, HASH_FUNC_BCRYPTDECRYPT);
	fnGenRandom   = (pfnBCryptGenRandom)              GetSymbolAddress(hBcrypt, HASH_FUNC_BCRYPTGENRANDOM);

	if (!fnOpen || !fnSetProperty || !fnGenKey || !fnDestroyKey || !fnEncrypt || !fnDecrypt)
		return 0;

	if (!CNG_SUCCESS(fnOpen(&alg, BCRYPT_AES_ALGORITHM, NULL, 0)))
		return 0;

	/* GCM must be selected explicitly: CNG defaults to CBC, in which case the
	   AUTHENTICATED_CIPHER_MODE_INFO block is ignored. */
	if (!CNG_SUCCESS(fnSetProperty((BCRYPT_HANDLE)alg, BCRYPT_CHAINING_MODE,
	                               (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
	                               (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM), 0))) {
		if (fnClose)
			fnClose(alg, 0);
		return 0;
	}

	g_AesAlg = alg;
	return 1;
}

static int CngEnsure(void)
{
	LONG state;

	for (;;) {
		state = g_CngState;
		if (state == 2)
			return 1;
		if (state == 3)
			return 0;
		if (state == 0 && InterlockedCompareExchange(&g_CngState, 1, 0) == 0)
			break;
	}

	state = CngInitOnce() ? 2 : 3;
	g_CngState = state;
	return state == 2;
}

// encrypt: 1, decrypt: 0.  Tag generation/validation is done by CNG.
static int CngCrypt(int encrypt, BCRYPT_KEY_HANDLE hKey,
                    unsigned char* in, ULONG inLen, unsigned char* out,
                    unsigned char* nonce, unsigned char* tag)
{
	BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
	ULONG outLen = 0;
	NTSTATUS status;

	BCRYPT_INIT_AUTH_MODE_INFO(info);
	info.pbNonce      = nonce;
	info.cbNonce      = GCM_NONCE_SIZE;
	info.pbAuthData   = NULL;
	info.cbAuthData   = 0;
	info.pbTag        = tag;
	info.cbTag        = GCM_TAG_SIZE;
	info.pbMacContext = NULL;   /* single-shot message: no chained MAC state */
	info.cbMacContext = 0;

	if (encrypt)
		status = fnEncrypt(hKey, in, inLen, &info, NULL, 0, out, inLen, &outLen, 0);
	else
		status = fnDecrypt(hKey, in, inLen, &info, NULL, 0, out, inLen, &outLen, 0);

	return CNG_SUCCESS(status) ? 1 : 0;
}

// ---------------------------------------------------------------------------
// Public API (identical to the previous prototypes/semantics)
// ---------------------------------------------------------------------------
void AESGCMEncrypt(const unsigned char* plaintext, int plainLen,
                   const unsigned char* key, unsigned char* nonceOut,
                   unsigned char* ciphertext, unsigned char* tagOut)
{
	BCRYPT_KEY_HANDLE hKey = NULL;

	if (!plaintext || !key || !nonceOut || !ciphertext || !tagOut || plainLen < 0)
		return;
	if (!CngEnsure())
		return;

	NextNonce(nonceOut);

	if (!CNG_SUCCESS(fnGenKey(g_AesAlg, &hKey, NULL, 0, (PUCHAR)key, AES128_KEY_SIZE, 0)))
		return;

	CngCrypt(1, hKey, (unsigned char*)plaintext, (ULONG)plainLen,
	         ciphertext, nonceOut, tagOut);

	fnDestroyKey(hKey);
}

int AESGCMDecrypt(const unsigned char* ciphertext, int cipherLen,
                  const unsigned char* key, const unsigned char* nonce,
                  unsigned char* plaintext, const unsigned char* tag)
{
	BCRYPT_KEY_HANDLE hKey = NULL;
	int ok;

	if (!ciphertext || !key || !nonce || !plaintext || !tag || cipherLen < 0)
		return 0;
	if (!CngEnsure())
		return 0;

	if (!CNG_SUCCESS(fnGenKey(g_AesAlg, &hKey, NULL, 0, (PUCHAR)key, AES128_KEY_SIZE, 0)))
		return 0;

	ok = CngCrypt(0, hKey, (unsigned char*)ciphertext, (ULONG)cipherLen,
	              plaintext, (unsigned char*)nonce, (unsigned char*)tag);

	fnDestroyKey(hKey);
	return ok;   /* tag mismatch -> CNG returns an error status -> 0 */
}
