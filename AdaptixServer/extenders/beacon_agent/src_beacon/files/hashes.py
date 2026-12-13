#!/usr/bin/env python3
# -*- coding:utf-8 -*-

import sys

DJB2_SEED = 1572
for i, arg in enumerate(sys.argv):
    if arg == '--seed' and i + 1 < len(sys.argv):
        DJB2_SEED = int(sys.argv[i + 1])
        break

def djb2a(input_str: str) -> int:
    input_str = input_str.lower()
    hash_value = DJB2_SEED
    for char in input_str:
        hash_value = ((hash_value << 5) + hash_value) + ord(char)
    return hash_value & 0xFFFFFFFF

def djb2w(input_str: str) -> int:
    input_str = input_str.lower()
    hash_value = DJB2_SEED
    for i in range(0, len(input_str), 2):
        val = int.from_bytes(input_str[i:i+2].encode(), 'little')
        hash_value = ((hash_value << 5) + hash_value) + val
    return hash_value & 0xFFFFFFFF

##############################################

libs = """
// ntdll.dll
n\x00t\x00d\x00l\x00l\x00.\x00d\x00l\x00l\x00
// kernel32.dll
k\x00e\x00r\x00n\x00e\x00l\x003\x002\x00.\x00d\x00l\x00l\x00
// iphlpapi.dll
i\x00p\x00h\x00l\x00p\x00a\x00p\x00i\x00.\x00d\x00l\x00l\x00
// advapi32.dll
a\x00d\x00v\x00a\x00p\x00i\x003\x002\x00.\x00d\x00l\x00l\x00
// msvcrt.dll
m\x00s\x00v\x00c\x00r\x00t\x00.\x00d\x00l\x00l\x00
"""

functions = """
//ntdll
NtClose
NtContinue
NtFreeVirtualMemory
NtQueryInformationProcess
NtQuerySystemInformation
NtOpenProcess
NtOpenProcessToken
NtOpenThreadToken
NtTerminateThread
NtTerminateProcess
RtlGetVersion
RtlExitUserThread
RtlExitUserProcess
RtlIpv4StringToAddressA
RtlRandomEx
RtlNtStatusToDosError
NtFlushInstructionCache

//kernel32
ConnectNamedPipe
CopyFileA
CreateDirectoryA
CreateEventA
CreateFileA
CreateNamedPipeA
CreatePipe
CreateProcessA
CreateThread
DeleteCriticalSection
DeleteFileA
DisconnectNamedPipe
EnterCriticalSection
FindClose
FindFirstFileA
FindNextFileA
FreeLibrary
FlushFileBuffers
GetACP
GetComputerNameExA
GetCurrentDirectoryA
GetDriveTypeA
GetExitCodeProcess
GetExitCodeThread
GetFileSize
GetFileAttributesA
GetFullPathNameA
GetLastError
GetLogicalDrives
GetOEMCP
K32GetModuleBaseNameA
GetModuleBaseNameA
GetModuleHandleA
GetProcAddress
GetLocalTime
GetSystemTimeAsFileTime
GetTickCount
GetTimeZoneInformation
GetUserNameA
HeapAlloc
HeapCreate
HeapDestroy
HeapReAlloc
HeapFree
InitializeCriticalSection
IsWow64Process
LoadLibraryA
LocalAlloc
LocalFree
LocalReAlloc
LeaveCriticalSection
MoveFileA
MultiByteToWideChar
PeekNamedPipe
ReadFile
RemoveDirectoryA
RtlCaptureContext
SetCurrentDirectoryA
SetEvent
SetNamedPipeHandleState
Sleep
VirtualAlloc
VirtualFree
WaitForSingleObject
WaitNamedPipeA
WideCharToMultiByte
WriteFile

// iphlpapi
GetAdaptersInfo

// advapi32
AllocateAndInitializeSid
GetTokenInformation
InitializeSecurityDescriptor
ImpersonateLoggedOnUser
FreeSid
LookupAccountSidA
RevertToSelf
SetThreadToken
SetEntriesInAclA
SetSecurityDescriptorDacl
DuplicateTokenEx
CreateProcessAsUserA

// msvcrt
printf
vsnprintf
_snprintf

// BOF
BeaconDataParse
BeaconDataInt
BeaconDataShort
BeaconDataLength
BeaconDataExtract
BeaconFormatAlloc
BeaconFormatReset
BeaconFormatAppend
BeaconFormatPrintf
BeaconFormatToString
BeaconFormatFree
BeaconFormatInt
BeaconOutput
BeaconPrintf
BeaconUseToken
BeaconRevertToken
BeaconIsAdmin
BeaconGetSpawnTo
BeaconInjectProcess
BeaconInjectTemporaryProcess
BeaconSpawnTemporaryProcess
BeaconCleanupProcess
toWideChar
BeaconInformation
BeaconAddValue
BeaconGetValue
BeaconRemoveValue
LoadLibraryA
GetProcAddress
GetModuleHandleA
FreeLibrary
__C_specific_handler
AxAddScreenshot
AxDownloadMemory
// Async BOF
BeaconRegisterThreadCallback
BeaconUnregisterThreadCallback
BeaconWakeup

// wininet
InternetOpenA
InternetConnectA
HttpOpenRequestA
HttpSendRequestA
InternetSetOptionA
InternetQueryOptionA
HttpQueryInfoA
InternetQueryDataAvailable
InternetCloseHandle
InternetReadFile

// ws2_32
WSAStartup
WSACleanup
socket
gethostbyname
ioctlsocket
connect
setsockopt
getsockopt
WSAGetLastError
closesocket
select
__WSAFDIsSet
shutdown
recv
send
accept
bind
listen
recvfrom
sendto
CreateProcessWithTokenW
ResetEvent
TryEnterCriticalSection
VirtualProtect
BeaconGetStopJobEvent
BCryptOpenAlgorithmProvider
BCryptCloseAlgorithmProvider
BCryptSetProperty
BCryptGenerateSymmetricKey
BCryptDestroyKey
BCryptEncrypt
BCryptDecrypt
BCryptGenRandom
EtwEventWrite
AmsiScanBuffer
NtAllocateVirtualMemory
NtWriteVirtualMemory
NtProtectVirtualMemory
NtCreateThreadEx
NtCreateSection
NtMapViewOfSection
NtUnmapViewOfSection
NtWaitForSingleObject
NtDelayExecution
NtQueryVirtualMemory
OpenThread
GetThreadContext
SetThreadContext
GetCurrentThreadId
WaitForSingleObject
CloseHandle
CreateThread
RtlAddVectoredExceptionHandler
"""

##############################################

print('#pragma once')
print()
# 让 Djb2A 的种子与 HdChrA 的异或键跟本文件一起走：
# ProcLoader.cpp / ApiLoader.cpp 里的 #ifndef 会优先采用这里的值，
# 这样"重新生成 ApiDefines.h"就能整份换掉 API 哈希与隐藏字符串常量，无需额外编译开关。
print('#ifndef DJB2_SEED')
print('#define DJB2_SEED %du' % DJB2_SEED)
print('#endif')
print('#ifndef STR_XOR_KEY')
print('#define STR_XOR_KEY 0x%02xu' % ((DJB2_SEED * 37 + 0x2b) & 0xFF))
print('#endif')
print()

for f in libs.split('\n'):
    if len(f) == 0:
        print()
    elif f[:2]=='//':
        continue
    else:
        # f 是 \x00 转义的宽字符串，先还原成普通名字再拼宏名
        libname = f.replace('\x00','').split('.')[0].upper()
        print('#define HASH_LIB_%s%s0x%x' % ( libname, (35-len(libname))*' ', djb2w(f) ) )

for f in functions.split('\n'):
    if len(f) == 0:
        print()
    elif f[:2]=='//':
        print(f)
    else:
        print('#define HASH_FUNC_%s%s0x%x' % ( f.upper(), (35-len(f))*" ", djb2a(f) ) )
