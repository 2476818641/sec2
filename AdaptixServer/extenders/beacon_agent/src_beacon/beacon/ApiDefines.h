#pragma once

#ifndef DJB2_SEED
#define DJB2_SEED 4242u
#endif
#ifndef STR_XOR_KEY
#define STR_XOR_KEY 0x45u
#endif


#define HASH_LIB_NTDLL                              0x27d0001a
#define HASH_LIB_KERNEL32                           0x4c69a582
#define HASH_LIB_IPHLPAPI                           0xfe5da2b3
#define HASH_LIB_ADVAPI32                           0x43494156
#define HASH_LIB_MSVCRT                             0xa3f1bf3b


//ntdll
#define HASH_FUNC_NTCLOSE                            0x432966a
#define HASH_FUNC_NTCONTINUE                         0x261cb139
#define HASH_FUNC_NTFREEVIRTUALMEMORY                0xa1d69ad6
#define HASH_FUNC_NTQUERYINFORMATIONPROCESS          0x49c150f
#define HASH_FUNC_NTQUERYSYSTEMINFORMATION           0x77a13eb5
#define HASH_FUNC_NTOPENPROCESS                      0xe802c965
#define HASH_FUNC_NTOPENPROCESSTOKEN                 0xa333da6
#define HASH_FUNC_NTOPENTHREADTOKEN                  0x21cf911f
#define HASH_FUNC_NTTERMINATETHREAD                  0x6e91d155
#define HASH_FUNC_NTTERMINATEPROCESS                 0x23ff505c
#define HASH_FUNC_RTLGETVERSION                      0xaa5e2f2a
#define HASH_FUNC_RTLEXITUSERTHREAD                  0xd109ff35
#define HASH_FUNC_RTLEXITUSERPROCESS                 0xd57d3a3c
#define HASH_FUNC_RTLIPV4STRINGTOADDRESSA            0x8ec21948
#define HASH_FUNC_RTLRANDOMEX                        0xe53d0bc2
#define HASH_FUNC_RTLNTSTATUSTODOSERROR              0x77f408dd
#define HASH_FUNC_NTFLUSHINSTRUCTIONCACHE            0x9897444c

//kernel32
#define HASH_FUNC_CONNECTNAMEDPIPE                   0x76dfa3ef
#define HASH_FUNC_COPYFILEA                          0x42efce4e
#define HASH_FUNC_CREATEDIRECTORYA                   0xea8915dc
#define HASH_FUNC_CREATEEVENTA                       0xa23b6909
#define HASH_FUNC_CREATEFILEA                        0xcea807c7
#define HASH_FUNC_CREATENAMEDPIPEA                   0xd3cf81fa
#define HASH_FUNC_CREATEPIPE                         0xc0772ef4
#define HASH_FUNC_CREATEPROCESSA                     0x2829acc6
#define HASH_FUNC_CREATETHREAD                       0xc4426b9e
#define HASH_FUNC_DELETECRITICALSECTION              0x22cb5985
#define HASH_FUNC_DELETEFILEA                        0xffe9c8e6
#define HASH_FUNC_DISCONNECTNAMEDPIPE                0xadffaa0f
#define HASH_FUNC_ENTERCRITICALSECTION               0xb0cb47b0
#define HASH_FUNC_FINDCLOSE                          0x4bb4bf89
#define HASH_FUNC_FINDFIRSTFILEA                     0x22f54d9c
#define HASH_FUNC_FINDNEXTFILEA                      0xd2a63573
#define HASH_FUNC_FREELIBRARY                        0xb10497e9
#define HASH_FUNC_FLUSHFILEBUFFERS                   0x72808e81
#define HASH_FUNC_GETACP                             0x822aff86
#define HASH_FUNC_GETCOMPUTERNAMEEXA                 0xc197cf60
#define HASH_FUNC_GETCURRENTDIRECTORYA               0xf1a3186b
#define HASH_FUNC_GETDRIVETYPEA                      0x457173af
#define HASH_FUNC_GETEXITCODEPROCESS                 0x7ceb7046
#define HASH_FUNC_GETEXITCODETHREAD                  0xf5249bff
#define HASH_FUNC_GETFILESIZE                        0xe1ac1eed
#define HASH_FUNC_GETFILEATTRIBUTESA                 0xc8301e1a
#define HASH_FUNC_GETFULLPATHNAMEA                   0xda137c14
#define HASH_FUNC_GETLASTERROR                       0xace87e50
#define HASH_FUNC_GETLOGICALDRIVES                   0x8e7eecfa
#define HASH_FUNC_GETOEMCP                           0xb9e76946
#define HASH_FUNC_K32GETMODULEBASENAMEA              0x9b3b41a5
#define HASH_FUNC_GETMODULEBASENAMEA                 0xdc5e18f5
#define HASH_FUNC_GETMODULEHANDLEA                   0xc7a3965
#define HASH_FUNC_GETPROCADDRESS                     0xb49ddcc
#define HASH_FUNC_GETLOCALTIME                       0x9d0bf04c
#define HASH_FUNC_GETSYSTEMTIMEASFILETIME            0xb04241e9
#define HASH_FUNC_GETTICKCOUNT                       0xce12aa26
#define HASH_FUNC_GETTIMEZONEINFORMATION             0xcbb646e3
#define HASH_FUNC_GETUSERNAMEA                       0x28293ed3
#define HASH_FUNC_HEAPALLOC                          0xb6cae17b
#define HASH_FUNC_HEAPCREATE                         0x9539e584
#define HASH_FUNC_HEAPDESTROY                        0x6c257e1a
#define HASH_FUNC_HEAPREALLOC                        0xa08a9af2
#define HASH_FUNC_HEAPFREE                           0x79e9f492
#define HASH_FUNC_INITIALIZECRITICALSECTION          0x254e0044
#define HASH_FUNC_ISWOW64PROCESS                     0x4ef46c14
#define HASH_FUNC_LOADLIBRARYA                       0xe28ef068
#define HASH_FUNC_LOCALALLOC                         0x9be98068
#define HASH_FUNC_LOCALFREE                          0x3b09e9df
#define HASH_FUNC_LOCALREALLOC                       0x47cca91f
#define HASH_FUNC_LEAVECRITICALSECTION               0x8450813f
#define HASH_FUNC_MOVEFILEA                          0x6f02784a
#define HASH_FUNC_MULTIBYTETOWIDECHAR                0x1d9cc99b
#define HASH_FUNC_PEEKNAMEDPIPE                      0x71b100aa
#define HASH_FUNC_READFILE                           0xb3a2f9ee
#define HASH_FUNC_REMOVEDIRECTORYA                   0xea20c816
#define HASH_FUNC_RTLCAPTURECONTEXT                  0x8d45225d
#define HASH_FUNC_SETCURRENTDIRECTORYA               0x837944f7
#define HASH_FUNC_SETEVENT                           0xcc51a0a0
#define HASH_FUNC_SETNAMEDPIPEHANDLESTATE            0x90d83bde
#define HASH_FUNC_SLEEP                              0xaf7931cb
#define HASH_FUNC_VIRTUALALLOC                       0x350382e4
#define HASH_FUNC_VIRTUALFREE                        0x476f8cdb
#define HASH_FUNC_WAITFORSINGLEOBJECT                0x87c588a7
#define HASH_FUNC_WAITNAMEDPIPEA                     0x7d26587b
#define HASH_FUNC_WIDECHARTOMULTIBYTE                0x537aacdb
#define HASH_FUNC_WRITEFILE                          0xfad8e31d

// iphlpapi
#define HASH_FUNC_GETADAPTERSINFO                    0xf3887812

// advapi32
#define HASH_FUNC_ALLOCATEANDINITIALIZESID           0xa4f64fdc
#define HASH_FUNC_GETTOKENINFORMATION                0x8a0951f9
#define HASH_FUNC_INITIALIZESECURITYDESCRIPTOR       0x69c4925b
#define HASH_FUNC_IMPERSONATELOGGEDONUSER            0x7e1a0ec7
#define HASH_FUNC_FREESID                            0x97d6c934
#define HASH_FUNC_LOOKUPACCOUNTSIDA                  0x76bc28da
#define HASH_FUNC_REVERTTOSELF                       0x9e1a3617
#define HASH_FUNC_SETTHREADTOKEN                     0xf66eb277
#define HASH_FUNC_SETENTRIESINACLA                   0x40aabb00
#define HASH_FUNC_SETSECURITYDESCRIPTORDACL          0xd3c446a9
#define HASH_FUNC_DUPLICATETOKENEX                   0x441e5d0b
#define HASH_FUNC_CREATEPROCESSASUSERA               0xa20ce8d9

// msvcrt
#define HASH_FUNC_PRINTF                             0x980edd05
#define HASH_FUNC_VSNPRINTF                          0xeb19ce3c
#define HASH_FUNC__SNPRINTF                          0x73eba725

// BOF
#define HASH_FUNC_BEACONDATAPARSE                    0x8c90abef
#define HASH_FUNC_BEACONDATAINT                      0x9b83e6df
#define HASH_FUNC_BEACONDATASHORT                    0x8ccabf44
#define HASH_FUNC_BEACONDATALENGTH                   0x15978716
#define HASH_FUNC_BEACONDATAEXTRACT                  0xda750eaf
#define HASH_FUNC_BEACONFORMATALLOC                  0x947006e
#define HASH_FUNC_BEACONFORMATRESET                  0xa76e6e6
#define HASH_FUNC_BEACONFORMATAPPEND                 0x327178fb
#define HASH_FUNC_BEACONFORMATPRINTF                 0x558f5bd6
#define HASH_FUNC_BEACONFORMATTOSTRING               0xd8ad727d
#define HASH_FUNC_BEACONFORMATFREE                   0x27148125
#define HASH_FUNC_BEACONFORMATINT                    0xe227750e
#define HASH_FUNC_BEACONOUTPUT                       0xb32e2f6b
#define HASH_FUNC_BEACONPRINTF                       0xb546fdad
#define HASH_FUNC_BEACONUSETOKEN                     0x455d768
#define HASH_FUNC_BEACONREVERTTOKEN                  0xaf106b33
#define HASH_FUNC_BEACONISADMIN                      0x450dd5df
#define HASH_FUNC_BEACONGETSPAWNTO                   0x665291c6
#define HASH_FUNC_BEACONINJECTPROCESS                0x62c991d6
#define HASH_FUNC_BEACONINJECTTEMPORARYPROCESS       0xcedf0f19
#define HASH_FUNC_BEACONSPAWNTEMPORARYPROCESS        0x7162c425
#define HASH_FUNC_BEACONCLEANUPPROCESS               0xbe5c37e1
#define HASH_FUNC_TOWIDECHAR                         0x86ceabdc
#define HASH_FUNC_BEACONINFORMATION                  0x44f2f80
#define HASH_FUNC_BEACONADDVALUE                     0xa4f07e0
#define HASH_FUNC_BEACONGETVALUE                     0x626cbf7
#define HASH_FUNC_BEACONREMOVEVALUE                  0xe24ade85
#define HASH_FUNC_LOADLIBRARYA                       0xe28ef068
#define HASH_FUNC_GETPROCADDRESS                     0xb49ddcc
#define HASH_FUNC_GETMODULEHANDLEA                   0xc7a3965
#define HASH_FUNC_FREELIBRARY                        0xb10497e9
#define HASH_FUNC___C_SPECIFIC_HANDLER               0xc2d7a075
#define HASH_FUNC_AXADDSCREENSHOT                    0x9bad3652
#define HASH_FUNC_AXDOWNLOADMEMORY                   0xf902ef3c
// Async BOF
#define HASH_FUNC_BEACONREGISTERTHREADCALLBACK       0x84eab084
#define HASH_FUNC_BEACONUNREGISTERTHREADCALLBACK     0x2e15d2c7
#define HASH_FUNC_BEACONWAKEUP                       0xc4686c27

// wininet
#define HASH_FUNC_INTERNETOPENA                      0x441149ae
#define HASH_FUNC_INTERNETCONNECTA                   0xf3ca2f46
#define HASH_FUNC_HTTPOPENREQUESTA                   0xbedf33ee
#define HASH_FUNC_HTTPSENDREQUESTA                   0x5f338fc6
#define HASH_FUNC_INTERNETSETOPTIONA                 0xb43b9c41
#define HASH_FUNC_INTERNETQUERYOPTIONA               0xa4688b2b
#define HASH_FUNC_HTTPQUERYINFOA                     0xca720f55
#define HASH_FUNC_INTERNETQUERYDATAAVAILABLE         0xb7c7ee8c
#define HASH_FUNC_INTERNETCLOSEHANDLE                0x176e9bd
#define HASH_FUNC_INTERNETREADFILE                   0xaad7e897

// ws2_32
#define HASH_FUNC_WSASTARTUP                         0x3e10ced0
#define HASH_FUNC_WSACLEANUP                         0x5c02b3c5
#define HASH_FUNC_SOCKET                             0x9ed4b47b
#define HASH_FUNC_GETHOSTBYNAME                      0x9218f62c
#define HASH_FUNC_IOCTLSOCKET                        0x3c145f76
#define HASH_FUNC_CONNECT                            0xaa9028bc
#define HASH_FUNC_SETSOCKOPT                         0x4c71a241
#define HASH_FUNC_GETSOCKOPT                         0x1bf2d4b5
#define HASH_FUNC_WSAGETLASTERROR                    0x57db2efb
#define HASH_FUNC_CLOSESOCKET                        0x7e843a71
#define HASH_FUNC_SELECT                             0x9e249512
#define HASH_FUNC___WSAFDISSET                       0x32e96fad
#define HASH_FUNC_SHUTDOWN                           0xb69b3bee
#define HASH_FUNC_RECV                               0x2c1a47a2
#define HASH_FUNC_SEND                               0x2c1ad55c
#define HASH_FUNC_ACCEPT                             0x73fe9b02
#define HASH_FUNC_BIND                               0x2c1193ef
#define HASH_FUNC_LISTEN                             0x8e1cf161
#define HASH_FUNC_RECVFROM                           0xb9932af6
#define HASH_FUNC_SENDTO                             0x9e25abbf
#define HASH_FUNC_CREATEPROCESSWITHTOKENW            0x2a12d3d9
#define HASH_FUNC_RESETEVENT                         0x3249c337
#define HASH_FUNC_TRYENTERCRITICALSECTION            0x5877c88f
#define HASH_FUNC_VIRTUALPROTECT                     0x14d16c1a
#define HASH_FUNC_BEACONGETSTOPJOBEVENT              0x93ad3bd
#define HASH_FUNC_BCRYPTOPENALGORITHMPROVIDER        0x66941bea
#define HASH_FUNC_BCRYPTCLOSEALGORITHMPROVIDER       0x5a3b036e
#define HASH_FUNC_BCRYPTSETPROPERTY                  0xb23d0697
#define HASH_FUNC_BCRYPTGENERATESYMMETRICKEY         0xf0d9597
#define HASH_FUNC_BCRYPTDESTROYKEY                   0x8c935ed9
#define HASH_FUNC_BCRYPTENCRYPT                      0xd5d85fab
#define HASH_FUNC_BCRYPTDECRYPT                      0x73dfb541
#define HASH_FUNC_BCRYPTGENRANDOM                    0x95245ea1
#define HASH_FUNC_ETWEVENTWRITE                      0xf55ecd2f
#define HASH_FUNC_AMSISCANBUFFER                     0xe72dec3b
#define HASH_FUNC_NTALLOCATEVIRTUALMEMORY            0x2db144b9
#define HASH_FUNC_NTWRITEVIRTUALMEMORY               0x7765701f
#define HASH_FUNC_NTPROTECTVIRTUALMEMORY             0x528d7295
#define HASH_FUNC_NTCREATETHREADEX                   0xe28a273d
#define HASH_FUNC_NTCREATESECTION                    0x73cd191d
#define HASH_FUNC_NTMAPVIEWOFSECTION                 0xab8a0ed7
#define HASH_FUNC_NTUNMAPVIEWOFSECTION               0x1ef2815a
#define HASH_FUNC_NTWAITFORSINGLEOBJECT              0x26c84c89
#define HASH_FUNC_NTDELAYEXECUTION                   0x291a8e37
#define HASH_FUNC_NTQUERYVIRTUALMEMORY               0xc50f56ea

