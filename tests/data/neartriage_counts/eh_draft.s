00000000 push -1
00000002 push  __ehhandler$?one@@YAXAAUV@@H@Z
00000007 mov eax, dword ptr fs:[0]
0000000d push eax
0000000e push ecx
0000000f push esi
00000010 push edi
00000011 mov eax, dword ptr [___security_cookie]
00000016 xor eax, esp
00000018 push eax
00000019 lea eax, [esp + 0x10]
0000001d mov dword ptr fs:[0], eax
00000023 mov esi, dword ptr [esp + 0x24]
00000027 push esi
00000028 lea ecx, [esp + 0x10]
0000002c call ??0T@@QAE@H@Z
00000031 mov edi, dword ptr [esp + 0x20]
00000035 lea eax, [esp + 0xc]
00000039 push eax
0000003a mov ecx, edi
0000003c mov dword ptr [esp + 0x1c], 0
00000044 call ?push_back@V@@QAEXABUT@@@Z
00000049 inc esi
0000004a push esi
0000004b lea ecx, [esp + 0x28]
0000004f call ??0T@@QAE@H@Z
00000054 lea ecx, [esp + 0x24]
00000058 push ecx
00000059 mov ecx, edi
0000005b mov byte ptr [esp + 0x1c], 1
00000060 call ?push_back@V@@QAEXABUT@@@Z
00000065 mov edx, dword ptr [esp + 0xc]
00000069 mov eax, dword ptr [esp + 0x24]
0000006d add eax, edx
0000006f push eax
00000070 call ?sink@@YAXH@Z
00000075 add esp, 4
00000078 lea ecx, [esp + 0x24]
0000007c mov byte ptr [esp + 0x18], 0
00000081 call ??1T@@QAE@XZ
00000086 lea ecx, [esp + 0xc]
0000008a mov dword ptr [esp + 0x18], 0xffffffff
00000092 call ??1T@@QAE@XZ
00000097 mov ecx, dword ptr [esp + 0x10]
0000009b mov dword ptr fs:[0], ecx
000000a2 pop ecx
000000a3 pop edi
000000a4 pop esi
000000a5 add esp, 0x10
000000a8 ret
