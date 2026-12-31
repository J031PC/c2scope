00000000 push -1
00000002 push 0x402000
00000007 mov eax, dword ptr fs:[0]
0000000d push eax
0000000e mov dword ptr fs:[0], esp
00000015 sub esp, 0x148
0000001b push esi
0000001c mov esi, ecx
0000001e push esi
0000001f call 0x403000
00000024 add esp, 4
00000027 mov eax, dword ptr [esi + 4]
0000002a mov ecx, dword ptr [esp + 0x14c]
00000031 mov dword ptr fs:[0], ecx
00000038 pop esi
00000039 add esp, 0x154
0000003f ret
