00000000 push esi
00000001 mov esi, ecx
00000003 mov eax, dword ptr [ebp + 0x34]
00000006 imul eax, dword ptr [esi + 4]
0000000a mov dword ptr [esi + 0x40], eax
0000000d xor eax, 5
00000010 mov dword ptr [esi + 0x44], eax
00000013 not eax
00000015 mov dword ptr [esi + 0x48], eax
00000018 mov ecx, dword ptr [ebp + 0x2c]
0000001b imul ecx, dword ptr [esi + 8]
0000001f mov dword ptr [esi + 0x4c], ecx
00000022 xor ecx, 6
00000025 mov dword ptr [esi + 0x50], ecx
00000028 not ecx
0000002a mov dword ptr [esi + 0x54], ecx
0000002d mov edx, dword ptr [ebp + 0x30]
00000030 imul edx, dword ptr [esi + 0xc]
00000034 mov dword ptr [esi + 0x58], edx
00000037 pop esi
00000038 ret
