00401000 push esi
00401001 mov esi, ecx
00401003 mov eax, dword ptr [ebp + 0x2c]
00401006 imul eax, dword ptr [esi + 4]
0040100a mov dword ptr [esi + 0x40], eax
0040100d xor eax, 5
00401010 mov dword ptr [esi + 0x44], eax
00401013 not eax
00401015 mov dword ptr [esi + 0x48], eax
00401018 mov ecx, dword ptr [ebp + 0x30]
0040101b imul ecx, dword ptr [esi + 8]
0040101f mov dword ptr [esi + 0x4c], ecx
00401022 xor ecx, 6
00401025 mov dword ptr [esi + 0x50], ecx
00401028 not ecx
0040102a mov dword ptr [esi + 0x54], ecx
0040102d mov edx, dword ptr [ebp + 0x34]
00401030 imul edx, dword ptr [esi + 0xc]
00401034 mov dword ptr [esi + 0x58], edx
00401037 pop esi
00401038 ret
