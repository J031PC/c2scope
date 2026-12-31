00401000 push -1
00401002 push 0x402000
00401007 mov eax, dword ptr fs:[0]
0040100d push eax
0040100e mov dword ptr fs:[0], esp
00401015 sub esp, 0x1bc
0040101b push esi
0040101c mov esi, ecx
0040101e push esi
0040101f call 0x403000
00401024 add esp, 4
00401027 mov eax, dword ptr [esi + 4]
0040102a mov ecx, dword ptr [esp + 0x1c0]
00401031 mov dword ptr fs:[0], ecx
00401038 pop esi
00401039 add esp, 0x1c8
0040103f ret
