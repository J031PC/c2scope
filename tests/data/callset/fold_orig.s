00401000 push esi
00401001 mov esi, ecx
00401003 lea ecx, [esi + 8]
00401006 call 0x476fe0
0040100b mov eax, dword ptr [esi + 4]
0040100e push eax
0040100f mov ecx, esi
00401011 call 0x476fe0
00401016 mov dword ptr [esi + 0x10], 0
0040101d mov dword ptr [esi + 0x14], 0
00401024 push 2
00401026 mov ecx, esi
00401028 call 0x476fe0
0040102d pop esi
0040102e ret
