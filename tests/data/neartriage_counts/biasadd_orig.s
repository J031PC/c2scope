00401000 push esi
00401001 mov esi, dword ptr [ecx + 8]
00401004 xor eax, eax
00401006 movzx edx, word ptr [esi + 6]
0040100a add eax, edx
0040100c push eax
0040100d call 0x402000
00401012 add esp, 4
00401015 mov edx, dword ptr [ecx + 0x40]
00401018 mov eax, dword ptr [ecx + 0x44]
0040101b add eax, edx
0040101d pop esi
0040101e ret
