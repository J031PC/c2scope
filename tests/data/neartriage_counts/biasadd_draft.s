00000000 push esi
00000001 mov esi, dword ptr [ecx + 8]
00000004 xor eax, eax
00000006 add esi, 4
00000009 movzx edx, word ptr [esi + 2]
0000000d add eax, edx
0000000f push eax
00000010 call 0x402000
00000015 add esp, 4
00000018 mov eax, dword ptr [ecx + 0x44]
0000001b mov edx, dword ptr [ecx + 0x40]
0000001e add eax, edx
00000020 pop esi
00000021 ret
