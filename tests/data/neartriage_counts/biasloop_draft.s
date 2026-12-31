00000000 push esi
00000001 push edi
00000002 mov esi, dword ptr [esp + 0xc]
00000006 lea edi, [ecx + 0xc]
00000009 xor eax, eax
0000000b movzx edx, word ptr [edi + 6]
0000000f add eax, edx
00000011 add edi, 8
00000014 sub esi, 1
00000017 jne 0xb
00000019 mov edi, dword ptr [ecx + 0x44]
0000001c mov edx, dword ptr [ecx + 0x40]
0000001f add eax, edx
00000021 add eax, edi
00000023 pop edi
00000024 pop esi
00000025 ret 4
