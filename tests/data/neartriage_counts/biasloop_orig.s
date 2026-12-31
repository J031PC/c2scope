00401000 push esi
00401001 push edi
00401002 mov edi, dword ptr [esp + 0xc]
00401006 lea esi, [ecx + 0x10]
00401009 xor eax, eax
0040100b movzx edx, word ptr [esi + 2]
0040100f add eax, edx
00401011 add esi, 8
00401014 sub edi, 1
00401017 jne 0x40100b
00401019 mov edx, dword ptr [ecx + 0x40]
0040101c mov edi, dword ptr [ecx + 0x44]
0040101f add eax, edx
00401021 add eax, edi
00401023 pop edi
00401024 pop esi
00401025 ret 4
