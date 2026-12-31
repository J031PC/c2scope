00401000 sub esp, 0x1c
00401003 push esi
00401004 mov esi, ecx
00401006 lea eax, [esp + 8]
0040100a push 0x10
0040100c push esi
0040100d call 0x402000
00401012 add esp, 8
00401015 mov eax, dword ptr [esp + 8]
00401019 pop esi
0040101a add esp, 0x1c
0040101d ret
