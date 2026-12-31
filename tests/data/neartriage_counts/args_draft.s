00000000 sub esp, 0x1c
00000003 push esi
00000004 mov esi, ecx
00000006 lea eax, [esp + 8]
0000000a push 0x10
0000000c push esi
0000000d push eax
0000000e call 0x402000
00000013 add esp, 0xc
00000016 mov eax, dword ptr [esp + 8]
0000001a pop esi
0000001b add esp, 0x1c
0000001e ret
