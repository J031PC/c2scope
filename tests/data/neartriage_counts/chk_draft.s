00000000 mov eax, 0x19a0
00000005 call __chkstk
0000000a push esi
0000000b mov esi, ecx
0000000d lea eax, [esp + 4]
00000011 push eax
00000012 push esi
00000013 call ?fill@@YAXPAXPAH@Z
00000018 mov eax, dword ptr [esp + 0xc]
0000001c add esp, 8
0000001f push eax
00000020 call ?done@@YAXH@Z
00000025 pop esi
00000026 add esp, 0x19a4
0000002c ret
