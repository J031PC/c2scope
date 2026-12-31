00401000 mov eax, 0x1a0c
00401005 call __chkstk
0040100a push esi
0040100b mov esi, ecx
0040100d lea eax, [esp + 4]
00401011 push eax
00401012 push esi
00401013 call ?fill@@YAXPAXPAH@Z
00401018 mov eax, dword ptr [esp + 0xc]
0040101c add esp, 8
0040101f push eax
00401020 call ?done@@YAXH@Z
00401025 pop esi
00401026 add esp, 0x1a10
0040102c ret
