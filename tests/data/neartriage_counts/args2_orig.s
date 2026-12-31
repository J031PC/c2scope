00401000 push esi
00401001 mov esi, ecx
00401003 push 1
00401005 call ?first@@YAXH@Z
0040100a add esp, 4
0040100d mov eax, dword ptr [esi + 4]
00401010 test eax, eax
00401012 je 0x401020
00401014 push eax
00401015 push 2
00401017 call ?second@@YAXHH@Z
0040101c add esp, 8
0040101f nop
00401020 pop esi
00401021 ret
