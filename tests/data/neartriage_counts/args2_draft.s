00000000 push esi
00000001 mov esi, ecx
00000003 push 1
00000005 call ?first@@YAXH@Z
0000000a add esp, 4
0000000d mov eax, dword ptr [esi + 4]
00000010 test eax, eax
00000012 je 0x20
00000014 push eax
00000015 push 2
00000017 push esi
00000018 call ?third@@YAXHHH@Z
0000001d add esp, 0xc
00000020 pop esi
00000021 ret
