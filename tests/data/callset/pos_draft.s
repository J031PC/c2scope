00000000 push esi
00000001 mov esi, ecx
00000003 push 1
00000005 call ?log@@YAXH@Z
0000000a add esp, 4
0000000d lea ecx, [esi + 0x20]
00000010 call ?find@Map@@QAEHH@Z
00000015 movzx edx, al
00000018 cmp edx, 7
0000001b jne 0x25
0000001d push 2
0000001f call ?log@@YAXH@Z
00000024 add esp, 4
00000027 movss xmm0, dword ptr [esi + 0x10]
0000002c lea ecx, [esi + 0x30]
0000002f call ?emit@Sink@@QAEXM@Z
00000034 push 3
00000036 call ?log@@YAXH@Z
0000003b add esp, 4
0000003e pop esi
0000003f ret
