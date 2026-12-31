00000000 push esi
00000001 mov esi, eax
00000003 call ?work@@YAXXZ
00000008 call ?other@@YAXXZ
0000000d pop esi
0000000e fld dword ptr [esi + 8]
00000011 fstp dword ptr [esp]
00000014 lea ecx, [esi + 0x40]
00000017 xor edx, edx
00000019 call dword ptr [__imp__HeapAlloc@12]
0000001f fld dword ptr [esi + 0xc]
00000022 fstp dword ptr [esp]
00000025 lea ecx, [esi + 0x44]
00000028 xor edx, edx
0000002a call dword ptr [__imp__HeapAlloc@12]
00000030 ret
