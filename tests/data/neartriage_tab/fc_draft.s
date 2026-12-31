00000000 push esi
00000001 mov esi, dword ptr [esp + 8]
00000005 fld dword ptr [esi]
00000007 push edi
00000008 fadd st(0), st(0)
0000000a push ecx
0000000b fstp dword ptr [esp + 0x10]
0000000f fld dword ptr [esp + 0x10]
00000013 fstp dword ptr [esp]
00000016 call ?g@@YAMM@Z
0000001b fadd qword ptr [__real@400c000000000000]
00000021 mov edi, dword ptr [esp + 0x14]
00000025 add esp, 4
00000028 test edi, edi
0000002a fstp dword ptr [esp + 0xc]
0000002e je 0x52
00000030 fld dword ptr [esp + 0xc]
00000034 push ecx
00000035 fmul qword ptr [__real@3fd0000000000000]
0000003b fstp dword ptr [esp + 0x10]
0000003f fld dword ptr [esp + 0x10]
00000043 fstp dword ptr [esp]
00000046 call ?g@@YAMM@Z
0000004b fstp dword ptr [esp + 0x10]
0000004f add esp, 4
00000052 fld dword ptr [esi + edi*4]
00000055 pop edi
00000056 fadd st(0), st(0)
00000058 pop esi
00000059 fadd dword ptr [esp + 4]
0000005d fstp dword ptr [esp + 4]
00000061 fld dword ptr [esp + 4]
00000065 ret
