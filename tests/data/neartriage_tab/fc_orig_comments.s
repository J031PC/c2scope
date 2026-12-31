00d9a000 push esi
00d9a001 mov esi, dword ptr [esp + 8]
00d9a005 fld dword ptr [esi]
00d9a007 push edi
00d9a008 fadd st(0), st(0)
00d9a00a push ecx
00d9a00b fstp dword ptr [esp + 0x10]
00d9a00f fld dword ptr [esp + 0x10]
00d9a013 fstp dword ptr [esp]
00d9a016 call 0xd99ac0 ; g(float)
00d9a01b fadd qword ptr [0x1470f20]   ; = 3.5
00d9a021 mov edi, dword ptr [esp + 0x14]
00d9a025 add esp, 4
00d9a028 test edi, edi
00d9a02a fstp dword ptr [esp + 0xc]
00d9a02e je 0xd9a052
00d9a030 fld dword ptr [esp + 0xc]
00d9a034 push ecx
00d9a035 fmul qword ptr [0x1470f28]   ; = 0.25
00d9a03b fstp dword ptr [esp + 0x10]
00d9a03f fld dword ptr [esp + 0x10]
00d9a043 fstp dword ptr [esp]
00d9a046 call 0xd99ac0 ; g(float)
00d9a04b fstp dword ptr [esp + 0x10]
00d9a04f add esp, 4
00d9a052 fld dword ptr [esi + edi*4]
00d9a055 pop edi
00d9a056 fadd st(0), st(0)
00d9a058 pop esi
00d9a059 fadd dword ptr [esp + 4]
00d9a05d fstp dword ptr [esp + 4]
00d9a061 fld dword ptr [esp + 4]
00d9a065 ret
