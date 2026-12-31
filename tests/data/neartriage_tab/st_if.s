00000000 push esi
00000001 mov esi, dword ptr [esp + 0xc]
00000005 test esi, esi
00000007 je 0x19
00000009 cmp dword ptr [esp + 0x10], 0
0000000e je 0x19
00000010 mov eax, dword ptr [esp + 8]
00000014 mov byte ptr [eax], 1
00000017 jmp 0x20
00000019 mov eax, dword ptr [esp + 8]
0000001d mov byte ptr [eax], 0
00000020 mov ecx, dword ptr [esp + 0x18]
00000024 cmp dword ptr [esp + 0x14], ecx
00000028 setg dl
0000002b cmp esi, 3
0000002e mov byte ptr [eax + 1], dl
00000031 pop esi
00000032 jne 0x3d
00000034 test ecx, ecx
00000036 je 0x3d
00000038 mov byte ptr [eax + 2], 1
0000003c ret
0000003d mov byte ptr [eax + 2], 0
00000041 ret
