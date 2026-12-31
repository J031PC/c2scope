00000000 push esi
00000001 mov esi, dword ptr [esp + 0xc]
00000005 test esi, esi
00000007 je 0x17
00000009 cmp dword ptr [esp + 0x10], 0
0000000e je 0x17
00000010 mov ecx, 1
00000015 jmp 0x19
00000017 xor ecx, ecx
00000019 mov eax, dword ptr [esp + 8]
0000001d mov byte ptr [eax], cl
0000001f mov ecx, dword ptr [esp + 0x18]
00000023 cmp dword ptr [esp + 0x14], ecx
00000027 setg dl
0000002a cmp esi, 3
0000002d mov byte ptr [eax + 1], dl
00000030 pop esi
00000031 jne 0x40
00000033 test ecx, ecx
00000035 je 0x40
00000037 mov ecx, 1
0000003c mov byte ptr [eax + 2], cl
0000003f ret
00000040 xor ecx, ecx
00000042 mov byte ptr [eax + 2], cl
00000045 ret
