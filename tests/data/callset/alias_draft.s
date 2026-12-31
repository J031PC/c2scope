00000000 push esi
00000001 mov esi, ecx
00000003 sub esp, 0x10
00000006 lea ecx, [esp + 4]
0000000a call ??0Vector3@@QAE@ABU0@@Z
0000000f mov eax, dword ptr [esi + 4]
00000012 push eax
00000013 call ?one@@YAXH@Z
00000018 add esp, 4
0000001b lea ecx, [esp + 8]
0000001f call ??0Vector3@@QAE@ABU0@@Z
00000024 test eax, eax
00000026 je 0x3a
00000028 call ?three@@YAXXZ
0000002d push 1
0000002f call ?two@@YAXH@Z
00000034 add esp, 4
00000037 nop
00000038 nop
00000039 nop
0000003a mov ecx, esi
0000003c call ?uno@@YAXH@Z
00000041 mov ecx, dword ptr [esp + 0xc]
00000045 call @__security_check_cookie@4
0000004a add esp, 0x10
0000004d pop esi
0000004e ret
