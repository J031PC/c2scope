00000000 push esi
00000001 mov esi, ecx
00000003 lea ecx, [esi + 8]
00000006 call ??0Entry@@QAE@XZ
0000000b mov eax, dword ptr [esi + 4]
0000000e push eax
0000000f mov ecx, esi
00000011 call ?DoInsertValue@@QAEXH@Z
00000016 lea ecx, [esi + 0x10]
00000019 call ??0Entry@@QAE@XZ
0000001e push 2
00000020 mov ecx, esi
00000022 call ?DoInsertValue@@QAEXH@Z
00000027 pop esi
00000028 ret
