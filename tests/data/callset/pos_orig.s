00401000 push esi
00401001 mov esi, ecx
00401003 push 1
00401005 call 0x402000
0040100a add esp, 4
0040100d mov eax, dword ptr [esi + 4]
00401010 shl eax, 2
00401013 add eax, dword ptr [esi + 8]
00401016 push eax
00401017 mov ecx, esi
00401019 call 0x402100
0040101e test eax, eax
00401020 je 0x40102a
00401022 push 2
00401024 call 0x402000
00401029 add esp, 4
0040102c fld dword ptr [esi + 0x10]
0040102f fmul dword ptr [esi + 0x14]
00401032 fstp dword ptr [esp]
00401035 call 0x402200
0040103a push 3
0040103c call 0x402000
00401041 add esp, 4
00401044 pop esi
00401045 ret
