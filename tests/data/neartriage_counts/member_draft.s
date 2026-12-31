00000000 push esi
00000001 mov esi, ecx
00000003 movzx eax, word ptr [esi + 0x2b4]
0000000a add eax, dword ptr [esi + 0x10]
0000000d mov ecx, dword ptr [esi + 0x40]
00000010 push eax
00000011 call 0x402000
00000016 mov edx, dword ptr [esi + 0x2b8]
0000001c mov dword ptr [esi + 0x44], edx
0000001f pop esi
00000020 ret
