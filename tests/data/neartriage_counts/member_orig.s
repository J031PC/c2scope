00401000 push esi
00401001 mov esi, ecx
00401003 movsx eax, word ptr [esi + 0x2bc]
0040100a add eax, dword ptr [esi + 0x10]
0040100d mov ecx, dword ptr [esi + 0x40]
00401010 push eax
00401011 call 0x402000
00401016 mov edx, dword ptr [esi + 0x2c0]
0040101c mov dword ptr [esi + 0x44], edx
0040101f pop esi
00401020 ret
