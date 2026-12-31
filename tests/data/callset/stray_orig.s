00d9a000 push esi
00d9a003 mov esi, ecx
00d9a006 add eax, dword ptr [esi + 0x0]
00d9a009 sub eax, dword ptr [esi + 0x4]
00d9a00c xor eax, dword ptr [esi + 0x8]
00d9a00f and eax, dword ptr [esi + 0xc]
00d9a012 or eax, dword ptr [esi + 0x10]
00d9a015 add eax, dword ptr [esi + 0x14]
00d9a018 push eax
00d9a01b call 0x402000
00d9a01e add esp, 4
00d9a021 sub eax, dword ptr [esi + 0xc]
00d9a024 xor eax, dword ptr [esi + 0x10]
00d9a027 and eax, dword ptr [esi + 0x14]
00d9a02a or eax, dword ptr [esi + 0x18]
00d9a02d add eax, dword ptr [esi + 0x1c]
00d9a030 sub eax, dword ptr [esi + 0x20]
00d9a033 push eax
00d9a036 call 0x402000
00d9a039 add esp, 4
00d9a03c xor eax, dword ptr [esi + 0x18]
00d9a03f and eax, dword ptr [esi + 0x1c]
00d9a042 or eax, dword ptr [esi + 0x20]
00d9a045 add eax, dword ptr [esi + 0x24]
00d9a048 sub eax, dword ptr [esi + 0x28]
00d9a04b xor eax, dword ptr [esi + 0x2c]
00d9a04e push eax
00d9a051 call 0xd99ac0
00d9a054 add esp, 4
00d9a057 and eax, dword ptr [esi + 0x24]
00d9a05a or eax, dword ptr [esi + 0x28]
00d9a05d add eax, dword ptr [esi + 0x2c]
00d9a060 sub eax, dword ptr [esi + 0x30]
00d9a063 xor eax, dword ptr [esi + 0x34]
00d9a066 and eax, dword ptr [esi + 0x38]
00d9a069 push eax
00d9a06c call 0x402000
00d9a06f add esp, 4
00d9a072 or eax, dword ptr [esi + 0x30]
00d9a075 add eax, dword ptr [esi + 0x34]
00d9a078 sub eax, dword ptr [esi + 0x38]
00d9a07b xor eax, dword ptr [esi + 0x3c]
00d9a07e and eax, dword ptr [esi + 0x40]
00d9a081 or eax, dword ptr [esi + 0x44]
00d9a084 push eax
00d9a087 call 0x402000
00d9a08a add esp, 4
00d9a08d pop esi
00d9a090 ret
