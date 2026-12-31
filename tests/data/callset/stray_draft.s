00000000 push esi
00000003 mov esi, ecx
00000006 add eax, dword ptr [esi + 0x0]
00000009 sub eax, dword ptr [esi + 0x4]
0000000c xor eax, dword ptr [esi + 0x8]
0000000f and eax, dword ptr [esi + 0xc]
00000012 or eax, dword ptr [esi + 0x10]
00000015 add eax, dword ptr [esi + 0x14]
00000018 push eax
0000001b call ?Mul@Quat@@QBE?AV1@ABV1@@Z
0000001e add esp, 4
00000021 sub eax, dword ptr [esi + 0xc]
00000024 xor eax, dword ptr [esi + 0x10]
00000027 and eax, dword ptr [esi + 0x14]
0000002a or eax, dword ptr [esi + 0x18]
0000002d add eax, dword ptr [esi + 0x1c]
00000030 sub eax, dword ptr [esi + 0x20]
00000033 push eax
00000036 call ?Mul@Quat@@QBE?AV1@ABV1@@Z
00000039 add esp, 4
0000003c xor eax, dword ptr [esi + 0x18]
0000003f and eax, dword ptr [esi + 0x1c]
00000042 or eax, dword ptr [esi + 0x20]
00000045 add eax, dword ptr [esi + 0x24]
00000048 sub eax, dword ptr [esi + 0x28]
0000004b xor eax, dword ptr [esi + 0x2c]
0000004e push eax
00000051 call ?Mul@Quat@@QBE?AV1@ABV1@@Z
00000054 add esp, 4
00000057 mov ecx, dword ptr [esi + 0x100]
0000005a mov ecx, dword ptr [esi + 0x104]
0000005d mov ecx, dword ptr [esi + 0x108]
00000060 mov ecx, dword ptr [esi + 0x10c]
00000063 mov ecx, dword ptr [esi + 0x110]
00000066 push ecx
00000069 call ?ComputeBodyDistance@Phys@@QAEMPAVBody@@@Z
0000006c add esp, 4
0000006f and eax, dword ptr [esi + 0x24]
00000072 or eax, dword ptr [esi + 0x28]
00000075 add eax, dword ptr [esi + 0x2c]
00000078 sub eax, dword ptr [esi + 0x30]
0000007b xor eax, dword ptr [esi + 0x34]
0000007e and eax, dword ptr [esi + 0x38]
00000081 push eax
00000084 call ?Mul@Quat@@QBE?AV1@ABV1@@Z
00000087 add esp, 4
0000008a or eax, dword ptr [esi + 0x30]
0000008d add eax, dword ptr [esi + 0x34]
00000090 sub eax, dword ptr [esi + 0x38]
00000093 xor eax, dword ptr [esi + 0x3c]
00000096 and eax, dword ptr [esi + 0x40]
00000099 or eax, dword ptr [esi + 0x44]
0000009c push eax
0000009f call ?Mul@Quat@@QBE?AV1@ABV1@@Z
000000a2 add esp, 4
000000a5 pop esi
000000a8 ret
