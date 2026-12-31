00000000 sub ebx, 0x64
00000004 sub ebx, 0x6c
00000008 mov eax, dword ptr [esi + 0x44]
0000000c xor edx, 0x80
00000010 push 0x50
00000014 push 0x5c
00000018 xor edx, 0x38
0000001c xor edx, 0x24
00000020 lea ecx, [esp + 0x24]
00000024 sub ebx, 0x1c
00000028 xor edx, 0x44
0000002c xor edx, 0xb8
00000030 call 0x500000
00000034 add eax, 0x94
00000038 sub ebx, 0xc4
0000003c mov eax, dword ptr [esi + 0x44]
00000040 mov eax, dword ptr [esi + 0x80]
00000044 sub ebx, 0x74
00000048 push 0xa8
0000004c push 0x38
00000050 mov eax, dword ptr [esi + 0x80]
00000054 mov eax, dword ptr [esi + 0x64]
00000058 push 0x9c
0000005c sub ebx, 0x4
00000060 mov dword ptr [edi + 0x74], eax
00000064 lea ecx, [esp + 0xbc]
00000068 call 0x500010
0000006c sub ebx, 0x10
00000070 mov eax, dword ptr [esi + 0x18]
00000074 lea ecx, [esp + 0x2c]
00000078 mov dword ptr [edi + 0xac], eax
0000007c sub ebx, 0x50
00000080 lea ecx, [esp + 0x9c]
00000084 add eax, 0x9c
00000088 mov eax, dword ptr [esi + 0x98]
0000008c mov dword ptr [edi + 0x2c], eax
00000090 push 0xa4
00000094 push 0xbc
00000098 sub ebx, 0x84
0000009c lea ecx, [esp + 0x8c]
000000a0 push 0x84
000000a4 call 0x500020
000000a8 add eax, 0x98
000000ac xor edx, 0x24
000000b0 lea ecx, [esp + 0x9c]
000000b4 push 0xa4
000000b8 xor edx, 0x14
000000bc xor edx, 0x4
000000c0 sub ebx, 0x7c
000000c4 lea ecx, [esp + 0x90]
000000c8 add eax, 0x34
000000cc mov dword ptr [edi + 0x7c], eax
000000d0 xor edx, 0x90
000000d4 push 0x68
000000d8 mov dword ptr [edi + 0x28], eax
000000dc add eax, 0xa4
000000e0 add eax, 0x88
000000e4 call 0x500030
000000e8 add eax, 0x50
000000ec mov eax, dword ptr [esi + 0xbc]
000000f0 push 0x7c
000000f4 add eax, 0x18
000000f8 mov eax, dword ptr [esi + 0x8]
000000fc push 0x90
00000100 lea ecx, [esp + 0xc4]
00000104 mov eax, dword ptr [esi + 0x3c]
00000108 xor edx, 0x8c
0000010c lea ecx, [esp + 0x48]
00000110 sub ebx, 0x30
00000114 sub ebx, 0x1c
00000118 lea ecx, [esp + 0x38]
0000011c mov eax, dword ptr [esi + 0xa8]
00000120 sub ebx, 0x44
00000124 sub ebx, 0x48
00000128 call 0x500040
0000012c add eax, 0x78
00000130 push 0x30
00000134 mov dword ptr [edi + 0x68], eax
00000138 mov dword ptr [edi + 0x5c], eax
0000013c push 0x84
00000140 sub ebx, 0x20
00000144 xor edx, 0x20
00000148 mov eax, dword ptr [esi + 0xc0]
0000014c push 0x44
00000150 mov eax, dword ptr [esi + 0xac]
00000154 mov dword ptr [edi + 0x38], eax
00000158 lea ecx, [esp + 0x3c]
0000015c lea ecx, [esp + 0x38]
00000160 add eax, 0x28
00000164 call 0x500000
00000168 xor edx, 0x34
0000016c xor edx, 0x5c
00000170 push 0x10
00000174 mov dword ptr [edi + 0x84], eax
00000178 add eax, 0x9c
0000017c add eax, 0x4c
00000180 push 0xb4
00000184 sub ebx, 0x38
00000188 lea ecx, [esp + 0x74]
0000018c mov eax, dword ptr [esi + 0x44]
00000190 add eax, 0x2c
00000194 mov eax, dword ptr [esi + 0x74]
00000198 sub ebx, 0x8c
0000019c lea ecx, [esp + 0x34]
000001a0 call 0x500010
000001a4 add eax, 0xb0
000001a8 xor edx, 0x5c
000001ac add eax, 0x90
000001b0 mov dword ptr [edi + 0xac], eax
000001b4 xor edx, 0x30
000001b8 push 0x4c
000001bc xor edx, 0x70
000001c0 xor edx, 0x98
000001c4 mov eax, dword ptr [esi + 0xbc]
000001c8 xor edx, 0x8c
000001cc xor edx, 0xc0
000001d0 xor edx, 0x30
000001d4 mov dword ptr [edi + 0x64], eax
000001d8 push 0x3c
000001dc call 0x500020
000001e0 xor edx, 0x44
000001e4 mov dword ptr [edi + 0x5c], eax
000001e8 sub ebx, 0xb4
000001ec sub ebx, 0xc0
000001f0 mov dword ptr [edi + 0x88], eax
000001f4 mov eax, dword ptr [esi + 0x78]
000001f8 sub ebx, 0x40
000001fc mov dword ptr [edi + 0x10], eax
00000200 add eax, 0x20
00000204 lea ecx, [esp + 0x7c]
00000208 sub ebx, 0x40
0000020c push 0x8c
00000210 call 0x500000
00000214 sub ebx, 0x94
00000218 sub ebx, 0x18
0000021c push 0xc4
00000220 lea ecx, [esp + 0xc]
00000224 mov eax, dword ptr [esi + 0x28]
00000228 mov dword ptr [edi + 0x98], eax
0000022c push 0xc4
00000230 mov dword ptr [edi + 0x60], eax
00000234 lea ecx, [esp + 0x8]
00000238 lea ecx, [esp + 0x80]
0000023c sub ebx, 0x34
00000240 mov dword ptr [edi + 0x6c], eax
00000244 xor edx, 0x8c
00000248 call 0x500010
0000024c lea ecx, [esp + 0x28]
00000250 push 0xa8
00000254 mov eax, dword ptr [esi + 0x14]
00000258 sub ebx, 0x8c
0000025c mov eax, dword ptr [esi + 0x60]
00000260 xor edx, 0x10
00000264 xor edx, 0x38
00000268 mov eax, dword ptr [esi + 0x18]
0000026c push 0x6c
00000270 mov eax, dword ptr [esi + 0x40]
00000274 mov eax, dword ptr [esi + 0x90]
00000278 push 0x10
0000027c sub ebx, 0x94
00000280 mov eax, dword ptr [esi + 0x3c]
00000284 call 0x500020
00000288 add eax, 0x60
0000028c push 0x24
00000290 add eax, 0xb8
00000294 mov eax, dword ptr [esi + 0x18]
00000298 add eax, 0x40
0000029c sub ebx, 0x84
000002a0 add eax, 0x68
000002a4 mov dword ptr [edi + 0x8], eax
000002a8 push 0x80
000002ac push 0x64
000002b0 push 0x94
000002b4 add eax, 0x68
000002b8 mov eax, dword ptr [esi + 0x80]
000002bc add eax, 0xc4
000002c0 mov eax, dword ptr [esi + 0xb4]
000002c4 call 0x500030
000002c8 push 0xa0
000002cc lea ecx, [esp + 0x48]
000002d0 add eax, 0x30
000002d4 sub ebx, 0xb0
000002d8 mov eax, dword ptr [esi + 0x58]
000002dc xor edx, 0x78
000002e0 xor edx, 0x18
000002e4 lea ecx, [esp + 0x90]
000002e8 xor edx, 0xb4
000002ec mov eax, dword ptr [esi + 0xbc]
000002f0 push 0x2c
000002f4 mov dword ptr [edi + 0x74], eax
000002f8 mov dword ptr [edi + 0x70], eax
000002fc add eax, 0x2c
00000300 add eax, 0x10
00000304 mov eax, dword ptr [esi + 0x24]
00000308 call 0x500040
0000030c xor edx, 0xc
00000310 push 0x7c
00000314 xor edx, 0x4
00000318 add eax, 0x78
0000031c sub ebx, 0x80
00000320 sub ebx, 0x48
00000324 mov dword ptr [edi + 0x2c], eax
00000328 mov eax, dword ptr [esi + 0x88]
0000032c push 0x54
00000330 mov eax, dword ptr [esi + 0x40]
00000334 mov dword ptr [edi + 0x60], eax
00000338 mov eax, dword ptr [esi + 0x6c]
0000033c call 0x500000
00000340 push 0x90
00000344 sub ebx, 0x78
00000348 push 0x84
0000034c sub ebx, 0x98
00000350 add eax, 0x30
00000354 sub ebx, 0x84
00000358 push 0xa4
0000035c xor edx, 0x30
00000360 mov eax, dword ptr [esi + 0x74]
00000364 lea ecx, [esp + 0x28]
00000368 mov eax, dword ptr [esi + 0x8c]
0000036c sub ebx, 0xb4
00000370 mov dword ptr [edi + 0xc], eax
00000374 call 0x500010
00000378 push 0x48
0000037c mov dword ptr [edi + 0x88], eax
00000380 mov dword ptr [edi + 0x5c], eax
00000384 add eax, 0x64
00000388 mov eax, dword ptr [esi + 0x60]
0000038c push 0x48
00000390 mov dword ptr [edi + 0x78], eax
00000394 mov dword ptr [edi + 0x9c], eax
00000398 add eax, 0x90
0000039c mov eax, dword ptr [esi + 0xac]
000003a0 xor edx, 0x28
000003a4 push 0x60
000003a8 add eax, 0x58
000003ac add eax, 0x10
000003b0 call 0x500020
000003b4 lea ecx, [esp + 0x4c]
000003b8 mov dword ptr [edi + 0xb0], eax
000003bc sub ebx, 0x30
000003c0 mov dword ptr [edi + 0x3c], eax
000003c4 mov dword ptr [edi + 0x28], eax
000003c8 sub ebx, 0x3c
000003cc mov dword ptr [edi + 0xbc], eax
000003d0 add eax, 0x24
000003d4 mov eax, dword ptr [esi + 0x8c]
000003d8 sub ebx, 0x38
000003dc mov dword ptr [edi + 0x4c], eax
000003e0 mov eax, dword ptr [esi + 0x70]
000003e4 add eax, 0xb0
000003e8 xor edx, 0x4
000003ec lea ecx, [esp + 0x28]
000003f0 call 0x500030
000003f4 mov eax, dword ptr [esi + 0xa0]
000003f8 mov dword ptr [edi + 0xc4], eax
000003fc mov dword ptr [edi + 0x88], eax
00000400 add eax, 0x48
00000404 mov dword ptr [edi + 0x44], eax
00000408 lea ecx, [esp + 0xbc]
0000040c mov eax, dword ptr [esi + 0xac]
00000410 push 0x50
00000414 push 0xb0
00000418 sub ebx, 0x68
0000041c push 0x20
00000420 lea ecx, [esp + 0x3c]
00000424 sub ebx, 0x54
00000428 lea ecx, [esp + 0x44]
0000042c lea ecx, [esp + 0xa4]
00000430 mov dword ptr [edi + 0x88], eax
00000434 call 0x500040
00000438 add eax, 0x4
0000043c xor edx, 0xc0
00000440 mov eax, dword ptr [esi + 0x2c]
00000444 add eax, 0x8
00000448 mov eax, dword ptr [esi + 0xb0]
0000044c add eax, 0xb4
00000450 lea ecx, [esp + 0x40]
00000454 mov eax, dword ptr [esi + 0x58]
00000458 push 0xb8
0000045c lea ecx, [esp + 0x48]
00000460 push 0x44
00000464 lea ecx, [esp + 0x3c]
00000468 call 0x500000
0000046c lea ecx, [esp + 0x7c]
00000470 push 0x4c
00000474 push 0x3c
00000478 push 0x4
0000047c push 0xac
00000480 mov dword ptr [edi + 0x44], eax
00000484 add eax, 0xa4
00000488 add eax, 0x4
0000048c lea ecx, [esp + 0x50]
00000490 sub ebx, 0x58
00000494 mov dword ptr [edi + 0x28], eax
00000498 mov dword ptr [edi + 0x9c], eax
0000049c lea ecx, [esp + 0x8]
000004a0 call 0x500010
000004a4 xor edx, 0x6c
000004a8 sub ebx, 0x50
000004ac lea ecx, [esp + 0x4c]
000004b0 add eax, 0xb8
000004b4 mov dword ptr [edi + 0x8c], eax
000004b8 mov dword ptr [edi + 0x48], eax
000004bc mov eax, dword ptr [esi + 0x8]
000004c0 add eax, 0x64
000004c4 sub ebx, 0xc0
000004c8 push 0x44
000004cc sub ebx, 0x84
000004d0 sub ebx, 0x54
000004d4 mov dword ptr [edi + 0xb0], eax
000004d8 mov dword ptr [edi + 0x68], eax
000004dc call 0x500020
000004e0 add eax, 0x20
000004e4 mov dword ptr [edi + 0x74], eax
000004e8 lea ecx, [esp + 0x40]
000004ec add eax, 0x80
000004f0 mov dword ptr [edi + 0x80], eax
000004f4 add eax, 0x7c
000004f8 lea ecx, [esp + 0x78]
000004fc lea ecx, [esp + 0x34]
00000500 lea ecx, [esp + 0xb4]
00000504 mov eax, dword ptr [esi + 0x54]
00000508 xor edx, 0xb0
0000050c sub ebx, 0x30
00000510 sub ebx, 0x40
00000514 add eax, 0x40
00000518 add eax, 0xc0
0000051c call 0x500030
00000520 mov dword ptr [edi + 0xc], eax
00000524 sub ebx, 0x88
00000528 mov eax, dword ptr [esi + 0x84]
0000052c add eax, 0x68
00000530 lea ecx, [esp + 0x88]
00000534 lea ecx, [esp + 0x98]
00000538 add eax, 0x9c
0000053c lea ecx, [esp + 0x1c]
00000540 lea ecx, [esp + 0x6c]
00000544 lea ecx, [esp + 0x48]
00000548 sub ebx, 0x1c
0000054c sub ebx, 0x54
00000550 lea ecx, [esp + 0x8]
00000554 xor edx, 0xa0
00000558 add eax, 0x14
0000055c add eax, 0x20
00000560 call 0x500040
00000564 ret
