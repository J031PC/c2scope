00401000 sub ebx, 0x64
00401004 sub ebx, 0x6c
00401008 mov eax, dword ptr [esi + 0x44]
0040100c xor edx, 0x80
00401010 push 0x50
00401014 push 0x5c
00401018 xor edx, 0x38
0040101c xor edx, 0x24
00401020 lea ecx, [esp + 0x24]
00401024 sub ebx, 0x1c
00401028 xor edx, 0x44
0040102c xor edx, 0xb8
00401030 call 0x500000
00401034 add eax, 0x94
00401038 sub ebx, 0xc4
0040103c mov eax, dword ptr [esi + 0x44]
00401040 mov eax, dword ptr [esi + 0x80]
00401044 sub ebx, 0x74
00401048 push 0xa8
0040104c push 0x38
00401050 mov eax, dword ptr [esi + 0x80]
00401054 mov eax, dword ptr [esi + 0x64]
00401058 push 0x9c
0040105c sub ebx, 0x4
00401060 mov dword ptr [edi + 0x74], eax
00401064 lea ecx, [esp + 0xbc]
00401068 call 0x500010
0040106c sub ebx, 0x10
00401070 mov eax, dword ptr [esi + 0x18]
00401074 lea ecx, [esp + 0x2c]
00401078 mov dword ptr [edi + 0xac], eax
0040107c sub ebx, 0x50
00401080 lea ecx, [esp + 0x9c]
00401084 add eax, 0x9c
00401088 mov eax, dword ptr [esi + 0x98]
0040108c mov dword ptr [edi + 0x2c], eax
00401090 push 0xa4
00401094 push 0xbc
00401098 sub ebx, 0x84
0040109c lea ecx, [esp + 0x8c]
004010a0 push 0x84
004010a4 call 0x500020
004010a8 add eax, 0x98
004010ac xor edx, 0x24
004010b0 lea ecx, [esp + 0x9c]
004010b4 push 0xa4
004010b8 xor edx, 0x14
004010bc xor edx, 0x4
004010c0 sub ebx, 0x7c
004010c4 lea ecx, [esp + 0x90]
004010c8 add eax, 0x34
004010cc mov dword ptr [edi + 0x7c], eax
004010d0 xor edx, 0x90
004010d4 push 0x68
004010d8 mov dword ptr [edi + 0x28], eax
004010dc add eax, 0xa4
004010e0 add eax, 0x88
004010e4 call 0x500030
004010e8 add eax, 0x50
004010ec mov eax, dword ptr [esi + 0xbc]
004010f0 push 0x7c
004010f4 add eax, 0x18
004010f8 mov eax, dword ptr [esi + 0x8]
004010fc push 0x90
00401100 lea ecx, [esp + 0xc4]
00401104 mov eax, dword ptr [esi + 0x3c]
00401108 xor edx, 0x8c
0040110c lea ecx, [esp + 0x48]
00401110 sub ebx, 0x30
00401114 sub ebx, 0x1c
00401118 lea ecx, [esp + 0x38]
0040111c mov eax, dword ptr [esi + 0xa8]
00401120 sub ebx, 0x44
00401124 sub ebx, 0x48
00401128 call 0x500040
0040112c xor edx, 0x44
00401130 mov dword ptr [edi + 0x5c], eax
00401134 sub ebx, 0xb4
00401138 sub ebx, 0xc0
0040113c mov dword ptr [edi + 0x88], eax
00401140 mov eax, dword ptr [esi + 0x78]
00401144 sub ebx, 0x40
00401148 mov dword ptr [edi + 0x10], eax
0040114c add eax, 0x20
00401150 lea ecx, [esp + 0x7c]
00401154 sub ebx, 0x40
00401158 push 0x8c
0040115c call 0x500000
00401160 sub ebx, 0x94
00401164 sub ebx, 0x18
00401168 push 0xc4
0040116c lea ecx, [esp + 0xc]
00401170 mov eax, dword ptr [esi + 0x28]
00401174 mov dword ptr [edi + 0x98], eax
00401178 push 0xc4
0040117c mov dword ptr [edi + 0x60], eax
00401180 lea ecx, [esp + 0x8]
00401184 lea ecx, [esp + 0x80]
00401188 sub ebx, 0x34
0040118c mov dword ptr [edi + 0x6c], eax
00401190 xor edx, 0x8c
00401194 call 0x500010
00401198 lea ecx, [esp + 0x28]
0040119c push 0xa8
004011a0 mov eax, dword ptr [esi + 0x14]
004011a4 sub ebx, 0x8c
004011a8 mov eax, dword ptr [esi + 0x60]
004011ac xor edx, 0x10
004011b0 xor edx, 0x38
004011b4 mov eax, dword ptr [esi + 0x18]
004011b8 push 0x6c
004011bc mov eax, dword ptr [esi + 0x40]
004011c0 mov eax, dword ptr [esi + 0x90]
004011c4 push 0x10
004011c8 sub ebx, 0x94
004011cc mov eax, dword ptr [esi + 0x3c]
004011d0 call 0x500020
004011d4 add eax, 0x60
004011d8 push 0x24
004011dc add eax, 0xb8
004011e0 mov eax, dword ptr [esi + 0x18]
004011e4 add eax, 0x40
004011e8 sub ebx, 0x84
004011ec add eax, 0x68
004011f0 mov dword ptr [edi + 0x8], eax
004011f4 push 0x80
004011f8 push 0x64
004011fc push 0x94
00401200 add eax, 0x68
00401204 mov eax, dword ptr [esi + 0x80]
00401208 add eax, 0xc4
0040120c mov eax, dword ptr [esi + 0xb4]
00401210 call 0x500030
00401214 push 0xa0
00401218 lea ecx, [esp + 0x48]
0040121c add eax, 0x30
00401220 sub ebx, 0xb0
00401224 mov eax, dword ptr [esi + 0x58]
00401228 xor edx, 0x78
0040122c xor edx, 0x18
00401230 lea ecx, [esp + 0x90]
00401234 xor edx, 0xb4
00401238 mov eax, dword ptr [esi + 0xbc]
0040123c push 0x2c
00401240 mov dword ptr [edi + 0x74], eax
00401244 mov dword ptr [edi + 0x70], eax
00401248 add eax, 0x2c
0040124c add eax, 0x10
00401250 mov eax, dword ptr [esi + 0x24]
00401254 call 0x500040
00401258 xor edx, 0xc
0040125c push 0x7c
00401260 xor edx, 0x4
00401264 add eax, 0x78
00401268 sub ebx, 0x80
0040126c sub ebx, 0x48
00401270 mov dword ptr [edi + 0x2c], eax
00401274 mov eax, dword ptr [esi + 0x88]
00401278 push 0x54
0040127c mov eax, dword ptr [esi + 0x40]
00401280 mov dword ptr [edi + 0x60], eax
00401284 mov eax, dword ptr [esi + 0x6c]
00401288 call 0x500000
0040128c push 0x90
00401290 sub ebx, 0x78
00401294 push 0x84
00401298 sub ebx, 0x98
0040129c add eax, 0x30
004012a0 sub ebx, 0x84
004012a4 push 0xa4
004012a8 xor edx, 0x30
004012ac mov eax, dword ptr [esi + 0x74]
004012b0 lea ecx, [esp + 0x28]
004012b4 mov eax, dword ptr [esi + 0x8c]
004012b8 sub ebx, 0xb4
004012bc mov dword ptr [edi + 0xc], eax
004012c0 call 0x500010
004012c4 push 0x48
004012c8 mov dword ptr [edi + 0x88], eax
004012cc mov dword ptr [edi + 0x5c], eax
004012d0 add eax, 0x64
004012d4 mov eax, dword ptr [esi + 0x60]
004012d8 push 0x48
004012dc mov dword ptr [edi + 0x78], eax
004012e0 mov dword ptr [edi + 0x9c], eax
004012e4 add eax, 0x90
004012e8 mov eax, dword ptr [esi + 0xac]
004012ec xor edx, 0x28
004012f0 push 0x60
004012f4 add eax, 0x58
004012f8 add eax, 0x10
004012fc call 0x500020
00401300 lea ecx, [esp + 0x4c]
00401304 mov dword ptr [edi + 0xb0], eax
00401308 sub ebx, 0x30
0040130c mov dword ptr [edi + 0x3c], eax
00401310 mov dword ptr [edi + 0x28], eax
00401314 sub ebx, 0x3c
00401318 mov dword ptr [edi + 0xbc], eax
0040131c add eax, 0x24
00401320 mov eax, dword ptr [esi + 0x8c]
00401324 sub ebx, 0x38
00401328 mov dword ptr [edi + 0x4c], eax
0040132c mov eax, dword ptr [esi + 0x70]
00401330 add eax, 0xb0
00401334 xor edx, 0x4
00401338 lea ecx, [esp + 0x28]
0040133c call 0x500030
00401340 mov eax, dword ptr [esi + 0xa0]
00401344 mov dword ptr [edi + 0xc4], eax
00401348 mov dword ptr [edi + 0x88], eax
0040134c add eax, 0x48
00401350 mov dword ptr [edi + 0x44], eax
00401354 lea ecx, [esp + 0xbc]
00401358 mov eax, dword ptr [esi + 0xac]
0040135c push 0x50
00401360 push 0xb0
00401364 sub ebx, 0x68
00401368 push 0x20
0040136c lea ecx, [esp + 0x3c]
00401370 sub ebx, 0x54
00401374 lea ecx, [esp + 0x44]
00401378 lea ecx, [esp + 0xa4]
0040137c mov dword ptr [edi + 0x88], eax
00401380 call 0x500040
00401384 add eax, 0x4
00401388 xor edx, 0xc0
0040138c mov eax, dword ptr [esi + 0x2c]
00401390 add eax, 0x8
00401394 mov eax, dword ptr [esi + 0xb0]
00401398 add eax, 0xb4
0040139c lea ecx, [esp + 0x40]
004013a0 mov eax, dword ptr [esi + 0x58]
004013a4 push 0xb8
004013a8 lea ecx, [esp + 0x48]
004013ac push 0x44
004013b0 lea ecx, [esp + 0x3c]
004013b4 call 0x500000
004013b8 add eax, 0x78
004013bc push 0x30
004013c0 mov dword ptr [edi + 0x68], eax
004013c4 mov dword ptr [edi + 0x5c], eax
004013c8 push 0x84
004013cc sub ebx, 0x20
004013d0 xor edx, 0x20
004013d4 mov eax, dword ptr [esi + 0xc0]
004013d8 push 0x44
004013dc mov eax, dword ptr [esi + 0xac]
004013e0 mov dword ptr [edi + 0x38], eax
004013e4 lea ecx, [esp + 0x3c]
004013e8 lea ecx, [esp + 0x38]
004013ec add eax, 0x28
004013f0 call 0x500000
004013f4 xor edx, 0x34
004013f8 xor edx, 0x5c
004013fc push 0x10
00401400 mov dword ptr [edi + 0x84], eax
00401404 add eax, 0x9c
00401408 add eax, 0x4c
0040140c push 0xb4
00401410 sub ebx, 0x38
00401414 lea ecx, [esp + 0x74]
00401418 mov eax, dword ptr [esi + 0x44]
0040141c add eax, 0x2c
00401420 mov eax, dword ptr [esi + 0x74]
00401424 sub ebx, 0x8c
00401428 lea ecx, [esp + 0x34]
0040142c call 0x500010
00401430 add eax, 0xb0
00401434 xor edx, 0x5c
00401438 add eax, 0x90
0040143c mov dword ptr [edi + 0xac], eax
00401440 xor edx, 0x30
00401444 push 0x4c
00401448 xor edx, 0x70
0040144c xor edx, 0x98
00401450 mov eax, dword ptr [esi + 0xbc]
00401454 xor edx, 0x8c
00401458 xor edx, 0xc0
0040145c xor edx, 0x30
00401460 mov dword ptr [edi + 0x64], eax
00401464 push 0x3c
00401468 call 0x500020
0040146c lea ecx, [esp + 0x7c]
00401470 push 0x4c
00401474 push 0x3c
00401478 push 0x4
0040147c push 0xac
00401480 mov dword ptr [edi + 0x44], eax
00401484 add eax, 0xa4
00401488 add eax, 0x4
0040148c lea ecx, [esp + 0x50]
00401490 sub ebx, 0x58
00401494 mov dword ptr [edi + 0x28], eax
00401498 mov dword ptr [edi + 0x9c], eax
0040149c lea ecx, [esp + 0x8]
004014a0 call 0x500010
004014a4 xor edx, 0x6c
004014a8 sub ebx, 0x50
004014ac lea ecx, [esp + 0x4c]
004014b0 add eax, 0xb8
004014b4 mov dword ptr [edi + 0x8c], eax
004014b8 mov dword ptr [edi + 0x48], eax
004014bc mov eax, dword ptr [esi + 0x8]
004014c0 add eax, 0x64
004014c4 sub ebx, 0xc0
004014c8 push 0x44
004014cc sub ebx, 0x84
004014d0 sub ebx, 0x54
004014d4 mov dword ptr [edi + 0xb0], eax
004014d8 mov dword ptr [edi + 0x68], eax
004014dc call 0x500020
004014e0 add eax, 0x20
004014e4 mov dword ptr [edi + 0x74], eax
004014e8 lea ecx, [esp + 0x40]
004014ec add eax, 0x80
004014f0 mov dword ptr [edi + 0x80], eax
004014f4 add eax, 0x7c
004014f8 lea ecx, [esp + 0x78]
004014fc lea ecx, [esp + 0x34]
00401500 lea ecx, [esp + 0xb4]
00401504 mov eax, dword ptr [esi + 0x54]
00401508 xor edx, 0xb0
0040150c sub ebx, 0x30
00401510 sub ebx, 0x40
00401514 add eax, 0x40
00401518 add eax, 0xc0
0040151c call 0x500030
00401520 mov dword ptr [edi + 0xc], eax
00401524 sub ebx, 0x88
00401528 mov eax, dword ptr [esi + 0x84]
0040152c add eax, 0x68
00401530 lea ecx, [esp + 0x88]
00401534 lea ecx, [esp + 0x98]
00401538 add eax, 0x9c
0040153c lea ecx, [esp + 0x1c]
00401540 lea ecx, [esp + 0x6c]
00401544 lea ecx, [esp + 0x48]
00401548 sub ebx, 0x1c
0040154c sub ebx, 0x54
00401550 lea ecx, [esp + 0x8]
00401554 xor edx, 0xa0
00401558 add eax, 0x14
0040155c add eax, 0x20
00401560 call 0x500040
00401564 ret
