00401000 push esi
00401008 mov esi, ecx
00401010 mov eax, dword ptr [esi + 0x0]
00401018 cmp eax, 3
00401020 ja 0x4010c0
00401028 jmp dword ptr [eax*4 + 0x401250]
00401030 mov ecx, 0x10
00401038 add ecx, dword ptr [esi + 0x40]
00401040 jmp 0x4010c0
00401048 mov ecx, 0x20
00401050 add ecx, dword ptr [esi + 0x40]
00401058 add ecx, dword ptr [esi + 0x44]
00401060 jmp 0x4010c0
00401068 mov ecx, 0x30
00401070 add ecx, dword ptr [esi + 0x40]
00401078 add ecx, dword ptr [esi + 0x44]
00401080 add ecx, dword ptr [esi + 0x48]
00401088 jmp 0x4010c0
00401090 mov ecx, 0x40
00401098 add ecx, dword ptr [esi + 0x40]
004010a0 add ecx, dword ptr [esi + 0x44]
004010a8 add ecx, dword ptr [esi + 0x48]
004010b0 add ecx, dword ptr [esi + 0x4c]
004010b8 jmp 0x4010c0
004010c0 mov dword ptr [esi + 0x80], ecx
004010c8 mov eax, dword ptr [esi + 0x4]
004010d0 cmp eax, 3
004010d8 ja 0x401178
004010e0 jmp dword ptr [eax*4 + 0x401260]
004010e8 mov ecx, 0x30
004010f0 add ecx, dword ptr [esi + 0x40]
004010f8 add ecx, dword ptr [esi + 0x44]
00401100 add ecx, dword ptr [esi + 0x48]
00401108 jmp 0x401178
00401110 mov ecx, 0x10
00401118 add ecx, dword ptr [esi + 0x40]
00401120 jmp 0x401178
00401128 mov ecx, 0x40
00401130 add ecx, dword ptr [esi + 0x40]
00401138 add ecx, dword ptr [esi + 0x44]
00401140 add ecx, dword ptr [esi + 0x48]
00401148 add ecx, dword ptr [esi + 0x4c]
00401150 jmp 0x401178
00401158 mov ecx, 0x20
00401160 add ecx, dword ptr [esi + 0x40]
00401168 add ecx, dword ptr [esi + 0x44]
00401170 jmp 0x401178
00401178 mov dword ptr [esi + 0x84], ecx
00401180 mov eax, dword ptr [esi + 0x8]
00401188 cmp eax, 3
00401190 ja 0x401230
00401198 jmp dword ptr [eax*4 + 0x401270]
004011a0 mov ecx, 0x10
004011a8 add ecx, dword ptr [esi + 0x40]
004011b0 jmp 0x401230
004011b8 mov ecx, 0x20
004011c0 add ecx, dword ptr [esi + 0x40]
004011c8 add ecx, dword ptr [esi + 0x44]
004011d0 jmp 0x401230
004011d8 mov ecx, 0x30
004011e0 add ecx, dword ptr [esi + 0x40]
004011e8 add ecx, dword ptr [esi + 0x44]
004011f0 add ecx, dword ptr [esi + 0x48]
004011f8 jmp 0x401230
00401200 mov ecx, 0x40
00401208 add ecx, dword ptr [esi + 0x40]
00401210 add ecx, dword ptr [esi + 0x44]
00401218 add ecx, dword ptr [esi + 0x48]
00401220 add ecx, dword ptr [esi + 0x4c]
00401228 jmp 0x401230
00401230 mov dword ptr [esi + 0x88], ecx
00401238 pop esi
00401240 ret
#table 401250 401030 401048 401068 401090
#table 401260 401110 401158 4010e8 401128
#table 401270 4011a0 4011b8 4011d8 401200
