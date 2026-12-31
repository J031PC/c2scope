00000000 mov eax, dword ptr [esp + 4]
00000004 cmp eax, 0xc
00000007 push ebx
00000008 push ebp
00000009 mov ebp, dword ptr [esp + 0x10]
0000000d push esi
0000000e mov esi, dword ptr [esp + 0x18]
00000012 push edi
00000013 mov ecx, 0x28
00000018 mov edi, ebp
0000001a rep movsd dword ptr es:[edi], dword ptr [esi]
0000001c ja 0xcb
00000022 jmp dword ptr [eax*4 + $LN14]
00000029 mov eax, dword ptr [esp + 0x24]
0000002d push eax
0000002e call ?g@@YAHH@Z
00000033 mov ebx, eax
00000035 add esp, 4
00000038 add ebx, 1
0000003b jmp 0xcf
00000040 mov ecx, dword ptr [esp + 0x28]
00000044 push ecx
00000045 call ?g@@YAHH@Z
0000004a add esp, 4
0000004d lea ebx, [eax + eax*2]
00000050 jmp 0xcf
00000052 mov eax, dword ptr [esp + 0x28]
00000056 mov edx, dword ptr [esp + 0x24]
0000005a add edx, eax
0000005c push edx
0000005d call ?g@@YAHH@Z
00000062 mov ebx, eax
00000064 add esp, 4
00000067 mov dword ptr [ebp + 4], ebx
0000006a jmp 0xcf
0000006c mov ecx, dword ptr [esp + 0x24]
00000070 sub ecx, dword ptr [esp + 0x28]
00000074 push ecx
00000075 call ?g@@YAHH@Z
0000007a mov ebx, eax
0000007c add esp, 4
0000007f xor ebx, 5
00000082 jmp 0xcf
00000084 push 7
00000086 call ?g@@YAHH@Z
0000008b mov edx, dword ptr [esp + 0x2c]
0000008f add esp, 4
00000092 mov ebx, eax
00000094 mov dword ptr [ebp + 8], edx
00000097 jmp 0xcf
00000099 mov eax, dword ptr [esp + 0x24]
0000009d push eax
0000009e call ?g@@YAHH@Z
000000a3 mov ecx, dword ptr [esp + 0x2c]
000000a7 push ecx
000000a8 mov ebx, eax
000000aa call ?g@@YAHH@Z
000000af add esp, 8
000000b2 sub ebx, eax
000000b4 jmp 0xcf
000000b6 mov ebx, 4
000000bb jmp 0xcf
000000bd push 0xc
000000bf call ?g@@YAHH@Z
000000c4 add esp, 4
000000c7 mov ebx, eax
000000c9 jmp 0xcf
000000cb mov ebx, dword ptr [esp + 0x24]
000000cf mov esi, dword ptr [esp + 0x1c]
000000d3 lea edi, [ebp + 0xa0]
000000d9 mov ecx, 0x28
000000de push ebp
000000df rep movsd dword ptr es:[edi], dword ptr [esi]
000000e1 call ?h@@YAXPAUBig@@@Z
000000e6 add esp, 4
000000e9 pop edi
000000ea pop esi
000000eb pop ebp
000000ec mov eax, ebx
000000ee pop ebx
000000ef ret
