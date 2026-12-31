00401000 mov eax, dword ptr [esp + 4]
00401004 cmp eax, 0xc
00401007 push ebx
00401008 push ebp
00401009 mov ebp, dword ptr [esp + 0x10]
0040100d push esi
0040100e mov esi, dword ptr [esp + 0x18]
00401012 push edi
00401013 mov ecx, 0x28
00401018 mov edi, ebp
0040101a rep movsd dword ptr es:[edi], dword ptr [esi]
0040101c ja 0x4010cb
00401022 jmp dword ptr [eax*4 + 0x4010f0]
00401029 mov eax, dword ptr [esp + 0x24]
0040102d push eax
0040102e call 0x402ea4
00401033 mov ebx, eax
00401035 add esp, 4
00401038 add ebx, 1
0040103b jmp 0x4010cf
00401040 mov ecx, dword ptr [esp + 0x28]
00401044 push ecx
00401045 call 0x402ea4
0040104a add esp, 4
0040104d lea ebx, [eax + eax*2]
00401050 jmp 0x4010cf
00401052 mov eax, dword ptr [esp + 0x28]
00401056 mov edx, dword ptr [esp + 0x24]
0040105a add edx, eax
0040105c push edx
0040105d call 0x402ea4
00401062 mov ebx, eax
00401064 add esp, 4
00401067 mov dword ptr [ebp + 4], ebx
0040106a jmp 0x4010cf
0040106c mov ecx, dword ptr [esp + 0x24]
00401070 sub ecx, dword ptr [esp + 0x28]
00401074 push ecx
00401075 call 0x402ea4
0040107a mov ebx, eax
0040107c add esp, 4
0040107f xor ebx, 5
00401082 jmp 0x4010cf
00401084 push 7
00401086 call 0x402ea4
0040108b mov edx, dword ptr [esp + 0x2c]
0040108f add esp, 4
00401092 mov ebx, eax
00401094 mov dword ptr [ebp + 8], edx
00401097 jmp 0x4010cf
00401099 mov eax, dword ptr [esp + 0x24]
0040109d push eax
0040109e call 0x402ea4
004010a3 mov ecx, dword ptr [esp + 0x2c]
004010a7 push ecx
004010a8 mov ebx, eax
004010aa call 0x402ea4
004010af add esp, 8
004010b2 sub ebx, eax
004010b4 jmp 0x4010cf
004010b6 mov ebx, 4
004010bb jmp 0x4010cf
004010bd push 0xc
004010bf call 0x402ea4
004010c4 add esp, 4
004010c7 mov ebx, eax
004010c9 jmp 0x4010cf
004010cb mov ebx, dword ptr [esp + 0x24]
004010cf mov esi, dword ptr [esp + 0x1c]
004010d3 lea edi, [ebp + 0xa0]
004010d9 mov ecx, 0x28
004010de push ebp
004010df rep movsd dword ptr es:[edi], dword ptr [esi]
004010e1 call 0x4022b4
004010e6 add esp, 4
004010e9 pop edi
004010ea pop esi
004010eb pop ebp
004010ec mov eax, ebx
004010ee pop ebx
004010ef ret 
004010f0 sub dword ptr [eax], edx
004010f2 inc eax
004010f3 add byte ptr [eax + 0x10], al
004010f6 inc eax
004010f7 add byte ptr [edx + 0x10], dl
004010fa inc eax
004010fb add byte ptr [eax + edx + 0x40], ch
004010ff add byte ptr [eax + edx + 0x10990040], al
00401106 inc eax
00401107 add bl, cl
00401109 adc byte ptr [eax], al
0040110c retf 
0040110d adc byte ptr [eax], al
00401110 retf 
00401111 adc byte ptr [eax], al
00401114 mov dh, 0x10
00401116 inc eax
00401117 add bl, cl
00401119 adc byte ptr [eax], al
0040111c retf 
0040111d adc byte ptr [eax], al
00401120 .byte 0xbd
00401121 adc byte ptr [eax], al
