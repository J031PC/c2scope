00000000 mov eax, dword ptr [esp + 4]
00000004 movzx ecx, byte ptr [eax]
00000007 movss xmm0, dword ptr [__real@3c008081]
0000000f movss xmm1, dword ptr [__real@3f800000]
00000017 cvtsi2ss xmm2, ecx
0000001b mov ecx, dword ptr [esp + 8]
0000001f mulss xmm2, xmm0
00000023 subss xmm2, xmm1
00000027 movss dword ptr [ecx], xmm2
0000002b movzx edx, byte ptr [eax + 1]
0000002f cvtsi2ss xmm2, edx
00000033 mulss xmm2, xmm0
00000037 subss xmm2, xmm1
0000003b movss dword ptr [ecx + 4], xmm2
00000040 ret
