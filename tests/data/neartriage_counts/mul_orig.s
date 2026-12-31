00000000 mov eax, dword ptr [esp + 4]
00000004 movzx ecx, byte ptr [eax]
00000007 movss xmm0, dword ptr [__real@3b808081]
0000000f movss xmm1, dword ptr [__real@40000000]
00000017 movss xmm2, dword ptr [__real@3f800000]
0000001f cvtsi2ss xmm3, ecx
00000023 mov ecx, dword ptr [esp + 8]
00000027 mulss xmm3, xmm0
0000002b mulss xmm3, xmm1
0000002f subss xmm3, xmm2
00000033 movss dword ptr [ecx], xmm3
00000037 movzx edx, byte ptr [eax + 1]
0000003b cvtsi2ss xmm3, edx
0000003f mulss xmm3, xmm0
00000043 mulss xmm3, xmm1
00000047 subss xmm3, xmm2
0000004b movss dword ptr [ecx + 4], xmm3
00000050 ret
