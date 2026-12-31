00401000 sub esp, 0x40
00401003 movaps xmm0, xmmword ptr [ecx]
00401006 shufps xmm0, xmm1, 0x44
0040100b addps xmm0, xmm1
00401010 shufps xmm0, xmm1, 0x4e
00401015 addps xmm0, xmm1
0040101a shufps xmm0, xmm1, 0x44
0040101f addps xmm0, xmm1
00401024 shufps xmm0, xmm1, 0x11
00401029 addps xmm0, xmm1
0040102d movaps xmmword ptr [edx], xmm0
00401030 add esp, 0x40
00401033 ret
