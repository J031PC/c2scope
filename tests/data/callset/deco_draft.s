00000000 push esi
00000001 push edi
00000002 call ?getLen@Vec@@QBEMXZ
00000007 pop edi
00000008 mov eax, 1
0000000d call @fastOne@8
00000012 mov eax, 2
00000017 call _Normalize3
0000001c pop esi
0000001d ret
