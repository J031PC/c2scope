00000000 mov ecx, dword ptr [esp + 4]
00000004 mov edx, dword ptr [esp + 8]
00000008 mov eax, dword ptr [edx + ecx]
0000000b add eax, dword ptr [edx + ecx + 4]
0000000f mov dword ptr [edx + ecx + 8], eax
00000013 ret
