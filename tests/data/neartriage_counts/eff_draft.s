00000000 push ebx
00000001 mov eax, dword ptr [ecx + 4]
00000004 add eax, 0x48
00000007 mov edx, dword ptr [eax + 8]
0000000a add edx, 1
0000000d mov dword ptr [ecx + 8], edx
00000010 pop ebx
00000011 ret
