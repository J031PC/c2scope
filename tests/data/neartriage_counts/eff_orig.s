00401000 push ebx
00401001 mov ebx, dword ptr [ecx + 4]
00401004 mov edx, dword ptr [ebx + 0x50]
00401007 add edx, 1
0040100a mov dword ptr [ecx + 8], edx
0040100d pop ebx
0040100e ret
