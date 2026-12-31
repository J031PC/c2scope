00401000 mov eax, dword ptr [esp + 4]
00401004 mov ecx, dword ptr [esp + 8]
00401008 mov edx, dword ptr [eax + ecx]
0040100b add edx, dword ptr [eax + ecx + 4]
0040100f mov dword ptr [ecx + eax + 8], edx
00401013 mov eax, edx
00401015 ret
