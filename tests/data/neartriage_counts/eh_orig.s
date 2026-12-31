00000000 push -1
00000002 push  __ehhandler$?two@@YAXAAUV@@H@Z
00000007 mov eax, dword ptr fs:[0]
0000000d push eax
0000000e sub esp, 8
00000011 push esi
00000012 push edi
00000013 mov eax, dword ptr [___security_cookie]
00000018 xor eax, esp
0000001a push eax
0000001b lea eax, [esp + 0x14]
0000001f mov dword ptr fs:[0], eax
00000025 mov esi, dword ptr [esp + 0x28]
00000029 push esi
0000002a lea ecx, [esp + 0x10]
0000002e call ??0T@@QAE@H@Z
00000033 lea eax, [esi + 2]
00000036 push eax
00000037 lea ecx, [esp + 0x14]
0000003b mov dword ptr [esp + 0x20], 0
00000043 call ??0T@@QAE@H@Z
00000048 mov edi, dword ptr [esp + 0x24]
0000004c push eax
0000004d mov ecx, edi
0000004f mov byte ptr [esp + 0x20], 1
00000054 call ?push_back@V@@QAEXABUT@@@Z
00000059 lea ecx, [esp + 0x10]
0000005d mov byte ptr [esp + 0x1c], 0
00000062 call ??1T@@QAE@XZ
00000067 lea ecx, [esi + 1]
0000006a push ecx
0000006b lea ecx, [esp + 0x2c]
0000006f call ??0T@@QAE@H@Z
00000074 add esi, 3
00000077 push esi
00000078 lea ecx, [esp + 0x14]
0000007c mov byte ptr [esp + 0x20], 2
00000081 call ??0T@@QAE@H@Z
00000086 push eax
00000087 mov ecx, edi
00000089 mov byte ptr [esp + 0x20], 3
0000008e call ?push_back@V@@QAEXABUT@@@Z
00000093 lea ecx, [esp + 0x10]
00000097 mov byte ptr [esp + 0x1c], 2
0000009c call ??1T@@QAE@XZ
000000a1 mov edx, dword ptr [esp + 0xc]
000000a5 mov eax, dword ptr [esp + 0x28]
000000a9 add eax, edx
000000ab push eax
000000ac call ?sink@@YAXH@Z
000000b1 add esp, 4
000000b4 lea ecx, [esp + 0x28]
000000b8 mov byte ptr [esp + 0x1c], 0
000000bd call ??1T@@QAE@XZ
000000c2 lea ecx, [esp + 0xc]
000000c6 mov dword ptr [esp + 0x1c], 0xffffffff
000000ce call ??1T@@QAE@XZ
000000d3 mov ecx, dword ptr [esp + 0x14]
000000d7 mov dword ptr fs:[0], ecx
000000de pop ecx
000000df pop edi
000000e0 pop esi
000000e1 add esp, 0x14
000000e4 ret
