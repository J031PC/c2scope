// 19.38 x64 /GS probe: gs_sec.asm is the MSVC 8-instruction __security_check_cookie shape (see make_fixture.py).
extern "C" int _fltused = 1;
extern "C" unsigned __int64 __security_cookie = 0x1234567887654321ull;
extern "C" __declspec(noreturn) void __report_gsfailure(unsigned __int64) { for (;;) {} }
extern "C" __declspec(noinline) void __GSHandlerCheck(void* a, void* b, void* c, void* d) {}
extern "C" __declspec(dllexport) int gsum(const char* p, int n) {
  char buf[64];
  for (int i = 0; i < n && i < 64; i++) buf[i] = p[i] + 1;
  int s = 0;
  for (int i = 0; i < n && i < 64; i++) s += buf[i];
  return s;
}
