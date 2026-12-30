// 19.38 x64 TLS probe: the no-CRT link has no TLS data directory; make_fixture.py adds one pointing at the
// .tls$ contribution merged into .rdata (as CRT's _tls_used would) so the lifter can name the thread variable.
#define API extern "C" __declspec(dllexport)
extern "C" int _fltused = 1;
extern "C" __declspec(thread) int tlsvar = 7;
extern "C" unsigned long _tls_index = 0;
API int tlsget(int x) { return tlsvar += x; }
API int tlsset(int x) { tlsvar = x; return tlsvar; }
