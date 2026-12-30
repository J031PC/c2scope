// 19.38 x64 lift probes (docs/c2/lift2il64.md "cl 19.38 x64"). Built by make_fixture.py:
//   cl /O2 /GS- /Gy /D_INC_MALLOC  (see index for flags)
// /D_INC_MALLOC skips xmmintrin.h's malloc.h include when the staged toolchain has no Windows SDK headers;
// it changes no code for these functions.
#include <intrin.h>
#define API extern "C" __declspec(dllexport)
extern "C" int _fltused = 1;
extern "C" __declspec(noinline) int callee(int a, int b) { return a - b; }
API int add3(int a, int b, int c) { return a + b + c; }
API int branchy(int x, int y) { if (x < y) return x * 2; return y - x; }
API int clamp(int x, int lo, int hi) { if (x < lo) return lo; if (x > hi) return hi; return x; }
API int calls2(int a, int b) { int x = callee(a, b); int y = callee(b, a); return x * 3 + y; }
API int gcd(int a, int b) { while (b) { int t = a % b; a = b; b = t; } return a; }
API unsigned popcnt32(unsigned x) { return __popcnt(x); }
API int clz32(unsigned x) { unsigned long i; return _BitScanReverse(&i, x) ? (int)i : -1; }
API int bitscanf(unsigned x) { unsigned long i; return _BitScanForward(&i, x) ? (int)i : -1; }
API int rot3(int x, int n) { return _rotl(x, 3) + (int)((unsigned)x >> n); }
API int bittest(const unsigned* p, int i) { return ((*p >> i) & 1) + (int)((*p >> i) & 1u); }
API __int64 many(int a, int b, int c, int d, int e) { return (__int64)a * b + (__int64)c * d + e; }
struct Pair { int a; int b; };
API Pair mkpair(int a, int b) { Pair p = {a, b}; return p; }
API int usepair(int a, int b) { Pair p = mkpair(a, b); return p.a * 5 + p.b; }
API float fmix(float a, float b, float c) { return a * b + c; }
API double dmix(double a, double b, double c) { return a * b + c; }
API double fmin_(double a, double b) { return a < b ? a : b; }
API double fmax_(double a, double b) { return a > b ? a : b; }
API float fminf_(float a, float b) { return a < b ? a : b; }
API float fmaxf_(float a, float b) { return a > b ? a : b; }
API long long div64(long long a, long long b) { return a / b; }
API unsigned long long mod64(unsigned long long a, unsigned long long b) { return a % b; }
API __int64 mul64(__int64 a, __int64 b) { return a * b; }
API __int64 mulhi(__int64 a, __int64 b) { return __mulh(a, b); }
struct V { virtual int f(int); virtual int g(int); };
API int vcall(V* v, int x) { return v->f(x) + v->g(x + 1); }
API __m128 vadd(__m128 a, __m128 b) { return _mm_add_ps(a, b); }
API __m128 vaddssm(__m128 a, __m128 b) { return _mm_add_ss(a, b); }
