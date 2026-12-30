// tests/probes/regback.py: the same instructions from two sources; the two XMM locals a and b swap registers
// (xmm0/xmm1) because of how many references the branch has for each. Compile with /arch:SSE2 /O2.
#include <emmintrin.h>
extern int gx, gn;
void f(const float *p, const float *q, __m128 *r) {
    __m128 a = _mm_loadu_ps(p);
    __m128 b = _mm_loadu_ps(q);
#ifdef AGAIN
    if (gx) { int i, j; for (i = 0; i < gn; i++) for (j = 0; j < gn; j++) r[i*4+j+8] = a; }
#else
    if (gx) { int i, j; for (i = 0; i < gn; i++) for (j = 0; j < gn; j++) r[i*4+j+8] = b; }
#endif
    *r = _mm_sub_ps(_mm_div_ps(a, b), _mm_sub_ps(a, b));
}
