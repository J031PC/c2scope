/* Instructions cl 17.00 has no scheduler rows for (AVX-512, masks, FMA): c2sched_x64.py uses 19.29's own rows
 * (exported as `oprows`). Build: cl 19.29 /O2 /arch:AVX512. */
#include <immintrin.h>

void nw_mask(float *d, const float *a, const float *b, int n)
{
    int i;
    for (i = 0; i + 16 <= n; i += 16) {
        __m512 x = _mm512_loadu_ps(a + i), y = _mm512_loadu_ps(b + i);
        __mmask16 k = _mm512_cmp_ps_mask(x, y, _CMP_LT_OS);
        __m512 s = _mm512_mask_add_ps(x, k, x, y);
        _mm512_storeu_ps(d + i, _mm512_fmadd_ps(s, y, x));
    }
}

long long nw_int(const long long *p, const long long *q)
{
    __m512i x = _mm512_loadu_si512(p), y = _mm512_loadu_si512(q);
    __m512i m = _mm512_mullo_epi64(x, y);
    __mmask8 k = _mm512_cmpgt_epi64_mask(m, x);
    long long t[8];
    _mm512_storeu_si512(t, _mm512_mask_sub_epi64(m, k, m, y));
    return t[0] + t[3] * p[1] + t[7];
}
