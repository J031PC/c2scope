#include <xmmintrin.h>
extern void sink(const float*);
extern float src(int);
inline __m128 splat(const float& f) { return _mm_shuffle_ps(_mm_load_ss(&f), _mm_load_ss(&f), 0); }
inline __m128 splat2(float f) { return _mm_set_ps1(f); }
inline __m128 ld(float f) { return _mm_load_ps(&f); }
void t1(float* o, int n) { __m128 a = splat(src(n) * 2.0f); _mm_storeu_ps(o, a); sink(o); __m128 b = splat(src(n + 1) + 1.0f); _mm_storeu_ps(o + 4, b); }
void t2(float* o, int n) { __m128 a = splat2(src(n) * 2.0f); _mm_storeu_ps(o, a); sink(o); __m128 b = ld(src(n + 1) + 1.0f); _mm_storeu_ps(o + 4, b); }
