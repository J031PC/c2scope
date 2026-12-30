// 19.38 x64 /arch:AVX2 probe (make_fixture.py): cl /O2 /GS- /Gy /arch:AVX2 /D_INC_MALLOC
#include <immintrin.h>
#define API extern "C" __declspec(dllexport)
extern "C" int _fltused = 1;
API __m256 vadd8(__m256 a, __m256 b) { return _mm256_add_ps(a, b); }
API __m256 vmul8(__m256 a, __m256 b) { return _mm256_mul_ps(a, b); }
API __m256 vfma8(__m256 a, __m256 b, __m256 c) { return _mm256_fmadd_ps(a, b, c); }
API __m256 vbcast(const float* p, __m256 b) { return _mm256_add_ps(_mm256_broadcast_ss(p), b); }
API __m128 vadd4(__m128 a, __m128 b) { return _mm_add_ps(a, b); }
API __m128 vaddssm(__m128 a, __m128 b) { return _mm_add_ss(a, b); }
API void vstore(float* p, __m256 a) { _mm256_storeu_ps(p, a); }
