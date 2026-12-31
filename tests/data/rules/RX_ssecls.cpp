// docs/c2/x87.md 13: what the instructions say about the classes (cl 14.00 / 15.00, /arch:SSE /fp:fast).
// tests/probes/ssecls.py
#include <math.h>
struct F1 { float v; };
inline F1 Sqrt(F1 x) { F1 r; r.v = sqrtf(x.v); return r; }
float w1(const float* a) { F1 s; s.v = a[0] * a[0] + a[1] * a[1] + a[2] * a[2]; return 1.0f / Sqrt(s).v; }
float w1b(const float* a) { float s = a[0] * a[0] + a[1] * a[1] + a[2] * a[2]; return 1.0f / sqrtf(s); }
struct V3 { float x, y, z; V3() {} V3(float a, float b, float c) : x(a), y(b), z(c) {}
  V3(const V3& o) : x(o.x), y(o.y), z(o.z) {} };
struct P3 { float x, y, z; };
float takeV(V3 v); float takeP(P3 v);
float w2(const V3* p) { return takeV(*p); }
float w2b(const P3* p) { return takeP(*p); }
struct Q3 { float x, y, z; Q3() {} Q3(float a, float b, float c) : x(a), y(b), z(c) {} };
inline Q3 operator+(const Q3& a, const Q3& b) { return Q3(a.x + b.x, a.y + b.y, a.z + b.z); }
inline Q3 operator*(const Q3& a, float k) { return Q3(a.x * k, a.y * k, a.z * k); }
void w3(Q3* o, const Q3* a, const Q3* b, float k) { *o = (*a + *b) * k + *a; }
void w3b(Q3* o, const Q3* a, const Q3* b, float k) { o->x = (a->x + b->x) * k + a->x; o->y = (a->y + b->y) * k + a->y; o->z = (a->z + b->z) * k + a->z; }
float w1c(const float* a) { F1 s; s.v = a[0] * a[0] + a[1] * a[1] + a[2] * a[2]; F1 r = Sqrt(s); return 1.0f / r.v; }
struct F1c { float v; F1c() {} F1c(float x) : v(x) {} operator float() const { return v; } };
inline F1c SqrtC(F1c x) { return F1c(sqrtf(x.v)); }
inline F1c operator/(F1c a, F1c b) { return F1c(a.v / b.v); }
float w1d(const float* a, float* o) { F1c s(a[0] * a[0] + a[1] * a[1] + a[2] * a[2]); F1c inv = F1c(1.0f) / SqrtC(s); o[0] = a[0] * inv.v; o[1] = a[1] * inv.v; return inv.v; }
float w2c(const V3* p, float k) { V3 t(p->x * k, p->y * k, p->z * k); return takeV(t); }
float w2d(const V3* p, const V3* q) { V3 t(p->x + q->x, p->y, p->z); return takeV(t) + takeV(*q); }
// rule 4: a multiply by zero under /fp:fast
float g_zero = 0.0f;
static const float s_zero = 0.0f;
void zg(float* o, const float* a) { o[0] = a[0] + a[1] * g_zero; o[1] = a[1] + a[2] * g_zero; }
void zl(float* o, const float* a) { o[0] = a[0] + a[1] * 0.0f; o[1] = a[1] + a[2] * 0.0f; }
void zs(float* o, const float* a) { o[0] = a[0] + a[1] * s_zero; }
void zf(float* o, const float* a) { o[0] = a[0] + 0.0f; o[1] = a[1] * 1.0f; }
