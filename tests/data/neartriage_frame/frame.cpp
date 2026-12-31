// tests/probes/neartriage_frame.py: one side's frame has a /GS cookie, an EH frame, an aligned stack or one slot per
// temporary, and the other side's has not (docs/c2/neartriage.md "The frame first").
void ext(char*);
void exti(int*);
struct V { int a[4]; V(int); ~V(); };
void use(const V&);
// /GS against /GS-: the cookie
int gs(int k) { char b[16]; ext(b); return b[0] + k; }
// /EHsc against no /EH: the EH frame
int eh(int k) { V a(k); use(a); exti(&k); return k; }
// a 16-byte-aligned local against a plain one
struct __declspec(align(16)) A16 { float f[4]; };
struct P16 { float f[4]; };
void usea(void*);
int al_a(int k) { A16 a; a.f[0] = (float)k; usea(&a); return k; }
int al_p(int k) { P16 a; a.f[0] = (float)k; usea(&a); return k; }
// eight class temporaries in the function's own body (one slot each) against the same in an inline function (shared)
__forceinline void h1(int n) { use(V(n)); }
int sh_own(int k) { switch (k) { case 0: use(V(1)); break; case 1: use(V(2)); break; case 2: use(V(3)); break;
                                 case 3: use(V(4)); break; case 4: use(V(5)); break; case 5: use(V(6)); break;
                                 case 6: use(V(7)); break; case 7: use(V(8)); break; } return 0; }
int sh_inl(int k) { switch (k) { case 0: h1(1); break; case 1: h1(2); break; case 2: h1(3); break;
                                 case 3: h1(4); break; case 4: h1(5); break; case 5: h1(6); break;
                                 case 6: h1(7); break; case 7: h1(8); break; } return 0; }
// float arithmetic: x87 without /arch, SSE scalar with /arch:SSE /fp:fast
float fl(const float* a, const float* b, int n) { float s = 0; for (int i = 0; i < n; i++) s += a[i] * b[i] + a[i] - b[i] * 0.5f; return s * s; }
// under /arch:SSE /fp:fast: all float (SSE) against a double literal and sqrt() in the expression (x87)
extern "C" double sqrt(double);
#pragma intrinsic(sqrt)
void nrm_f(float* v, const float* a) { float d = a[0]*a[0] + a[1]*a[1] + a[2]*a[2] + a[3]*a[3]; v[0] = a[0] * d; v[1] = a[1] * d; v[2] = a[2] * d; v[3] = a[3] * d; }
void nrm_d(float* v, const float* a) { float d = a[0]*a[0] + a[1]*a[1] + a[2]*a[2] + a[3]*a[3]; d = (float)(1.0 / sqrt((double)d)); v[0] = a[0] * d; v[1] = a[1] * d; v[2] = a[2] * d; v[3] = a[3] * d; }
