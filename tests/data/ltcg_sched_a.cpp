// c2ltcg.py sched (docs/c2/port-1929.md 5.4): the main module; ltcg_sched_b.cpp has far_add and fsum.  Linked with /LTCG and
// no export both callees get their own register conventions, so a call kills only what its callee really changes.
extern "C" int far_add(int* p, int n, int k);
extern "C" double fsum(double* a, double* b, int n);
static __declspec(noinline) int leaf(int a, int b, int c, int* p) { int s = 0; for (int i = 0; i < a; i++) s += p[i] * b + (c ^ i); return s; }
extern "C" int root1(int* p, int n) { int r = leaf(n, 3, p[1], p) + far_add(p, n, 7); p[2] = r; return r > 10 ? r - p[3] : r + p[4]; }
extern "C" double root2(double* a, double* b, int n) { double t = fsum(a, b, n); a[0] = t * b[1]; a[1] = t + b[2]; return t; }
