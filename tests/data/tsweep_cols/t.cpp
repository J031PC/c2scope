// tests/probes/pointers.py: tsweep's default table with --asm-vs (metric, ninstr, frame)
void ext(int*);
int tf(int a, int b, int* p) { int x[{{4<|>12}}]; ext(x); return b + a * 3 + x[0] + p[1]; }
