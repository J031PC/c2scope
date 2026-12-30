int ext(int);
int f(int *p, int n, int k) { int x = p[0] * k; int s = 0; for (int i = 0; i < n; i++) { s += ext(p[i] + x); x ^= s; } return s + x + k; }
double g(double *a, int n) { double x = a[0] * 2.0; double s = 0; for (int i = 0; i < n; i++) s += a[i] * x; return s + x; }
