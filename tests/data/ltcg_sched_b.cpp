extern "C" __declspec(noinline) int far_add(int* p, int n, int k) { int s = k; for (int i = 0; i < n; i++) { s += p[i]; if (p[i] == k) s ^= p[i + 1]; } return s; }
extern "C" __declspec(noinline) double fsum(double* a, double* b, int n) { double s = 0; for (int i = 0; i < n; i++) s += a[i] * b[i] - a[i] / 3.0; return s; }
