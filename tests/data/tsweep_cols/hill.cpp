void ext(int*);
int tf(int a, int b, int* p) { int x[{{4<|>12<|>8}}]; ext(x); int r = {{a * 3 + b<|>b + a * 3<|>b + a * 2}}; r += {{p[2]<|>p[1]}}; return {{x[0] + r<|>r + x[0]<|>r + x[1]}}; }
