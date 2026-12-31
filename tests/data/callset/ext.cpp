extern "C" void* realloc(void*, unsigned);
int g(int*);
__declspec(noinline) int loc(int a) { return g(&a) + 1; }
int f(int k, void** p) {
    switch (k) { case 0: p[0] = realloc(p[0], 16); return loc(1); case 1: p[1] = realloc(p[1], 32); return loc(2);
                 case 2: p[2] = realloc(p[2], 48); return 3; }
    return loc(k);
}
