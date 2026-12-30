extern "C" int use_buf(void* p, int n);

int giveback_fn(int a, int b, int c, int d, int e, int f, int g, int h) {
    int r = a + b;
    r = use_buf(&r, c + d + e + f + g + h);
    return r + a + b + c + d + e + f + g + h;
}
