// Regression data for class-5 (x87 GF) RegAssign picks (docs/c2/regalloc.md 6.3, tracer.md `scratch`):
// mixed float/double temporaries, x87 instructions and calls; the parameters occupy GF registers and make the
// conflict sets force first-fit skips over GF0..GF7.
float xg(float), xh(float);
double xgd(double), xhd(double);

float g_f(float a, float b, float c) {
    return xg(a) + xh(b) + xg(c);
}

double g_d(double a, double b, double c, double d, double e, double f, double g) {
    return (a + b) * (c - d) + (e * f) / g + (a - b) * (c + d) / (e - g);
}

float g_h(float x, float y, float z) {
    float u = x * y + z, v = x - y * z;
    return u * v + u / v;
}
