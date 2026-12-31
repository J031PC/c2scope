extern float g(float);
float h(float* p, int n) { float s = p[0] * 2.0f; s = g(s) + 3.5f; if (n) s = g(s * 0.25f); return s + p[n] * 2.0f; }
