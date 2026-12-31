float one(unsigned x) { return x * (1 / 255.f) * 2.0f - 1; }
float steps(unsigned x) { float t = x * (1 / 255.f); t = t * 2.0f; return t - 1; }
float onef(float x) { return x * (1 / 255.f) * 2.0f - 1; }
float stepsf(float x) { float t = x * (1 / 255.f); t = t * 2.0f; return t - 1; }
void store(unsigned char* p, float* o) { o[0] = p[0] * (1 / 255.f) * 2.0f - 1; o[1] = p[1] * (1 / 255.f) * 2.0f - 1; }
void stores(unsigned char* p, float* o) { float a = p[0] * (1 / 255.f); a = a * 2.0f; o[0] = a - 1; float b = p[1] * (1 / 255.f); b = b * 2.0f; o[1] = b - 1; }
