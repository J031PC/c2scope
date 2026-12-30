#include <malloc.h>

extern "C" int use_buf(void* p, int n);

int rbp_frame_fn(int n, int k) {
    void* buf = _alloca(n * 4 + 16);
    int s = k;
    for (int i = 0; i < n; i++) s += use_buf(buf, i + s);
    return s;
}
