int twice(int k);
int user(int k) { return twice(k); }
__declspec(noinline) int twice(int k) { return k * 2 + '}'; /* } */ }
