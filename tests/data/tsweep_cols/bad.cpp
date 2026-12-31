void ext(int*);
int tf(int a) { for (int i = 0; i < a; i++) ext(&a); return i + {{1<|>2}}; }
