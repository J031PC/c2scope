void ext(int*);
int tf(int a) { for (int i = 0; i < a; i++) ext(&a); return undeclared + {{1<|>2}}; }
