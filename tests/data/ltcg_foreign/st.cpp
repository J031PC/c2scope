// tests/probes/ltcg_foreign.py: a source that is no part of the original image, with a static function
struct S { int a, b, c; };
int ext(int);
static void f(S* s) { for (int i = 0; i < s->a; i++) { s->b += ext(s->c + i); s->c ^= ext(i); } }
void caller1(S* s) { f(s); ext(1); }
void caller2(S* s) { ext(2); f(s); f(s + 1); }
