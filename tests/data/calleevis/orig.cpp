// tools/calleevis.py: base.cpp with a body for S::get (the "original").
struct G { int a, b; };
extern G g;
struct S { int v; int get(int k); int peek() const; };
int ext(int);
inline __declspec(noinline) int S::get(int k) { return k ^ 5; }
int f(S* s, int k)
{
    int x = g.a;
    int r = s->get(k);
    r += g.a + x;
    g.b = r;
    return s->peek() + r;
}
