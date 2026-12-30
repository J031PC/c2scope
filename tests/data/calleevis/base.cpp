// tools/calleevis.py: S::get and S::peek are only declared here. With a body for get (orig.cpp) the caller keeps g.a in
// a register over the call; peek's body changes nothing (nothing is live over its call).
struct G { int a, b; };
extern G g;
struct S { int v; int get(int k); int peek() const; };
int ext(int);
int f(S* s, int k)
{
    int x = g.a;
    int r = s->get(k);
    r += g.a + x;
    g.b = r;
    return s->peek() + r;
}
