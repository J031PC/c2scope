// calleevis --real: S::get's body calls S::peek, whose body names a global f's unit does not declare: peek stays
// declared, get's body is still tried. The inline copy of get is not the owner's: the other one is taken.
struct S { int v; int get(int k); int peek() const; };
extern int g_tab[4];
inline int S::get(int k) { return k; }
int S::peek() const
{
    return g_tab[v & 3];
}
