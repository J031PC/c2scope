// calleevis --real: S::peek's body names a global f's unit does not declare: its declaration is taken from this file.
struct S { int v; int get(int k); int peek() const; };
extern int g_tab[4];
inline int S::get(int k) { return k; }
int S::peek() const
{
    return g_tab[v & 3];
}
