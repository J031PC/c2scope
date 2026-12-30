// calleevis --real: S::get's body calls S::peek, whose body names something no file declares: peek stays
// declared, get's body is still tried. The inline copy of get is not the owner's: the other one is taken.
struct S { int v; int get(int k); int peek() const; };
inline int S::get(int k) { return k; }
int S::peek() const
{
    return hidden_ + v;
}
