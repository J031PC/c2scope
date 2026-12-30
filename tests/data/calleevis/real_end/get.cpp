// calleevis --real: this body of S::get calls ext(), which has no body anywhere: the chain ends there
struct S { int v; int get(int k); int peek() const; };
int ext(int);
int S::get(int k)
{
    return ext(k) ^ v;
}
