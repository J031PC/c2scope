// calleevis --real: S::get's body in another source of the project; it calls twice(), whose body is in twice.cpp
struct S { int v; int get(int k); int peek() const; };
int twice(int k);

int S::get(int k)
{
    return twice(k) ^ v;   // a call (f); not the definition
}
