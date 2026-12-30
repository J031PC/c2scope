struct S { int v; int get(int k); int peek() const; };
int S::get(int k)
{
    return peek() ^ k;
}
