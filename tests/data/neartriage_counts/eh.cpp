struct T { int v; T(int); ~T(); };
struct V { void push_back(const T&); };
void sink(int);
void one(V& v, int n)
{
    T a(n);
    v.push_back(a);
    T b(n + 1);
    v.push_back(b);
    sink(a.v + b.v);
}
void two(V& v, int n)
{
    T a(n);
    v.push_back(T(n + 2));
    T b(n + 1);
    v.push_back(T(n + 3));
    sink(a.v + b.v);
}
