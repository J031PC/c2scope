struct V { float x, y, z, w; V() {} ~V(); V(float a, float b, float c, float d) : x(a), y(b), z(c), w(d) {} };
extern void use(const V*);
extern float src(int);
inline V mk(const V& a) { V r; r.x = a.x * 2; r.y = a.y + 1; r.z = a.z - a.w; r.w = a.x; return r; }
void f(int n)
{
    V v;
    V u(src(n), src(n + 1), 0, 1);
    use(&u);
    v = mk(V(src(n + 2), u.y, u.z, 3));
    use(&v);
    V q = mk(V(src(n + 3), v.y, 2, 4));
    use(&q);
}
