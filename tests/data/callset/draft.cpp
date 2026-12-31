struct Q { float x, y, z, w; Q mul(const Q& o) const; float dot(const Q& o) const; };
int ext(int);
inline Q Q::mul(const Q& o) const { Q r; r.x = x * o.x - y * o.y; r.y = y * o.x + x * o.y; r.z = z * o.w; r.w = w * o.z; return r; }
__declspec(noinline) float Q::dot(const Q& o) const { return x * o.x + y * o.y + z * o.z + w * o.w; }
float f(const Q* a, const Q* b, int n)
{
    Q t = a->mul(*b);
    Q u = t.mul(*a);
    Q v = u.mul(t);
    float s = v.dot(*a) + ext(n);
    return s + u.dot(*b);
}
