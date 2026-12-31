struct C { int v[4]; };
void take(int*);
void use(C*);
int ext(int);
int two(C* p, int n)
{
    int s = 0;
    C cube;
    use(&cube);
    if (n > 3) {
        int it = ext(n);
        take(&it);
        s += it + cube.v[0];
    }
    s += ext(s);
    if (n > 7) {
        int it = ext(n + 1);
        take(&it);
        s += it * 2 + cube.v[1];
    }
    take(&n);
    return s + p->v[2] + n;
}
