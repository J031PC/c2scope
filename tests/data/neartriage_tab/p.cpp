struct Big { int v[40]; };
extern int g(int);
extern void h(Big*);
int sw(int k, Big* a, const Big* b, bool* p, int x, int y)
{
    *a = *b;
    switch (k) {
    case 0: x = g(x) + 1; break;
    case 1: x = g(y) * 3; break;
    case 2: x = g(x + y); a->v[1] = x; break;
    case 3: x = g(x - y) ^ 5; break;
    case 4: x = g(7); a->v[2] = y; break;
    case 5: x = g(x) - g(y); break;
    case 9: x = 4; break;
    case 12: x = g(12); break;
    }
    a[1] = *b;
    h(a);
    return x;
}
void st_and(bool* p, int a, int b, int c, int d) { p[0] = a && b; p[1] = c > d; p[2] = a == 3 && d; }
void st_if(bool* p, int a, int b, int c, int d)
{
    if (a && b) p[0] = 1; else p[0] = 0;
    if (c > d) p[1] = 1; else p[1] = 0;
    if (a == 3 && d) p[2] = 1; else p[2] = 0;
}
