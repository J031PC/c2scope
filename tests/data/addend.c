/* tsweep.bdiff's addend check (tests/probes/bdiff_addend.py): several members of one global read in one function,
   and two globals read at offset 0. */
struct G { int pad[33]; int a; int b; int c; };
extern struct G g;
extern int h1, h2;
extern int ext(int, int);

int ad_two(int n, int *out)
{
    int k = ext(n, 3);
    int x = g.a + g.b;
    out[0] = k;
    out[1] = x + n;
    return x * k;
}

int ad_three(int n)
{
    return ext(g.a - g.b, g.c + n);
}

int ad_globals(int n)
{
    return ext(h1 - h2, n);
}
