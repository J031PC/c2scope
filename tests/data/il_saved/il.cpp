// What `c2trace.py il` prints (tests/il_saved.py): a switch with ranges, an EH frame with a destructor and a catch,
// float constants, indexed memory, a goto label, an address-taken local, calls by name.
struct S { int a; short b; char c; float f[4]; S(); ~S(); int get(int i); };
extern int g, tab[]; extern double gd; extern float gf;
void ext(int*); int ext2(const char*, double);
int sw(int x, S* s) {
    int r = 0, loc = x, i;
    switch (x) { case 1: r = 5; break; case 3: case 4: case 5: r = s->a; break; case 9: ext(&loc); r = loc; break;
                 case 20: r = tab[x*4 + 1]; break; default: goto out; }
    for (i = 0; i < x; i++) { r += tab[i] * 3 + s->b; s->f[i & 3] = gf * 0.1f + 2.5f; }
    gd = gd * 0.3 - 1.0e10 + r;
out:
    return r - (x > 7 ? g : -g);
}
int eh(int x) {
    S s; int r = 0;
    try { S t; r = t.get(x) + ext2("abc", 1.5); if (r < 0) throw 5; } catch (int e) { r = e + s.c; }
    return r + s.get(r);
}
