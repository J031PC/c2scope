// c2ncol / ncolsim fixture (docs/c2/ncolor.md 12.8): generated functions whose loads fold into register copies and whose
// cheap-to-remake values skip the improvement step; manycalls has more than 80 free ranges per register.
// foldcopy.<build>.json.gz: c2ncol.py foldcopy.cpp --export .. --il --c2 BUILD -- /O2
struct Obj { virtual int m0(int); virtual int m1(int, int); virtual int m2(int, int, int); int a, b, c, d; };
int ext0(); int ext1(int); int ext2(int, int); int ext3(int, int, int); int ext5(int, int, int, int, int); int ext6(int, int, int, int, void *, void *);
struct Rec { int k, n; Obj *o; Rec *next; int v[6]; };
int s1_f32(int a, int b, int c, Rec *r) {
    int x = 0, y = 0, z = 0;
    if (b < r->n) {
        if (c > a) {
            x = ext3(c, c, y);
            a -= ((Rec *)(long long)y)->n;
        }
        ext1(r->n);
        x = ext2(a, x);
        c += r->k;
    }
    if (z != c) {
        r->v[1] = 0;
        a ^= x;
        r->v[5] = 0;
    }
    for (int i2 = 0; i2 < c; i2++) {
        if (b < 35) {
            r->v[3] = ((Rec *)(long long)x)->n;
        }
        x = ext6(r->k, a, 0, b, 0, 0);
        for (int i1 = 0; i1 < b; i1++) {
            x = r->o->m1(72, ((Rec *)(long long)b)->n);
            y = r->o->m0(53);
        }
        r->v[3] = 0;
    }
    if (a < b) {
        r->v[2] = 0;
        x = ext1(0);
    }
    r->o->m2(z, r->v[2], x);
    y = ext3(11, c, r->n);
    return x + y + z;
}

int s1_f35(int a, int b, int c, Rec *r) {
    int x = 0, y = 0, z = 0;
    y = ext2(b, x);
    if (b > ((Rec *)(long long)y)->n) {
        b -= 0;
        x = ext2(y, c);
        y += r->v[4];
    }
    z = r->o->m2(((Rec *)(long long)b)->n, 0, 62);
    for (int i2 = a; i2 < r->n; i2++) {
        if (a < 42) {
            r->v[0] = 0;
            ext2(0, ((Rec *)(long long)z)->n);
        }
        r->v[3] = 0;
    }
    for (int i2 = 0; i2 < b; i2++) {
        if (y < ((Rec *)(long long)x)->n) {
            ext6(z, r->v[0], r->v[2], c, 0, 0);
            x = r->o->m2(z, b, z);
        }
        b ^= x;
    }
    for (int i2 = a; i2 < c; i2++) {
        r->v[0] = 0;
        x = ext6(z, y, r->k, z, 0, 0);
    }
    z = r->o->m1(98, b);
    x = r->o->m2(z, 0, r->n);
    return x + y + z;
}

int copyfold(Obj *o, int l, int n) {
    ext1(l);
    int t = ((Rec *)(long long)l)->n;
    Obj *q = o;
    int r = q->m2(t, n, 1);
    return r == n;
}

int manycalls(int a, Rec *r) {
    int x = 0;
    x ^= ext2(x, r->v[0]);
    x ^= ext2(x, r->v[1]);
    x ^= ext2(x, r->v[2]);
    x ^= ext2(x, r->v[3]);
    x ^= ext2(x, r->v[4]);
    x ^= ext2(x, r->v[5]);
    x ^= ext2(x, r->v[0]);
    x ^= ext2(x, r->v[1]);
    x ^= ext2(x, r->v[2]);
    x ^= ext2(x, r->v[3]);
    x ^= ext2(x, r->v[4]);
    x ^= ext2(x, r->v[5]);
    x ^= ext2(x, r->v[0]);
    x ^= ext2(x, r->v[1]);
    x ^= ext2(x, r->v[2]);
    x ^= ext2(x, r->v[3]);
    x ^= ext2(x, r->v[4]);
    x ^= ext2(x, r->v[5]);
    x ^= ext2(x, r->v[0]);
    x ^= ext2(x, r->v[1]);
    x ^= ext2(x, r->v[2]);
    x ^= ext2(x, r->v[3]);
    x ^= ext2(x, r->v[4]);
    x ^= ext2(x, r->v[5]);
    x ^= ext2(x, r->v[0]);
    x ^= ext2(x, r->v[1]);
    x ^= ext2(x, r->v[2]);
    x ^= ext2(x, r->v[3]);
    x ^= ext2(x, r->v[4]);
    x ^= ext2(x, r->v[5]);
    x ^= ext2(x, r->v[0]);
    x ^= ext2(x, r->v[1]);
    x ^= ext2(x, r->v[2]);
    x ^= ext2(x, r->v[3]);
    x ^= ext2(x, r->v[4]);
    x ^= ext2(x, r->v[5]);
    x ^= ext2(x, r->v[0]);
    x ^= ext2(x, r->v[1]);
    x ^= ext2(x, r->v[2]);
    x ^= ext2(x, r->v[3]);
    x ^= ext2(x, r->v[4]);
    x ^= ext2(x, r->v[5]);
    x ^= ext2(x, r->v[0]);
    x ^= ext2(x, r->v[1]);
    x ^= ext2(x, r->v[2]);
    x ^= ext2(x, r->v[3]);
    x ^= ext2(x, r->v[4]);
    x ^= ext2(x, r->v[5]);
    x ^= ext2(x, r->v[0]);
    x ^= ext2(x, r->v[1]);
    x ^= ext2(x, r->v[2]);
    x ^= ext2(x, r->v[3]);
    x ^= ext2(x, r->v[4]);
    x ^= ext2(x, r->v[5]);
    x ^= ext2(x, r->v[0]);
    x ^= ext2(x, r->v[1]);
    x ^= ext2(x, r->v[2]);
    x ^= ext2(x, r->v[3]);
    x ^= ext2(x, r->v[4]);
    x ^= ext2(x, r->v[5]);
    x ^= ext2(x, r->v[0]);
    x ^= ext2(x, r->v[1]);
    x ^= ext2(x, r->v[2]);
    x ^= ext2(x, r->v[3]);
    x ^= ext2(x, r->v[4]);
    x ^= ext2(x, r->v[5]);
    x ^= ext2(x, r->v[0]);
    x ^= ext2(x, r->v[1]);
    x ^= ext2(x, r->v[2]);
    x ^= ext2(x, r->v[3]);
    x ^= ext2(x, r->v[4]);
    x ^= ext2(x, r->v[5]);
    x ^= ext2(x, r->v[0]);
    x ^= ext2(x, r->v[1]);
    x ^= ext2(x, r->v[2]);
    x ^= ext2(x, r->v[3]);
    x ^= ext2(x, r->v[4]);
    x ^= ext2(x, r->v[5]);
    x ^= ext2(x, r->v[0]);
    x ^= ext2(x, r->v[1]);
    x ^= ext2(x, r->v[2]);
    x ^= ext2(x, r->v[3]);
    x ^= ext2(x, r->v[4]);
    x ^= ext2(x, r->v[5]);
    x ^= ext2(x, r->v[0]);
    x ^= ext2(x, r->v[1]);
    x ^= ext2(x, r->v[2]);
    x ^= ext2(x, r->v[3]);
    x ^= ext2(x, r->v[4]);
    x ^= ext2(x, r->v[5]);
    x ^= ext2(x, r->v[0]);
    x ^= ext2(x, r->v[1]);
    x ^= ext2(x, r->v[2]);
    x ^= ext2(x, r->v[3]);
    x ^= ext2(x, r->v[4]);
    return x + a;
}
