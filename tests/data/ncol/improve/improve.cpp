// Generated stress functions for the NColor model (docs/c2/ncolor.md 12.8): loops around calls with more values
// than callee-saved registers, so that regions are covered in part, split, folded away and taken from each other.
// Exports: uv run tools/c2ncol.py improve.cpp --export improve.BUILD.json --il --c2 BUILD -- /O2 /TP
struct Obj { virtual int m0(int); virtual int m1(int, int); virtual int m2(int, int, int); int a, b, c, d; };
int ext0(); int ext1(int); int ext2(int, int); int ext3(int, int, int); int ext5(int, int, int, int, int); int ext6(int, int, int, int, void *, void *);
struct Rec { int k, n; Obj *o; Rec *next; int v[6]; };
int g1_f51(int a, int b, int c, Rec *r) {
    int x = 0, y = 0, z = 0;
    if (b > 4) {
        if (y < b) {
            y = ext6(c, 0, z, y, 0, 0);
        }
        if (c > r->n) {
            z += r->k;
            z = r->o->m1(c, 0);
            y = ext3(r->k, 0, 0);
        }
    }
    y = ext1(0);
    x = ext6(y, r->v[2], b, x, 0, 0);
    r->v[5] = 0;
    r->v[0] = 0;
    y = r->o->m1(21, ((Rec *)(long long)b)->n);
    if (a != r->k) {
        if (z != b) {
            z = ext6(y, r->v[2], ((Rec *)(long long)c)->n, x, 0, 0);
            z ^= r->k;
        }
        y = ext2(a, r->n);
        for (int i1 = a; i1 < c; i1++) {
            b ^= 0;
            x = ext6(y, y, r->v[2], y, 0, 0);
        }
        r->v[3] = 0;
    }
    if (a > ((Rec *)(long long)y)->n) {
        for (int i1 = 0; i1 < b; i1++) {
            z = ext2(((Rec *)(long long)c)->n, a);
            z = ext2(r->v[0], c);
        }
        if (z != c) {
            y += z;
            r->v[0] = y;
        }
        z = r->o->m2(a, b, c);
        for (int i1 = 0; i1 < r->n; i1++) {
            y = r->o->m1(a, r->k);
            a += b;
            y = r->o->m0(c);
        }
    }
    return x + y + z;
}

int g3_f23(int a, int b, int c, Rec *r) {
    int x = 0, y = 0, z = 0;
    x = ext3(71, b, b);
    r->v[1] = 0;
    z = ext3(0, z, 72);
    for (int i2 = a; i2 < r->n; i2++) {
        r->v[4] = ((Rec *)(long long)y)->n;
        if (y < y) {
            r->o->m1(z, 0);
            ext3(x, r->n, c);
        }
        b += r->v[5];
        z = ext2(r->n, y);
    }
    z = ext6(0, 8, y, 49, 0, 0);
    if (a < r->n) {
        y = ext1(y);
        r->v[1] = 0;
        z -= y;
        if (z > y) {
            z -= c;
            z = ext6(((Rec *)(long long)b)->n, ((Rec *)(long long)z)->n, r->n, y, 0, 0);
        }
    }
    if (x < 59) {
        if (a != r->n) {
            a += r->k;
        }
        z = r->o->m1(((Rec *)(long long)a)->n, r->n);
        if (a < z) {
        }
        r->o->m1(r->k, z);
    }
    x = ext3(77, z, 0);
    return x + y + z;
}

int g5_f27(int a, int b, int c, Rec *r) {
    int x = 0, y = 0, z = 0;
    ext2(r->v[3], 4);
    if (b != r->k) {
        for (int i1 = 0; i1 < r->n; i1++) {
            x = r->o->m2(z, ((Rec *)(long long)z)->n, y);
        }
        for (int i1 = a; i1 < b; i1++) {
            r->o->m2(r->n, b, 0);
            y = ext1(y);
            x = ext6(y, r->k, a, r->v[4], 0, 0);
            y = ext6(b, ((Rec *)(long long)a)->n, x, y, 0, 0);
        }
        z = ext1(a);
        r->v[5] = 0;
    }
    r->v[1] = y;
    x ^= r->k;
    z = r->o->m2(0, ((Rec *)(long long)y)->n, r->k);
    return x + y + z;
}

int g5_f50(int a, int b, int c, Rec *r) {
    int x = 0, y = 0, z = 0;
    r->v[4] = 0;
    z = ext6(r->k, r->k, c, r->v[5], 0, 0);
    y = r->o->m0(r->k);
    r->v[4] = 0;
    r->o->m0(z);
    r->v[2] = 0;
    for (int i2 = a; i2 < c; i2++) {
        r->v[4] = 0;
        r->v[4] = r->v[5];
    }
    z = ext6(r->n, x, 10, r->v[2], 0, 0);
    y = r->o->m0(a);
    for (int i2 = 0; i2 < c; i2++) {
        if (y > ((Rec *)(long long)y)->n) {
            y = r->o->m0(r->v[0]);
            r->v[2] = 0;
        }
        if (b > r->n) {
        }
        for (int i1 = a; i1 < r->n; i1++) {
            r->v[1] = 0;
            x = r->o->m0(z);
        }
        for (int i1 = a; i1 < c; i1++) {
            ext3(0, r->v[5], 1);
        }
    }
    return x + y + z;
}

int g7_f24(int a, int b, int c, Rec *r) {
    int x = 0, y = 0, z = 0;
    for (int i2 = 0; i2 < b; i2++) {
        z = ext1(r->v[2]);
        y = r->o->m1(y, r->n);
    }
    for (int i2 = 0; i2 < b; i2++) {
        if (z > c) {
            y ^= 0;
            x = r->o->m1(r->k, r->k);
            x += c;
        }
        x ^= ((Rec *)(long long)x)->n;
    }
    ext6(a, ((Rec *)(long long)y)->n, r->k, z, 0, 0);
    z = ext1(51);
    r->v[3] = 0;
    x = ext6(0, r->v[0], r->n, x, 0, 0);
    z = ext1(r->k);
    x = ext2(0, r->k);
    r->v[5] = y;
    b += r->n;
    return x + y + z;
}

int g9_f1(int a, int b, int c, Rec *r) {
    int x = 0, y = 0, z = 0;
    r->v[0] = 0;
    for (int i2 = a; i2 < r->n; i2++) {
        y = r->o->m0(((Rec *)(long long)z)->n);
        y = r->o->m2(b, r->n, r->v[2]);
        x = ext3(r->n, r->k, r->n);
        ext2(y, c);
    }
    if (y == y) {
        y = ext1(x);
        x += 45;
    }
    x = ext3(x, a, c);
    if (y < z) {
        for (int i1 = 0; i1 < c; i1++) {
            z = r->o->m2(r->v[2], 81, ((Rec *)(long long)x)->n);
            r->o->m1(a, z);
            y = ext1(x);
        }
        r->v[5] = y;
        for (int i1 = 0; i1 < r->n; i1++) {
            x = r->o->m2(x, z, 0);
            r->v[1] = 0;
        }
        y = ext2(y, r->v[3]);
    }
    z = r->o->m1(0, r->v[5]);
    y = r->o->m1(r->n, r->k);
    return x + y + z;
}

int g9_f16(int a, int b, int c, Rec *r) {
    int x = 0, y = 0, z = 0;
    x = ext1(0);
    for (int i2 = 0; i2 < c; i2++) {
        ext6(a, ((Rec *)(long long)z)->n, 49, 0, 0, 0);
        x = r->o->m0(b);
        y = r->o->m1(c, x);
        x = ext3(((Rec *)(long long)a)->n, a, y);
    }
    if (b < ((Rec *)(long long)y)->n) {
        z = ext2(r->n, 0);
        for (int i1 = 0; i1 < b; i1++) {
            x ^= a;
            c ^= 6;
        }
    }
    y = ext1(y);
    if (z < c) {
        if (b > r->k) {
            y = r->o->m0(r->k);
        }
        for (int i1 = 0; i1 < c; i1++) {
            y = ext3(0, 11, 0);
            x = r->o->m2(x, r->k, ((Rec *)(long long)c)->n);
            y += r->v[0];
            r->o->m2(61, r->v[0], z);
        }
        if (z != 97) {
            x = r->o->m0(22);
            r->v[5] = c;
        }
    }
    r->v[5] = 0;
    y ^= b;
    return x + y + z;
}

int g4_f10(int a, int b, int c, Rec *r) {
    int x = 0, y = 0, z = 0;
    y = r->o->m1(y, ((Rec *)(long long)b)->n);
    for (int i2 = a; i2 < b; i2++) {
        for (int i1 = 0; i1 < c; i1++) {
            x = ext6(x, x, r->n, z, 0, 0);
        }
        for (int i1 = a; i1 < b; i1++) {
            r->v[0] = b;
            r->o->m0(y);
        }
        if (c < x) {
            z = r->o->m1(z, r->v[3]);
            x = r->o->m0(b);
        }
    }
    if (b < z) {
        z = r->o->m1(((Rec *)(long long)a)->n, 94);
        z = ext3(y, c, b);
        z = r->o->m0(a);
    }
    if (a < 79) {
        r->v[2] = 0;
        for (int i1 = a; i1 < c; i1++) {
            z = ext6(a, r->v[4], r->k, r->n, 0, 0);
        }
        x = ext3(x, 10, r->k);
        z -= x;
    }
    if (a == ((Rec *)(long long)a)->n) {
        if (c < y) {
            z = ext3(c, c, r->v[0]);
            y = r->o->m0(r->v[1]);
            r->v[0] = z;
            y = ext3(91, y, z);
        }
        for (int i1 = a; i1 < c; i1++) {
            r->o->m2(a, r->k, ((Rec *)(long long)a)->n);
            y = r->o->m2(y, x, a);
            ext1(r->k);
        }
    }
    if (c > 0) {
        if (y > r->k) {
            x = r->o->m0(y);
        }
        for (int i1 = a; i1 < b; i1++) {
            z = r->o->m2(x, y, x);
            z ^= r->n;
        }
        if (c > z) {
            y = ext1(a);
        }
        y = ext1(z);
    }
    y = ext3(b, r->k, 0);
    return x + y + z;
}

int g4_f42(int a, int b, int c, Rec *r) {
    int x = 0, y = 0, z = 0;
    if (y > r->n) {
        for (int i1 = 0; i1 < b; i1++) {
            z = ext6(((Rec *)(long long)y)->n, a, b, r->v[2], 0, 0);
            x = ext6(((Rec *)(long long)b)->n, a, z, ((Rec *)(long long)y)->n, 0, 0);
        }
        for (int i1 = 0; i1 < c; i1++) {
            r->o->m1(y, r->n);
            r->v[2] = 0;
        }
    }
    if (y != r->n) {
        y = ext3(0, c, r->k);
        for (int i1 = a; i1 < b; i1++) {
            ext6(r->v[4], r->v[4], c, r->v[0], 0, 0);
            y = ext1(b);
        }
        for (int i1 = 0; i1 < b; i1++) {
            y = r->o->m1(((Rec *)(long long)b)->n, a);
            z = r->o->m2(b, c, ((Rec *)(long long)c)->n);
        }
    }
    y = ext2(r->v[3], 36);
    r->v[5] = 0;
    if (b < r->k) {
        a ^= 0;
        ext6(c, z, r->n, r->n, 0, 0);
    }
    return x + y + z;
}

int g4_f35(int a, int b, int c, Rec *r) {
    int x = 0, y = 0, z = 0;
    for (int i2 = a; i2 < c; i2++) {
        z = r->o->m2(r->n, x, b);
        if (c == b) {
            a ^= ((Rec *)(long long)y)->n;
            z = ext1(y);
        }
        y = r->o->m1(r->n, r->v[3]);
        ext1(c);
    }
    for (int i2 = a; i2 < b; i2++) {
        y = ext3(((Rec *)(long long)a)->n, b, z);
        for (int i1 = a; i1 < r->n; i1++) {
            x = r->o->m2(31, x, x);
            r->v[4] = 0;
        }
    }
    ext2(a, a);
    x = ext1(c);
    y = ext6(x, 0, r->v[4], r->v[0], 0, 0);
    r->v[5] = 0;
    r->v[2] = 0;
    ext2(r->k, c);
    return x + y + z;
}
