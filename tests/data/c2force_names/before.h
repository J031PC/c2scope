struct P0 { int a; };
int pre0(int x)
{
    if (x) { int q = x; { int r = q; x += r; } }
    return x;
}
int pre1(int x)
{
    { int z = x; x += z; }
    return x;
}
