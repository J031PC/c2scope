int ext(int);
int small1(int a) { return ext(a) + 1; }
int small2(int a) { return ext(a) + 2; }
int big(int a, int* p)
{
    int s = 0;
    for (int i = 0; i < a; i++) { s += ext(p[i]) * 3; p[i] ^= s; s -= ext(i + s); }
    for (int i = 0; i < a; i++) { s += ext(p[i] + 7) * 5; p[i] += s; }
    return s + ext(s) + ext(a);
}
