// slotwant share: two `q` in sibling blocks, and an unused `q` already declared in the block that holds both.
int ext(char*);
int g;
void f(int n)
{
    char q[16];
    if (n) {
        char q[16];
        g += ext(q);
    } else {
        char q[16];
        g -= ext(q);
    }
}
