// calleevis --real: S::peek's body names a global of a type f's unit does not know: the header this file
// includes for it is included in the unit.
#include "tab.h"
struct S { int v; int get(int k); int peek() const; };
int S::peek() const
{
    return g_rows[v & 3].w;
}
int S::get(int k)
{
    return peek() ^ k;
}
