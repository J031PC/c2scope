#include "hdr.h"
void f(int id)
{
    float h; g(&h);
    E* e = get(id);
    { float angle = 1.5707964f;
    ((M*)((char*)e->meshes[0] + 0xcc))->rot(&angle); }
}
