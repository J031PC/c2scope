// tests/probes/neartriage_regions.py: members read again through the object pointer against kept in locals
struct Obj { int n, cap, flags, used; int* data; };
void note(int);
int reread(Obj* o) {            // every read is p->member; the calls between may change them
    note(o->n); note(o->cap); if (o->n > o->cap) note(o->flags);
    note(o->n + o->used); note(o->cap - o->used); if (o->flags & 1) note(o->n);
    note(o->cap); note(o->used); return o->n + o->cap + o->flags + o->used;
}
int cached(Obj* o) {            // the same with the members copied to locals once
    int n = o->n, cap = o->cap, flags = o->flags, used = o->used;
    note(n); note(cap); if (n > cap) note(flags);
    note(n + used); note(cap - used); if (flags & 1) note(n);
    note(cap); note(used); return n + cap + flags + used;
}
