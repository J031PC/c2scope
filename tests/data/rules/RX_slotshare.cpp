// docs/c2/slots.md 1a: when address-taken locals and class temporaries get one frame slot each.
// Each function has four 16-byte objects in four switch arms; the frame is 16 bytes when they share, 64 when not.
struct V { int a[4]; V(int); ~V(); };
void use(const V&);
extern volatile int gv; extern int gi;
struct R { volatile int n; };
inline void h1(int n) { use(V(n)); }
inline void addref(R* r) { ++r->n; }
#define NAMED switch (k) { case 0: { V a(1); use(a); break; } case 1: { V b(2); use(b); break; } \
                           case 2: { V c(3); use(c); break; } case 3: { V e(4); use(e); break; } }
// class temporaries written in the function itself, each arm in braces: one slot each
int ss_temp(int k) { switch (k) { case 0: { use(V(1)); break; } case 1: { use(V(2)); break; }
                                  case 2: { use(V(3)); break; } case 3: { use(V(4)); break; } } return 0; }
// named locals in the arms' blocks: shared
int ss_named(int k) { NAMED return 0; }
// a temporary bound to a named reference in the block: shared
int ss_ref(int k) { switch (k) { case 0: { const V& a = V(1); use(a); break; } case 1: { const V& b = V(2); use(b); break; }
                                 case 2: { const V& c = V(3); use(c); break; } case 3: { const V& e = V(4); use(e); break; } } return 0; }
// the temporaries inside an inline function expanded in each arm: shared
int ss_inline(int k) { switch (k) { case 0: h1(1); break; case 1: h1(2); break; case 2: h1(3); break; case 3: h1(4); break; } return 0; }
// ss_named + one read of a volatile global: one slot each (14.00, 15.00)
int ss_vread(int k) { int z = gv; NAMED return z; }
// ss_named + one write of a volatile global after the switch: one slot each (14.00, 15.00)
int ss_vwrite(int k) { NAMED gv = 1; return 0; }
// ss_named + an unused volatile local with an initialiser: one slot each (14.00, 15.00)
int ss_vlocal(int k) { volatile char vc = 0; NAMED return 0; }
// ss_named + a volatile member incremented in an inline function (a reference count): one slot each (14.00, 15.00)
int ss_vmember(int k, R* r) { addref(r); NAMED return 0; }
// ss_named + a read through a pointer to volatile in the last arm only: one slot each (14.00, 15.00)
int ss_vptr(int k, volatile int* p) { switch (k) { case 0: { V a(1); use(a); break; } case 1: { V b(2); use(b); break; }
                                      case 2: { V c(3); use(c); break; } case 3: { V e(4); use(e); return *p; } } return 0; }
// ss_named + a write of a plain global: shared
int ss_plain(int k) { gi = 1; NAMED return 0; }
// ss_named + a volatile local that is declared and never written: shared (no access, no effect)
int ss_vunused(int k) { volatile char vc; NAMED return 0; }
