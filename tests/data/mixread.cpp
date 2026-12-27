// Self-made source for tests/probes/mixread.py (docs/c2/loadcse.md 10): one value tested twice, the two reads spelled as
// a local or as the member, through a pointer (p) or of a global (g), with a call between the tests (c)
struct K { int pad; int kind; int a, b; };
extern K g_k;
void one(); void two(); void three(); int f();
void p_mm(K* p) { if (p->kind == 0 && p->a) one(); else if (p->kind == 0 && p->b) two(); else three(); }
void p_ll(K* p) { int k = p->kind; if (k == 0 && p->a) one(); else if (k == 0 && p->b) two(); else three(); }
void p_ml(K* p) { int k = p->kind; if (p->kind == 0 && p->a) one(); else if (k == 0 && p->b) two(); else three(); }
void p_lm(K* p) { int k = p->kind; if (k == 0 && p->a) one(); else if (p->kind == 0 && p->b) two(); else three(); }
void g_mm() { if (g_k.kind == 0 && g_k.a) one(); else if (g_k.kind == 0 && g_k.b) two(); else three(); }
void g_ml() { int k = g_k.kind; if (g_k.kind == 0 && g_k.a) one(); else if (k == 0 && g_k.b) two(); else three(); }
void c_mm() { if (g_k.kind == 0 && f()) one(); else if (g_k.kind == 0 && g_k.b) two(); else three(); }
void c_ll() { int k = g_k.kind; if (k == 0 && f()) one(); else if (k == 0 && g_k.b) two(); else three(); }
void c_ml() { int k = g_k.kind; if (g_k.kind == 0 && f()) one(); else if (k == 0 && g_k.b) two(); else three(); }
