// 19.38 x64 FH4 EH probe: ehinfo64 decodes the FuncInfo4 tables; lift2il64 sees the frame and offers try/catch.
extern "C" int _fltused = 1;
extern "C" __declspec(noinline) int __CxxFrameHandler4(void* a, void* b, void* c, void* d) { return 1; }
struct A { int x; __declspec(noinline) A(int v); __declspec(noinline) ~A(); };
int g;
A::A(int v) : x(v) {}
A::~A() { g += x; }
extern "C" void (*volatile pu)(A&) = 0;
extern "C" __declspec(noinline) void use(A& a) { a.x++; }
extern "C" __declspec(dllexport) int f(int v) {
  try {
    A a(v);
    pu(a);
    return a.x;
  } catch (...) {
    return -1;
  }
}
