struct M { int pad[51]; void rot(const float* a); };
struct E { M** meshes; int n; };
void g(float* p);
E* get(int);
