# tools/inplace.py keep_after: the first use of a kept load reads the memory, the variable is set behind it (lift2il.md)
sys.path.insert(0, os.path.join(HERE, "tools"))
import inplace as _ip

_A = """    t1 = (int)(*(int*)((char*)(self) + 4));
    t2 = (int)(*(int*)((char*)(self)));
    t3 = (int)(t1 - t2);
    t4 = (int)(t3 / (int)12);
    if (t4 != (int)0) {
        t5 = (int)(*(int*)(t2));
    }"""
_L = "    t2 = (int)(*(int*)((char*)(self)));"
_got = [x for _n, x in _ip.keep_after(_A)]
check("lift keep_after: the size reads the member, the pointer is set behind the whole size",
      [x.split("\n")[1:4] for x in _got if "t1 - ((int)" in x][0],
      ["    t3 = (int)(t1 - ((int)(*(int*)((char*)(self)))));", "    t4 = (int)(t3 / (int)12);", _L])
check("lift keep_after: and right behind the first use", any(x.split("\n")[2] == _L for x in _got if "t1 - ((int)" in x), True)
check("lift keep_after: not over a store, a call, a write of its base, or a volatile read", [_ip.keep_after(x) for x in (
    "    t2 = (int)(*(int*)(t9));\n    *(int*)(t8) = (int)(t7);\n    t3 = (int)(t2);",
    "    t2 = (int)(*(int*)(t9));\n    t7 = (int)FUN_00401000();\n    t3 = (int)(t2);",
    "    t2 = (int)(*(int*)(t9));\n    t9 = (int)(t2 + (int)4);",
    "    t2 = (int)(*(int volatile*)(t9));\n    t3 = (int)(t2);")], [[], [], [], []])
check("lift keep_after: moved no further than the next use", _ip.keep_after(
    "    t2 = (int)(*(int*)(t9));\n    t3 = (int)(t2);\n    t4 = (int)(t2);")[0][1].split("\n")[1], "    t2 = (int)(*(int*)(t9));")
