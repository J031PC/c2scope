"""pushback.py: a vector's inlined push_back() and empty() written as calls of inline members again (il2c_lift, /O2).

cl inlines both, so a lift shows their insides: `if (end < cap) { end += S; if (old) *old = v; } else grow(old, &v);`.
Written so, the old end and the vector's address are variables of the function; inlined from a member they are not, and
c2 numbers, propagates and colours something else. This module finds the shape on the statement tree and writes

    ((il2c_vec0*)(self + 320))->push_back(v_l4);        if (!((il2c_vec0*)(self + 320))->empty()) ..

with a struct il2c_vec0 {begin, end, capacity} whose members hold the same statements. An address is compared as an
expression (lin: base values + an offset, temporaries with one definition looked through), not as text.

What it takes: elements copied word by word (floats by a copy constructor: c2 copies a plain struct as ints), by memcpy,
by a called copy constructor, or a pointer with a virtual AddRef; the way with room returning before the grow call; the code behind the push duplicated into the way with room (compared with the code behind the other way). What
does not compare is left alone: a rewrite never guesses. rewrite(text) -> (new text, pushes, empties) or None.
"""
import copy
import textre as re
import degoto
from branchform import Unit, liveness
from degoto import N, walk_nodes

_CAST = re.compile(r"\((?:unsigned int|int|char\*|float|const char\*|unsigned)\)")
_LOAD = re.compile(r"\*\((?:volatile )?(?:const )?(int|float|unsigned int|unsigned char|char|bool|short|unsigned short)(?: volatile)?\*\)")
_TOK = re.compile(r"\s*(@\d|\d+|[A-Za-z_][\w.]*|.)")
_WIDTH = {"unsigned char": 1, "char": 1, "bool": 1, "short": 2, "unsigned short": 2}
_TEMP = re.compile(r"^t\d+$")


class Fail(Exception):
    pass


def lin(e, env=None, depth=0):
    """An address or value as (frozenset of (atom, factor), offset). Atoms: a name, ("load", width, address),
    ("addr", name). env(name) -> an expression's text to look through, or what it is, or None. Fail for anything else."""
    toks = _TOK.findall(_CAST.sub("", _LOAD.sub(lambda m: "@%d" % _WIDTH.get(m.group(1), 4), e)).strip())
    pos = [0]

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else ""

    def take(want=None):
        t = peek()
        if want and t != want or not t:
            raise Fail(e)
        pos[0] += 1
        return t

    def add(a, b, sign=1):
        d = dict(a[0])
        for k, f in b[0]:
            d[k] = d.get(k, 0) + sign * f
        return frozenset((k, f) for k, f in d.items() if f), (a[1] + sign * b[1]) & 0xffffffff

    def unary():
        t = take()
        if t == "(":
            x = total()
            take(")")
            return x
        if t == "-":
            return add((frozenset(), 0), unary(), -1)
        if t[0] == "@":
            a = unary()
            if len(a[0]) == 1 and int(t[1]) == 4:                # *(int*)&v: v itself, by word
                (k, f), = a[0]
                if f == 1 and k[0] == "addr" and a[1] == 0:
                    return frozenset([(("var", k[1]), 1)]), 0
            return frozenset([(("load", int(t[1]), a), 1)]), 0
        if t == "&":
            n = take()
            off = 0
            if n[0] == "@":
                return unary()
            if n == "(":
                n = take()
                take(")")
            if peek() == "[":
                take("[")
                off = 4 * int(take())
                take("]")
            return frozenset([(("addr", n), 1)]), off
        if t.isdigit():
            return frozenset(), int(t)
        if not re.match(r"^[A-Za-z_]", t) or peek() in ("(", "["):
            raise Fail(e)
        x = env(t) if env and depth < 12 else None
        if isinstance(x, tuple):
            return x
        if x is not None:
            try:
                return lin(x, env, depth + 1)
            except Fail:
                pass
        return frozenset([(("var", t), 1)]), 0

    def total():
        x = unary()
        while peek() in ("+", "-"):
            sign = 1 if take() == "+" else -1
            x = add(x, unary(), sign)
        return x
    x = total()
    if pos[0] != len(toks):
        raise Fail(e)
    return x


def load4(a):
    if len(a[0]) == 1 and a[1] == 0:
        (k, f), = a[0]
        if f == 1 and k[0] == "addr":
            return frozenset([(("var", k[1]), 1)]), 0
    return frozenset([(("load", 4, a), 1)]), 0


def plus(a, n):
    return a[0], (a[1] + n) & 0xffffffff


def setof(n):
    m = re.match(r"^([at]\d+) = (.*);$", n.text or "") if n.kind == "stmt" else None
    return m and m.groups()


def storeof(n):
    """(type, address text, value) of a store through a pointer or to a word of a local."""
    m = re.match(r"^\(?\*\((?:volatile )?(int|float|unsigned char)\*\)(.*?)\)? = (.*);$", n.text or "") if n.kind == "stmt" else None
    return m and (m.group(1), _balanced(m.group(2)), m.group(3))


def _balanced(s):
    return s + ")" * (s.count("(") - s.count(")"))


def names(nodes):
    return re.findall(r"\b[A-Za-z_]\w*\b", "\n".join(degoto.emit(nodes)))


def isnull(cond):
    """(variable text, "==" or "!=") of a test against zero."""
    m = re.match(r"^\(*(.*?)\)* (==|!=) \(*(?:int\))?0\)*$", _CAST.sub("", cond or ""))
    return m and m.groups()


class Rewriter:
    def __init__(self, u):
        self.u, self.vecs, self.structs, self.pushes, self.empties = u, {}, [], 0, 0
        self.scan()

    def scan(self):
        self.defs = {}
        for _l, _i, n, _p in walk_nodes(self.u.body):
            for v in re.findall(r"\b([at]\d+) [-+*/&|^]?=(?!=)", " ".join(x for x in (n.text, n.cond) if x)):
                s = setof(n)
                self.defs.setdefault(v, []).append(s[1] if s and s[0] == v else None)
            for x in (n.text, n.cond):
                for v in re.findall(r"\b([at]\d+)(?:\+\+|--)|(?:\+\+|--)([at]\d+)\b", x or ""):
                    self.defs.setdefault(v[0] or v[1], []).append(None)
        # what is written more than once, or through its address: a copy made before is another value than the name later
        self.moving = {v for v, d in self.defs.items() if len(d) > 1 or v[0] == "a"} | \
            set(re.findall(r"&\(?(a\d+)\b", "\n".join(degoto.emit(self.u.body))))

    def env(self, name):
        """What a temporary with one definition holds, loads and all."""
        d = self.defs.get(name)
        if not (_TEMP.match(name) and d and len(d) == 1 and d[0]) or re.search(r"FUN_|->|\?", d[0]) or \
                any(v in self.moving for v in re.findall(r"\b[at]\d+\b", re.sub(r"&\(?a\d+\b", "", d[0]))):
            return None
        return d[0]

    def steps(self, other=None):
        """(env, step): env for the statements of one way in turn; step(set) records what its variable holds from there."""
        now = {}

        def env(name):
            return now[name] if name in now else (other or self.env)(name)

        def step(x):
            v, e = setof(x)
            try:
                now[v] = lin(e, env)
            except Fail:
                now[v] = (frozenset([(("var", "%s at %d" % (v, id(x))), 1)]), 0)
        return env, step

    def plain(self, name):
        """The same, copies and sums only: safe to write anywhere."""
        x = self.env(name)
        return x if x and not _LOAD.search(x) and "[" not in x else None

    def fresh(self, lst, i):
        """An env for lst[i]: every variable set before it, with nothing between that can change memory (stores to
        locals are looked at apart), as what it holds; any other is its own value."""
        before = []
        while True:
            k = i - 1
            while k >= 0:
                x, s = lst[k], setof(lst[k])
                if not (s and not re.search(r"FUN_|->|\?|\(__", s[1]) or self.toword(x) and "FUN_" not in x.text and "->" not in x.text):
                    break
                before.append(x)
                k -= 1
            up = next((q[-1] for l, _j, _n, q in walk_nodes(self.u.body) if l is lst and q), None) if k < 0 else None
            if up is None or up[0].kind != "if" or re.search(r"FUN_|->|[^=!<>]=[^=]", up[0].cond or ""):
                break
            lst, i = up[2], next(j for j, y in enumerate(up[2]) if y is up[0])
        env, step = self.steps(self.plain)
        for x in reversed(before):
            if setof(x):
                step(x)
        return env

    def write(self, a, inside=()):
        """An address as text, from names that do not change (or temporaries set before the push)."""
        out = []
        for (k, f) in sorted(a[0], key=repr):
            if f != 1 or k[0] == "load":
                raise Fail("not written")
            if k[1] in inside:
                raise Fail("set inside")
            out.append("(int)&%s" % k[1] if k[0] == "addr" else "(int)(%s)" % k[1])
        off = a[1] - (1 << 32) if a[1] >> 31 else a[1]
        if off or not out:
            out.append("%d" % off)
        return " + ".join(out)

    # --- the way with room -------------------------------------------------------------------------------------------
    def room(self, n, E, V):
        """(element size, [(offset, type, value)], ctor or None, addref slot or None, rest behind the copy, the null
        way's rest or None, nodes used)."""
        env, step = self.steps()
        k, nodes, size = 0, n.then, None
        while k < len(nodes) and size is None:
            st = storeof(nodes[k])
            if st:
                if lin(st[1], env) != plus(V, 4):
                    raise Fail("another store")
                v = lin(st[2], env)
                if v[0] != E[0] or not 4 <= v[1] - E[1] <= 4096:
                    raise Fail("end")
                size = v[1] - E[1]
            elif not setof(nodes[k]) or "FUN_" in nodes[k].text:
                raise Fail("before the end")
            else:
                step(nodes[k])
            k += 1
        t = nodes[k] if k < len(nodes) else None
        z = isnull(t.cond) if t is not None and t.kind == "if" and not t.els else None
        if size is None or size % 4 or not z or lin(z[0], env) != E:
            raise Fail("no null test")
        if z[1] == "!=":
            inner, null = t.then, nodes[k + 1:] or None
        else:
            inner, null = nodes[k + 1:], t.then
            if degoto.falls(null):
                raise Fail("null way")
        words, j, ctor, last, val = [], 0, None, 0, None
        for j, x in enumerate(inner):
            st, s = storeof(x), setof(x)
            if st:
                a = lin(st[1], env)
                if a[0] != E[0] or not 0 <= a[1] - E[1] < size:
                    break
                words.append((a[1] - E[1], st[0], lin(st[2], env)))
                val = _CAST.sub("", st[2]).strip("()")
                last = j + 1
            elif s:
                if "FUN_" in x.text or "->" in x.text:
                    break
                step(x)
            else:
                c = re.match(r"^memcpy\(\(void\*\)(.*), \(const void\*\)(.*), \(unsigned int\)\(\(int\)(\d+)\)\);$", x.text or "")
                if c and not words and int(c.group(3)) == size and lin(c.group(1), env) == E:
                    src, last = lin(c.group(2), env), j + 1
                    words = [(o, "int", load4(plus(src, o))) for o in range(0, size, 4)]
                    break
                m = re.match(r"^\(\((C_\w+)\*\)(.*)\)->(FUN_\w+)\(\(unsigned int\)(.*)\);$", x.text or "") if x.kind == "stmt" else None
                if m and not words and "," not in m.group(4) and lin(m.group(2), env) == E:
                    ctor, last = (m.group(1), m.group(3), lin(m.group(4), env)), j + 1
                break
        if not words and not ctor or len({o for o, _t, _v in words}) != len(words):
            raise Fail("no copy")
        rest, ref = inner[last:], None
        if size == 4 and words:
            rest, ref = self.addref(rest, words[0][2], env)
        return size, words, ctor, ref, rest, null, val

    def addref(self, rest, v, env):
        """`if (v) v->sK();` behind the copy (or `if (!v) LEAVE; v->sK();`, or the call alone where v is known not to be
        0): (rest, (slot, class, the leaving nodes))."""
        def call(ns):
            ns = list(ns)
            while ns and setof(ns[0]) and self.env(setof(ns[0])[0]):
                ns.pop(0)
            m = re.match(r"^\(\((il2c_vc\d+)\*\)(.*)\)->s(\d+)\(\);$", ns[0].text or "") if ns and ns[0].kind == "stmt" else None
            try:
                return m and lin(m.group(2), env) == v and (int(m.group(3)), m.group(1), ns[1:])
            except Fail:
                return None
        k = 0
        while k < len(rest) and setof(rest[k]) and self.env(setof(rest[k])[0]):
            k += 1
        c = call(rest[k:])
        if c:
            return c[2], (c[0], c[1], None)
        t = rest[k] if k < len(rest) else None
        z = isnull(t.cond) if t is not None and t.kind == "if" and not t.els else None
        try:
            if not z or lin(z[0], env) != v:
                return rest, None
        except Fail:
            return rest, None
        if z[1] == "!=":
            c = call(t.then)
            return (rest[k + 1:], (c[0], c[1], None)) if c and not c[2] else (rest, None)
        c = call(rest[k + 1:])
        return (c[2], (c[0], c[1], t.then)) if c and not degoto.falls(t.then) else (rest, None)

    # --- the same code behind both ways -------------------------------------------------------------------------------
    def same(self, a, b):
        """Two statement lists that do the same up to the names of their temporaries."""
        def text(ns):
            local = {}
            out = []
            ns = copy.deepcopy(ns)
            for x in ns:
                s = setof(x)
                if s and len(self.defs.get(s[0], ())) == 1 and re.match(r"^[\w() ]+$", s[1]) and not re.search(r"\b(?:true|false)\b", s[1]):
                    local[s[0]] = _CAST.sub("", s[1]).strip("()")
                    continue
                out += degoto.emit([x])
            t = "\n".join(out)
            for _r in range(6):
                t = re.sub(r"\bt\d+\b", lambda m: local.get(m.group(0), m.group(0)), t)
            t = re.sub(r"\s+", " ", re.sub(r"[()]", " ", re.sub(r"\((?:unsigned )?(?:int|char|bool)\*?\)", "", t)))
            ren = {}
            return re.sub(r"\bt\d+\b", lambda m: ren.setdefault(m.group(0), "T%d" % len(ren)) if m.group(0) in own else m.group(0), t)
        own = {setof(x)[0] for ns in (a, b) for _l, _i, x, _p in walk_nodes(ns) if setof(x)}
        return text(a) == text(b)

    # --- one place ----------------------------------------------------------------------------------------------------
    def push(self, lst, i, n):
        """The if at lst[i] as a push_back. Where the way with room leaves, the rest of the list is the other way."""
        if n.els or not n.then or degoto.falls(n.then):
            return self.place(lst, i, n)
        rest = lst[i + 1:]
        n.els, lst[i + 1:] = list(rest), []
        try:
            self.place(lst, i, n)
        except Fail:
            n.els, lst[i + 1:] = [], rest
            raise

    def place(self, lst, i, n):
        m = re.match(r"^\(unsigned int\)(.*) < \(unsigned int\)(.*)$", n.cond or "")
        if not m or not n.els:
            raise Fail("not the test")
        env = self.env
        C = lin(m.group(2), lambda x: self.env(x))
        if len(C[0]) != 1 or C[1]:
            raise Fail("capacity")
        (k, f), = C[0]
        if f != 1 or k[0] != "load" or k[1] != 4:
            raise Fail("capacity")
        V = plus(k[2], -8)
        end = _CAST.sub("", m.group(1)).strip("()")
        now = self.fresh(lst, i)
        a, c = lin(m.group(1), now), lin(m.group(2), now)
        (k, _f), = c[0] if len(c[0]) == 1 else [((None,), 0)]
        if (k[0] != "load" or a != load4(plus(k[2], -4))) and a != load4(plus(V, 4)) and not self.mirrored(n, end, load4(plus(V, 4))):
            raise Fail("end not fresh")
        E = lin(m.group(1), env)
        size, words, ctor, ref, r1, null, val = self.room(n, E, V)
        # the way without room: sets, the call, what is left
        j = next((q for q, x in enumerate(n.els) if "FUN_" in (x.text or "") or not setof(x) and not self.toword(x)), None)
        pre = [x for x in n.els[:j] if not setof(x)]
        env, step = self.steps()
        for x in n.els[:j or 0]:
            if setof(x):
                step(x)
        g = re.match(r"^\(\((C_\w+)\*\)(.*?)\)->(FUN_\w+)\(\(unsigned int\)(.*), \(unsigned int\)(.*)\);$", n.els[j].text or "") \
            if j is not None and n.els[j].kind == "stmt" else None
        if not g or lin(g.group(2), env) != V or lin(g.group(4), env) != E:
            raise Fail("no grow call")
        inside = {setof(x)[0] for _l, _i, x, _p in walk_nodes([n]) if setof(x)}
        P = lin(g.group(5), env)
        if any(k_[0] == "load" for k_, _f in P[0]):
            P = lin(g.group(5), self.plain)
        inside -= {v for v, d in self.defs.items() if v in inside and len(d) > 1 and v == str(g.group(5)).strip("()")}
        ptext, vtext = self.write(P, inside), self.write(self.base(V, inside), inside)
        # the value copied is the one whose address the call gets
        if ctor:
            if ctor[2] != lin(g.group(5), env):
                raise Fail("another value")
        else:
            for off in range(0, size, 4):
                w = [x for x in words if x[0] == off]
                have = self.word(lst, i, P, off, n.els[:j])
                if not w:
                    if have is not None:
                        raise Fail("a word not copied")
                    continue
                v = w[0][2]
                if v != load4(plus(lin(g.group(5), env), off)) and v != load4(plus(P, off)) and (have is None or v != have):
                    raise Fail("another value")
        # what follows
        r3 = n.els[j + 1:]
        for x in r3:
            s = setof(x)
            try:
                if not s or not (s[0] == val and lin(s[1], None) == load4(P) or s[0] == end and lin(s[1], self.plain) == load4(plus(V, 4))):
                    break
            except Fail:
                break
        else:
            back, r3 = r3, []
        if r3:
            back = []
        tail = r3 + lst[i + 1:]
        for r in (r1, null):
            if r and not (not degoto.falls(r) and not degoto.falls(tail) and self.same(r, tail)):
                raise Fail("the rest differs")
        if ref and ref[2] is not None:                            # `if (!v) LEAVE`: what the code behind does with v == 0
            q = list(tail)
            while q and q[0].kind == "if" and not q[0].els and isnull(q[0].cond) and isnull(q[0].cond)[1] == "!=" and \
                    self.maybe(isnull(q[0].cond)[0]) in (self.maybe(val), load4(P)):
                q.pop(0)
            if not (self.same(ref[2], q) or not q and [x.kind for x in ref[2]] == ["break"] and self.last_in_loop(lst)):
                raise Fail("the null value's way differs")
        live = liveness(self.u)[0][id(n)]
        gone = {setof(x)[0] for _l, _i, x, _p in walk_nodes(n.then + n.els[:j]) if setof(x)} - {setof(x)[0] for x in r3 + back if setof(x)}
        if any(v in live for v in gone):
            raise Fail("a value used later")
        vec, el = self.vector(size, words, ctor, ref, g.group(1), g.group(3))
        bare = re.match(r"^\(int\)&(\w+)$", ptext)
        arg = bare.group(1) if bare and el == "int" and self.isint(bare.group(1)) else "*(%s*)(%s)" % (el, ptext)
        new = [N("stmt", text="((%s*)(%s))->push_back(%s);" % (vec, vtext, arg))]
        lst[i:i + 1] = pre + new + back + r3
        self.vecs[V] = (vec, vtext)
        self.pushes += 1

    def maybe(self, e):
        try:
            return e and lin(e, None)
        except Fail:
            return None

    def toword(self, x):
        """A store to a word of a local: it stands before the call without room, and may stand before the push."""
        st = storeof(x)
        return bool(st and re.match(r"^\(?&", st[1])) or bool(re.match(r"^v_\w+ = ", x.text or ""))

    def mirrored(self, n, end, want):
        """The end of a local vector kept in a variable too: both ways leave the variable and the word equal."""
        def last(ns, room):
            v = None
            for x in ns:
                s, st = setof(x), storeof(x)
                if s and s[0] == end:
                    v = s[1]
                if room and st and self.maybe(st[1]) is not None and load4(self.maybe(st[1])) == want:
                    return v and _CAST.sub("", st[2]).strip("()") == end
            return not room and v is not None and self.maybe(v) == want
        return all(k[0] == "var" for k, _f in want[0]) and last(n.then, True) and last(n.els or [], False)

    def base(self, V, inside):
        """V from names set before the push: loads in it stay behind the temporary that holds them."""
        if not any(k[0] == "load" for k, _f in V[0]):
            return V
        for t, d in self.defs.items():
            if len(d) == 1 and d[0] and _TEMP.match(t) and t not in inside and _LOAD.search(d[0]):
                try:
                    x = lin(t, self.env)
                except Fail:
                    continue
                if x[0] == V[0]:
                    return frozenset([(("var", t), 1)]), (V[1] - x[1]) & 0xffffffff
        raise Fail("the vector's address")

    def word(self, lst, i, P, off, more):
        """What the function last wrote to a local's word before lst[i] (None: nothing seen)."""
        if len(P[0]) != 1:
            return None
        (k, _f), = P[0]
        if k[0] != "addr":
            return None
        want = plus(P, off)
        alone = len(re.findall(r"(?<!\*\))(?<!\w)&\(?%s\b" % re.escape(k[1]), "\n".join(degoto.emit(self.u.body)))) <= 1
        moved = []
        for x in [y for y in more[::-1] if not setof(y)] + lst[:i][::-1]:
            m = re.match(r"^%s = (.*);$" % re.escape(k[1]), x.text or "") if x.kind == "stmt" and want[1] == 0 else None
            st = storeof(x)
            try:
                if m or st and lin(st[1], self.env) == want:
                    v = lin(m.group(1) if m else st[2], self.env)
                    text = "\n".join(moved)
                    return None if any(re.search(r"\b%s [-+*/&|^]?=(?!=)|&%s\b" % (a[1], a[1]), text) for a, _g in v[0] if a[0] == "var") \
                        or moved and any(a[0] == "load" for a, _g in v[0]) and re.search(r"FUN_|->|\) [-+]?= ", text) else v
            except Fail:
                return None
            t = "\n".join(degoto.emit([x]))
            if re.search(r"(?<!&)\b%s\b" % re.escape(k[1]), t) and not st or not alone and re.search(r"FUN_|->", t) or \
                    x.kind != "stmt" and not alone:
                return None
            moved.append(t)
        return None

    def isint(self, v):
        return any(re.match(r"^\s*(?:int|unsigned int) %s;$" % re.escape(v), d) for d in self.u.decls) or \
            bool(re.search(r"\bint %s\b[,)]" % re.escape(v), self.u.sig))

    def inloop(self, lst):
        for l, _i, _n, p in walk_nodes(self.u.body):
            if l is lst:
                return any(x[0].kind in ("do", "while", "for") for x in p)
        return False

    def last_in_loop(self, lst):
        for l, _i, _n, p in walk_nodes(self.u.body):
            if l is lst:
                return bool(p) and p[-1][0].kind in ("do", "while", "for") and (p[-1][0].cond or "").strip("()") in ("0", "(int)0")
        return False

    def vector(self, size, words, ctor, ref, cls, grow):
        """(vector struct, element type), declared once."""
        types = {o: ("float" if t == "float" else "int") for o, t, _v in words}
        if size == 4 and not ctor and not ref:
            el, decl = types[0], ""
        else:
            el = "il2c_el%d" % len(self.structs)
            if ctor:
                decl = "struct %s { char b[%d]; __forceinline %s(const %s& o) { ((%s*)this)->%s((unsigned int)&o); } };\n" % (
                    el, size, el, el, ctor[0], ctor[1])
            elif ref:
                decl = "struct %s { int p; __forceinline %s(const %s& o) : p(o.p) { if (p != 0) ((%s*)p)->s%d(); } };\n" % (
                    el, el, el, ref[1], ref[0])
            else:
                ws = range(0, size, 4)
                decl = "struct %s { %s };\n" % (el, " ".join("%s w%d;" % (types.get(o, "int"), o) for o in ws))
                if "float" in types.values():                     # c2 copies a plain struct as ints: this one copies by member
                    decl = decl.replace(" };", " __forceinline %s(const %s& o) : %s {} };" % (
                        el, el, ", ".join("w%d(o.w%d)" % (o, o) for o in ws if o in types)))
        key = (size, tuple(sorted(types.items())), ctor and ctor[:2], ref and ref[:1], grow)
        for k, v, e, _d in self.structs:
            if k == key:
                return v, e
        vec = "il2c_vec%d" % len(self.structs)
        decl += ("struct %s { %s* b; %s* e; %s* c;\n"
                 "    __forceinline bool empty() const { return b == e; }\n"
                 "    __forceinline void push_back(const %s& v) { if (e < c) { ::new((void*)e++) %s(v); } else "
                 "((%s*)this)->%s((unsigned int)e, (unsigned int)&v); } };\n" % (vec, el, el, el, el, el, cls, grow))
        self.structs.append((key, vec, el, decl))
        return vec, el

    def empty(self):
        for lst, i, n, _p in list(walk_nodes(self.u.body)):
            m = re.match(r"^([^<>?|]*) (==|!=) ([^<>?|]*)$", n.cond or "") if n.kind == "if" and "&&" not in n.cond else None
            if not m:
                continue
            try:
                now = self.fresh(lst, i)
                a, b = lin(m.group(1), now), lin(m.group(3), now)
            except Fail:
                continue
            for V, (vec, vtext) in self.vecs.items():
                if {a, b} == {load4(V), load4(plus(V, 4))}:
                    used = set(re.findall(r"\bt\d+\b", vtext))
                    if used:                                      # its address may not be known here yet
                        continue
                    n.cond = "%s((%s*)(%s))->empty()" % ("!" if m.group(2) == "!=" else "", vec, vtext)
                    self.empties += 1
                    break

    def clean(self):
        """Temporaries only the rewritten code read."""
        while True:
            seen = names(self.u.body)
            hit = False
            for lst, i, n, _p in list(walk_nodes(self.u.body)):
                s = setof(n)
                if s and s[0][0] == "t" and seen.count(s[0]) == 1 and not re.search(r"FUN_|->|\?|=|\(__|volatile", s[1]):
                    del lst[i]
                    hit = True
                    break
            if not hit:
                return

    def run(self):
        done = True
        while done:
            done = False
            for lst, i, n, _p in list(walk_nodes(self.u.body)):
                if n.kind != "if":
                    continue
                try:
                    self.push(lst, i, n)
                except Fail as ex:
                    WHY.append(str(ex))
                    continue
                self.scan()
                done = True
                break
        return self.pushes


WHY = []            # why the last text's candidates were left alone
_NEW = "inline void* operator new(unsigned int, void* p) throw() { return p; }\n"


def rewrite(text, empties=True):
    """(new text, push_back()s written, empty()s written), or None where there is no push_back."""
    WHY[:] = []
    if "FUN_" not in text or " < (unsigned int)" not in text or "il2c_vec0" in text:
        return None
    try:
        u = Unit(text)
    except degoto.Fail as ex:
        WHY.append(str(ex))
        return None
    r = Rewriter(u)
    if not r.run():
        return None
    if empties:
        r.empty()
    r.clean()
    new = "" if re.search(r"operator new\((?:unsigned int|size_t), void ?\*", re.sub(r"(?s)struct \w+ \{.*?\n\};", "", u.head)) or \
        "#include <new>" in u.head else _NEW
    u.head += new + "".join(d for _k, _v, _e, d in r.structs) + "\n"
    return u.text(), r.pushes, r.empties


def direct(text):
    """`t = e; v = t;` with t read nowhere else: `v = e;` (a value whose address push_back takes was one variable)."""
    def sub(m):
        return "%s%s = %s;\n" % (m.group(1), m.group(4), m.group(3)) if len(re.findall(r"\b%s\b" % m.group(2), text)) == 3 else m.group(0)
    return re.sub(r"(?m)^( +)(t\d+) = (.*);\n +(v_l\d+) = (?:\(int\))?\(?\2\)?;\n", sub, text)


def variants(vs, have, limit=3):
    """[(name, text)]: the first readings with their push_backs written so, then with every temporary they leave folded."""
    import foldtmp
    out = []
    for name, t in vs:
        try:
            got = rewrite(t)
        except (Fail, degoto.Fail):
            continue
        if not got:
            continue
        for tag, x in (("+push", got[0]), ("+push+direct", direct(got[0])), ("+push+fold", foldtmp.fold(direct(got[0]), "all"))):
            if x not in have:
                have.add(x)
                out.append((name + tag, x))
        limit -= 1
        if not limit:
            break
    return out
