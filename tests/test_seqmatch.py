"""tools/seqmatch.py gives difflib's answers, x64metrics.lev the textbook edit distance, and icount's alignment and log
reading their saved ones (all four are in the Rust engine)."""
import difflib, hashlib, json, os, random, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import seqmatch, x64metrics


def pairs(seed, n):
    """Pairs like a listing and an edited copy of it, few distinct items (many ties), and unrelated ones."""
    r = random.Random(seed)
    for _ in range(n):
        k = r.choice((2, 5, 40))
        a = [("op%d" % r.randrange(k), r.randrange(3)) for _ in range(r.randrange(60))]
        b = [x for x in a if r.random() > .2]
        for _ in range(r.randrange(8)):
            b.insert(r.randrange(len(b) + 1), ("op%d" % r.randrange(k + 2), 0))
        yield a, b if r.random() < .8 else [("op%d" % r.randrange(k), 0) for _ in range(r.randrange(60))]


def distance(a, b):
    prev = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        cur = [i]
        for j, y in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (x != y)))
        prev = cur
    return prev[-1]


def digest(x):
    return hashlib.sha256(json.dumps(x, sort_keys=True).encode()).hexdigest()[:16]


def align_answers(icount):
    r = random.Random(2)
    ops = ["eax", "ecx", "al", "[esp+8]", "[esp+12]", "[eax+4]", "[ecx+4]", "A", "5"]

    def key():
        return (r.choice(("mov", "add", "cmp")),) + tuple(r.choice(ops) for _ in range(r.randrange(3)))
    out = []
    for _ in range(300):
        a = [key() for _ in range(r.randrange(40))]
        b = [x if r.random() < .7 else key() for x in a if r.random() > .1]
        ka, kb = ([r.choice(("load", "alu", None)) for _ in s] for s in (a, b))
        out += [icount.align(a, b), icount.align(a, b, ka, kb)]
    return out


def event_answers(icount):
    r = random.Random(3)
    out = []
    for _ in range(200):
        log = "".join(r.choice(("T I %d mov é\n" % r.randrange(5), "T I 1\r\n", "\n", "# thread 7\n", "# note\n",
                                'E 1 2 %d | "f" x\n' % r.randrange(5), "X 1 2 %d | 5\n" % r.randrange(5),
                                "E 1 2 %d\n" % r.randrange(5))) for _ in range(40))
        out += [icount.log_events(log, {1, 3, 4}, nm) for nm in (0, 2)]
    return out


class SeqmatchTests(unittest.TestCase):
    def test_same_as_difflib(self):
        for a, b in pairs(1, 600):
            x, y = seqmatch.SequenceMatcher(None, a, b, autojunk=False), difflib.SequenceMatcher(None, a, b, autojunk=False)
            self.assertEqual(x.get_opcodes(), y.get_opcodes())
            self.assertEqual(x.get_matching_blocks(), y.get_matching_blocks())
            self.assertEqual(x.ratio(), y.ratio())
            self.assertEqual(x.find_longest_match(0, len(a), 0, len(b)), y.find_longest_match(0, len(a), 0, len(b)))

    def test_lev(self):
        for a, b in pairs(4, 300):
            a, b = [x[0] for x in a], [x[0] for x in b]
            self.assertEqual(x64metrics.lev(a, b), distance(a, b))

    def test_icount_align(self):
        import icount
        self.assertEqual(digest(align_answers(icount)), "69936120c11d9c4c")

    def test_icount_events(self):
        import icount
        self.assertEqual(digest(event_answers(icount)), "603f86bc12b46a0b")


if __name__ == "__main__":
    unittest.main()
