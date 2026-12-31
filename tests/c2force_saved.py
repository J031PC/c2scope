#!/usr/bin/env python3
"""Saved questions to the Rust engine of c2force.py and their answers (tests/data/c2force/saved.json.gz).

    uv run python tests/c2force_saved.py              # ask them again: every answer must be the saved one
    uv run python tests/c2force_saved.py --update     # take the engine's present answers (after a wanted change;
                                                      # prints what changed: read it before committing)

A question is a command of the engine with its JSON input. A search's saved entry also holds the trials it asked for
and the score each one got, so no compiler is needed. The inputs are generated ones and the committed test data."""
import gzip, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
SAVED = os.path.join(HERE, "data", "c2force", "saved.json.gz")


def ask(m, q):
    """The engine's answer to one saved question: parsed JSON, or {"error": text}."""
    if "trials" not in q:
        try:
            return json.loads(getattr(m, q["fn"])(*q["args"]))
        except ValueError as e:
            return {"error": str(e)}
    todo = list(q["trials"])

    def call(what, arg):
        if not todo or todo[0][0] != what or json.loads(todo[0][1]) != json.loads(arg):
            raise AssertionError("asked %s %s, saved %s" % (what, arg[:300], json.dumps(todo[:1])[:300]))
        return todo.pop(0)[2]
    try:
        r = json.loads(getattr(m, q["fn"])(*q["args"], call))
    except (AssertionError, ValueError) as e:
        return {"error": str(e)}
    return r if not todo else {"error": "%d saved trial(s) not asked for" % len(todo)}


def main():
    import c2force  # noqa: F401  (loads the engine)
    m = sys.modules["c2scope_py"]
    with gzip.open(SAVED, "rt") as f:
        qs = json.load(f)
    bad = 0
    for q in qs:
        got = ask(m, q)
        if got != q["answer"]:
            bad += 1
            if bad <= 5 or "-v" in sys.argv:
                print("CHANGED %s\n  asked %s\n  saved %s\n  now   %s" % (
                    q["what"], json.dumps(q["args"])[:600], json.dumps(q["answer"])[:600], json.dumps(got)[:600]))
            q["answer"] = got
    print("c2force_saved: %d of %d the same" % (len(qs) - bad, len(qs)))
    if "--update" in sys.argv and bad:
        write(qs)
        print("saved the new answers in %s" % os.path.relpath(SAVED))
        return 0
    return 1 if bad else 0


def write(qs):
    with open(SAVED, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, filename="") as f:
        f.write(json.dumps(qs, separators=(",", ":")).encode())


if __name__ == "__main__":
    sys.exit(main())
