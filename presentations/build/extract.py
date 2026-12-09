"""Pull fenced code blocks / tables from guides by heading (DESIGN §5.3).

Slides cannot drift from the guides: code is read at build time, and a
missing heading fails the build.
"""
import pathlib, re

ROOT = pathlib.Path(__file__).resolve().parents[2]  # repo root


def read(rel):
    return (ROOT / rel).read_text()


def section(rel, heading_substr):
    """Return markdown from the heading containing heading_substr to the next heading of same/higher level."""
    text = read(rel)
    lines = text.split("\n")
    start, level = None, None
    for i, ln in enumerate(lines):
        m = re.match(r"^(#{1,6})\s+(.*)$", ln)
        if m and heading_substr in m.group(2):
            start, level = i, len(m.group(1))
            break
    assert start is not None, f"heading not found: {heading_substr!r} in {rel}"
    end = len(lines)
    for j in range(start + 1, len(lines)):
        m = re.match(r"^(#{1,6})\s+", lines[j])
        if m and len(m.group(1)) <= level:
            end = j
            break
    return "\n".join(lines[start:end])


def first_code(rel, heading_substr):
    sec = section(rel, heading_substr)
    m = re.search(r"```(\w*)\n(.*?)```", sec, re.S)
    assert m, f"no fenced code block under {heading_substr!r} in {rel}"
    return m.group(2)


def md_table(rel, heading_substr, index=0):
    """Return (headers, rows) of the index-th markdown table under a heading."""
    sec = section(rel, heading_substr)
    tables, cur = [], []
    for ln in sec.split("\n"):
        if ln.strip().startswith("|"):
            cur.append([c.strip() for c in ln.strip().strip("|").split("|")])
        elif cur:
            tables.append(cur); cur = []
    if cur:
        tables.append(cur)
    assert len(tables) > index, f"table {index} not found under {heading_substr!r} in {rel}"
    t = tables[index]
    headers = t[0]
    rows = [r for r in t[1:] if not all(set(c) <= set("-: ") for c in r)]
    return headers, rows
