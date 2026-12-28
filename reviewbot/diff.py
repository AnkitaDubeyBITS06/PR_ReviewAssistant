"""Parse a unified diff and split changed files by risk."""
import re

RISKY = re.compile(r"(auth|login|passw|token|secret|crypt|sql|execute|subprocess|eval|pickle|yaml|requests|verify|upload|open\()", re.I)


def parse(diff: str) -> dict[str, dict[int, str]]:
    """Return {path: {new_line_number: added_text}}.

    Counts the lines each hunk promises (@@ -a,OLD +b,NEW @@), so a deleted
    line that happens to start with "-- " is never mistaken for a file header.
    """
    files, path, line, old_left, new_left = {}, None, 0, 0, 0
    for raw in diff.splitlines():
        if old_left > 0 or new_left > 0:          # inside a hunk: every line is content
            if raw.startswith("+"):
                if path in files:
                    files[path][line] = raw[1:]
                line += 1
                new_left -= 1
            elif raw.startswith("-"):
                old_left -= 1
            elif raw.startswith(" ") or raw == "":
                line += 1
                old_left -= 1
                new_left -= 1
            continue                               # "\ No newline at end of file" etc.
        if raw.startswith("+++ "):
            path = raw[4:].removeprefix("b/")
            if path != "/dev/null":
                files[path] = {}
        elif m := re.match(r"@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", raw):
            old_left = int(m.group(1) or 1)
            line = int(m.group(2))
            new_left = int(m.group(3) or 1)
    return files


def split_by_risk(files):
    high, normal, skipped = [], [], []
    for path, lines in files.items():
        if not lines or path.endswith((".md", ".txt", ".lock", ".png", ".svg")):
            skipped.append(path)
        elif RISKY.search(path + "\n" + "\n".join(lines.values())):
            high.append(path)
        else:
            normal.append(path)
    return high, normal, skipped
