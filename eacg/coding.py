"""Asynchronous coding jobs: one file per item in, one reviewable patch out.

Laptops only generate text. Nothing is executed or applied anywhere: a person
or CI reviews and tests the patch.
"""

import difflib
from pathlib import Path

from .security import sha

SYSTEM = ("You edit one source file. Reply with the complete updated file in a single fenced "
          "code block and nothing else. Change only what the instruction asks for.")


def build(instruction: str, paths, limit=4096):
    """Returns (items, max_tokens, manifest)."""
    items, manifest, largest = [], [], 0
    for path in paths:
        text = Path(path).read_text()
        largest = max(largest, len(text) // 3)
        manifest.append({"path": Path(path).as_posix(), "sha256": sha(text)})
        items.append({"messages": [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": f"Instruction: {instruction}\n\nFile: {path}\n"
                                        f"```\n{text}\n```"}]})
    needed = largest * 3 // 2 + 256
    if needed > limit:
        raise ValueError("a file is too long for one answer; split it or pick smaller files")
    return items, needed, manifest


def extract(answer: str):
    """The contents of the outermost code fence, or None."""
    lines = answer.splitlines()
    fences = [i for i, line in enumerate(lines) if line.startswith("```")]
    if len(fences) < 2:
        return None
    return "\n".join(lines[fences[0] + 1:fences[-1]]) + "\n"


def patch(manifest, results):
    """Returns (patch text, list of problems)."""
    out, problems = [], []
    for item, r in zip(manifest, results):
        path = item["path"]
        if r["status"] != "completed" or r["finish_reason"] == "length":
            problems.append(f"{path}: {r['error'] or 'answer incomplete'}")
            continue
        old = Path(path).read_text()
        if sha(old) != item["sha256"]:
            problems.append(f"{path}: changed since the job was submitted")
            continue
        new = extract(r["content"])
        if new is None:
            problems.append(f"{path}: the model did not return a code block")
            continue
        for line in difflib.unified_diff(old.splitlines(True), new.splitlines(True),
                                         f"a/{path}", f"b/{path}"):
            out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out), problems
