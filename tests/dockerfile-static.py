#!/usr/bin/env python3
"""Static checks for the Dockerfile and the container build context.

Run: python3 tests/dockerfile-static.py
"""

import json
import pathlib
import re
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
problems: list[str] = []

# --- stage structure -------------------------------------------------------
# A search-and-replace once turned a comment into a real instruction that
# copied from a stage that did not exist yet; the build failed only at the end.

dockerfile_text = (REPO / "Dockerfile").read_text()
stages: list[str] = []
current = ""
seen: dict[str, int] = {}

for number, raw in enumerate(dockerfile_text.split("\n"), start=1):
    line = raw.strip()
    if not line or line.startswith("#"):
        continue

    match = re.match(r"FROM\s+(\S+)(?:\s+AS\s+(\S+))?", line, re.I)
    if match:
        image, name = match.groups()
        current = name or f"stage-{len(stages)}"
        stages.append(current)
        seen[current] = number
        # Base images are referenced with a version, never only "latest".
        if ":" not in image or image.endswith(":latest"):
            problems.append(f"line {number}: base image without a version: {image}")
        if "--platform" in line:
            problems.append(f"line {number}: fixed platform; the image is built natively")
        continue

    if not current:
        problems.append(f"line {number}: instruction before the first FROM: {line[:60]}")
        continue

    copy = re.match(r"COPY\s+(?:--\S+\s+)*--from=(\S+)\s+(?:--\S+\s+)*(.*)$", line, re.I)
    if copy:
        source, arguments = copy.groups()
        parts = arguments.split()
        rest = " ".join(parts[2:]) if len(parts) > 2 else ""
        if source not in seen:
            problems.append(f"line {number}: COPY --from={source} - no such stage")
        elif stages.index(source) >= stages.index(current):
            problems.append(f"line {number}: COPY --from={source} in stage {current} - "
                            "the source stage does not come first")
        # Trailing words after source and target usually come from a comment
        # that was cut in half.
        if rest.strip():
            problems.append(f"line {number}: unexpected text after COPY: {rest.strip()[:40]}")

# --- only what an image needs ---------------------------------------------
# Tests, linters and static analysis run before delivery in the development
# environment. In the image build they only make every rebuild longer.

commands = "\n".join(l for l in dockerfile_text.splitlines() if not l.lstrip().startswith("#"))
forbidden = {
    r"\bgo\s+test\b": "go test",
    r"\bgo\s+vet\b": "go vet",
    r"\bgofmt\b": "gofmt",
    r"\bgolangci": "golangci-lint",
    r"\bsvelte-check\b": "svelte-check",
    r"\bnpm\s+(run\s+)?(test|check|lint)\b": "npm test/check/lint",
    r"\bvitest\b": "vitest",
    r"\bgo\s+mod\s+tidy\b": "go mod tidy (changes dependencies during the build)",
    r"\bnpm\s+install\b": "npm install (ignores the lockfile; use npm ci)",
}
for pattern, label in forbidden.items():
    if re.search(pattern, commands):
        problems.append(f"Dockerfile: runs {label}")

if not re.search(r"\bnpm\s+ci\b", commands):
    problems.append("Dockerfile: dependencies are not installed with npm ci")

# The npm build script must not hide static analysis either.
package = json.loads((REPO / "web" / "package.json").read_text())
build_script = package.get("scripts", {}).get("build", "")
if re.search(r"svelte-check|vitest|eslint|tsc\b", build_script):
    problems.append(f"web/package.json: build script runs analysis: {build_script}")

if not (REPO / "web" / "package-lock.json").is_file():
    problems.append("web/package-lock.json is missing")

# Tests must stay out of the build context.
dockerignore = (REPO / ".dockerignore").read_text().split()
for entry in ("tests", "**/*_test.go"):
    if entry not in dockerignore:
        problems.append(f".dockerignore: {entry} is not excluded")

# --- secrets the runtime user cannot read ----------------------------------
# The test lab once created its master key with chmod 400. The container runs
# as uid 65532, the script as root: the file existed and was unreadable.

for script in sorted(REPO.rglob("*.sh")):
    if "node_modules" in script.parts:
        continue
    src = script.read_text()
    relative = script.relative_to(REPO)
    for match in re.finditer(r"chmod\s+(400|600)\s+\"?\$\{?(\w+)\}?\"?", src):
        mode, variable = match.group(1), match.group(2)
        assignment = re.search(r"%s=\"?[^\"\n]*?/([\w.-]+)\"?" % re.escape(variable), src)
        if not assignment:
            continue
        filename = assignment.group(1)
        for candidate in REPO.rglob("*.yml"):
            if "node_modules" in candidate.parts:
                continue
            if re.search(r"%s:/run/secrets" % re.escape(filename), candidate.read_text()):
                problems.append(f"{relative}: chmod {mode} on {filename}, which a container "
                                "reads as a secret - the runtime user cannot open it")
                break

for problem in problems:
    print(problem)
print(f"{len(problems)} problems. Stages: {', '.join(stages)}")
sys.exit(1 if problems else 0)
