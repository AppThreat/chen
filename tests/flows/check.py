#!/usr/bin/env python3
"""Checks the data flows that atom reports with this chen. See README.md beside this file.

  check.py cases --atom DIR                 the small programs in cases/, each with its expected flows
  check.py compare --base DIR --new DIR     the projects of projects.json, on two builds of atom

DIR is an unpacked atom distribution, with bin/atom in it. No code of a project or of its packages is
run: the packages are installed without their scripts, and cdxgen only reads them.
"""

import argparse
import base64
import concurrent.futures
import fnmatch
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
CDXGEN = "@cdxgen/cdxgen@13.12.0"
PAIR = re.compile(r"^(\S+:\d+) -> (\S+:\d+)$")


class Failed(Exception):
    """atom stopped, ran out of time or wrote no slices."""


def reachables(atom, language, source, options=(), timeout=600, heap="4g"):
    """The flows atom reports for `source`, each a list of (file:line, code)."""
    launcher = Path(atom).resolve() / "bin" / ("atom.bat" if os.name == "nt" else "atom")
    with tempfile.TemporaryDirectory(prefix="flows-") as out:
        slices = Path(out) / "slices.json"
        command = [str(launcher), "reachables", "-l", language, "-o", str(Path(out) / "app.atom"),
                   "--slice-outfile", str(slices), *options, str(source)]
        env = dict(os.environ, JAVA_OPTS=f"-Dchen.cache.disabled=true -Xmx{heap}")
        try:
            run = subprocess.run(command, env=env, timeout=timeout, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True, errors="replace")
        except subprocess.TimeoutExpired as error:
            raise Failed(f"atom did not finish in {timeout} s") from error
        log = run.stdout
        trouble = next((line.strip() for line in log.splitlines()
                        if "StackOverflowError" in line or "OutOfMemoryError" in line), None)
        if trouble or run.returncode != 0 or not slices.exists():
            raise Failed(trouble or f"exit code {run.returncode}: " + " | ".join(log.splitlines()[-5:]))
        # a large result is split: slices.json, slices_1.json and so on
        flows = []
        for part in [slices, *sorted(Path(out).glob("slices_[0-9]*.json"))]:
            entries = json.loads(part.read_text(encoding="utf-8"))
            for entry in entries if isinstance(entries, list) else entries.get("reachables", []):
                nodes = [(f"{node.get('parentFileName', '')}:{node.get('lineNumber') or 0}".replace("\\", "/"),
                          node.get("code") or "") for node in entry["flows"]]
                if nodes:
                    flows.append(nodes)
        return flows


# ---- cases


def read_case(folder):
    case = {"name": folder.name, "folder": folder, "options": [], "report": [], "absent": [], "gap": []}
    for number, line in enumerate((folder / "expected.txt").read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        word, _, rest = line.partition(" ")
        if word == "language":
            case["language"] = rest.strip()
        elif word == "options":
            case["options"] = [str(folder / o) if (folder / o).is_file() else o for o in rest.split()]
        elif word in ("report", "absent", "gap") and PAIR.match(rest.strip()):
            case[word].append(rest.strip())
        else:
            raise SystemExit(f"{folder.name}/expected.txt:{number}: cannot read '{line}'")
    if "language" not in case or not case["report"]:
        raise SystemExit(f"{folder.name}/expected.txt needs a language and at least one flow to report")
    return case


def check_case(atom, case):
    try:
        flows = reachables(atom, case["language"], case["folder"], case["options"], timeout=180, heap="2g")
    except Failed as error:
        return [f"atom failed: {error}"], []
    found = {f"{flow[0][0]} -> {flow[-1][0]}" for flow in flows}
    problems = [f"lost   {pair}" for pair in case["report"] if pair not in found]
    problems += [f"false  {pair}" for pair in case["absent"] if pair in found]
    return problems, [pair for pair in case["gap"] if pair in found]


def cases(args):
    chosen = [read_case(f.parent) for f in sorted((HERE / "cases").glob("*/expected.txt"))]
    chosen = [case for case in chosen if fnmatch.fnmatch(case["name"], args.only)]
    if not chosen:
        raise SystemExit(f"no case is named {args.only}")
    bad = 0
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        for case, (problems, closed) in zip(chosen, pool.map(lambda c: check_case(args.atom, c), chosen)):
            print(f"{'FAIL' if problems else 'ok  '} {case['name']}")
            for problem in problems:
                print(f"       {problem}")
            for pair in closed:
                print(f"       now reported, so 'gap' can become 'report': {pair}")
            bad += bool(problems)
    print(f"{len(chosen) - bad} of {len(chosen)} cases pass, "
          f"with {sum(len(c['report']) for c in chosen)} flows to report and "
          f"{sum(len(c['absent']) for c in chosen)} that must stay absent")
    return bad == 0


# ---- projects


def add_packages(project, source):
    """Installs the npm packages of a project without running their scripts, and writes its SBOM.

    Both change what atom reports: the installed types tell it more about the calls, and the SBOM names
    the packages. The reports from users come from projects prepared this way.
    """
    def run(command, folder):
        done = subprocess.run(command, cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, errors="replace")
        if done.returncode != 0:
            raise SystemExit(f"{project['name']}: {Path(command[0]).name} failed\n{done.stdout[-2000:]}")

    npm, npx = shutil.which("npm"), shutil.which("npx")
    if not npm or not npx:
        raise SystemExit("npm and npx are needed to prepare the projects")
    for folder in project.get("npm", []):
        run([npm, "install", "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error"], source / folder)
    # run from outside the project, so that npx does not take a cdxgen the project brings along
    run([npx, "--yes", CDXGEN, "-t", project["sbom"], "--no-install-deps",
         "-o", str(source / "bom.json"), str(source)], source.parent)
    components = json.loads((source / "bom.json").read_text(encoding="utf-8")).get("components")
    if not components:
        raise SystemExit(f"{project['name']}: the SBOM names no packages")


def fetch(project, cache):
    """The sources of a project at its pinned version, with its packages and SBOM where it has them."""
    version = (project.get("commit") or project["integrity"])[-12:]
    target = cache / f"{project['name']}-{version}{'-sbom' if 'sbom' in project else ''}".replace("/", "_")
    if target.exists():
        return target
    cache.mkdir(parents=True, exist_ok=True)
    partial = Path(tempfile.mkdtemp(prefix="fetch-", dir=cache))
    if "commit" in project:
        for step in (["init", "-q"], ["remote", "add", "origin", project["git"]],
                     ["fetch", "-q", "--depth", "1", "origin", project["commit"]],
                     ["checkout", "-q", "FETCH_HEAD"]):
            subprocess.run(["git", "-C", str(partial), *step], check=True)
    else:
        with urllib.request.urlopen(project["tarball"], timeout=120) as response:
            data = response.read()
        algorithm, _, digest = project["integrity"].partition("-")
        if base64.b64encode(hashlib.new(algorithm, data).digest()).decode() != digest:
            raise SystemExit(f"{project['name']}: the tarball does not match its integrity")
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            archive.extractall(partial, filter="data")
    if "sbom" in project:
        add_packages(project, partial)
    partial.rename(target)
    return target


def missing(base, new):
    """The pairs of start and end that only `base` reports and that `new` reports in no other form.

    A pair is still there when a longer flow of `new` runs through its start and then its end, or
    when `new` reports the same end from another place on the old path.
    """
    ends = {(flow[0][0], flow[-1][0]) for flow in new}
    starts_of, visits = {}, {}
    for number, flow in enumerate(new):
        starts_of.setdefault(flow[-1][0], set()).add(flow[0][0])
        for position, (place, _) in enumerate(flow):
            first, last = visits.setdefault(place, {}).get(number, (position, position))
            visits[place][number] = (min(first, position), max(last, position))

    def is_inside(start, end):
        from_start, to_end = visits.get(start, {}), visits.get(end, {})
        return any(n in to_end and to_end[n][1] >= span[0] for n, span in from_start.items())

    lost = {}
    for flow in base:
        start, end = flow[0][0], flow[-1][0]
        if (start, end) in ends or is_inside(start, end):
            continue
        if starts_of.get(end, set()) & {place for place, _ in flow}:
            lost.pop((start, end), None)
            ends.add((start, end))
            continue
        lost.setdefault((start, end), (flow[0][1], flow[-1][1]))
    return lost


def read_accepted():
    """(project, start -> end pattern) of each loss that was looked at and is right."""
    rules, reason = [], None
    path = HERE / "accepted-losses.txt"
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.startswith("#"):
            reason = line
        elif not line.strip():
            reason = None
        elif reason is None:
            raise SystemExit(f"accepted-losses.txt:{number}: say why in a comment above the line")
        else:
            project, _, pattern = line.partition(" ")
            rules.append((project, pattern.strip()))
    return rules


def compare(args):
    projects = [p for p in json.loads((HERE / "projects.json").read_text(encoding="utf-8"))
                if fnmatch.fnmatch(p["name"], args.only)]
    if not projects:
        raise SystemExit(f"no project is named {args.only}")
    accepted, good = read_accepted(), True
    for project in projects:
        source = fetch(project, Path(args.cache).resolve())
        results, seconds, errors = {}, {}, {}

        def run(build, atom):
            began = time.monotonic()
            try:
                results[build] = reachables(atom, project["language"], source, timeout=args.timeout, heap=args.heap)
            except Failed as error:
                errors[build] = str(error)
            seconds[build] = round(time.monotonic() - began)

        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            for done in [pool.submit(run, "base", args.base), pool.submit(run, "new", args.new)]:
                done.result()
        times = f"{seconds['base']} s, now {seconds['new']} s"
        if "new" in errors:
            good = False
            print(f"FAIL {project['name']}: atom failed: {errors['new']} ({times})")
            continue
        if not results["new"]:
            good = False
            print(f"FAIL {project['name']}: no flow is reported ({times})")
            continue
        if "base" in errors:
            print(f"ok   {project['name']}: nothing to compare with, the base failed: {errors['base']} ({times})")
            continue
        lost = missing(results["base"], results["new"])
        open_losses = {pair: codes for pair, codes in lost.items()
                       if not any(name == project["name"] and fnmatch.fnmatch(f"{pair[0]} -> {pair[1]}", pattern)
                                  for name, pattern in accepted)}
        good = good and not open_losses
        print(f"{'FAIL' if open_losses else 'ok  '} {project['name']}: {len(results['base'])} flows, now "
              f"{len(results['new'])}; {len(open_losses)} lost, {len(lost) - len(open_losses)} accepted ({times})")
        for (start, end), codes in sorted(open_losses.items()):
            print(f"       lost   {start} -> {end}")
            print("              " + " -> ".join(repr(" ".join(code.split())[:70]) for code in codes))
        sys.stdout.flush()
    if not good:
        print("\nLook at each lost flow. If it was true, chen has to report it again. If it was false, add it "
              "to tests/flows/accepted-losses.txt with the reason.")
    return good


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    small = commands.add_parser("cases")
    small.add_argument("--atom", required=True)
    small.add_argument("--jobs", type=int, default=max(1, min(4, (os.cpu_count() or 2) // 2)))
    large = commands.add_parser("compare")
    large.add_argument("--base", required=True)
    large.add_argument("--new", required=True)
    large.add_argument("--cache", default=str(Path(tempfile.gettempdir()) / "chen-flow-projects"))
    large.add_argument("--timeout", type=int, default=600)
    large.add_argument("--heap", default="6g")
    for command in (small, large):
        command.add_argument("--only", default="*", help="a name, or a pattern such as 'py-*'")
    args = parser.parse_args()
    return 0 if (cases if args.command == "cases" else compare)(args) else 1


if __name__ == "__main__":
    sys.exit(main())
