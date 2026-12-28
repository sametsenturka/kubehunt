#!/usr/bin/env python3
"""Idempotently create milestones, labels, and issues for KubeHunt's cloud-scanning backlog.

Safe defaults:
  - Dry-run unless you pass --apply explicitly.
  - Reads token from GITHUB_TOKEN env var or `git credential fill` in memory only; never prints token.
  - Matches existing issues by `<!-- kubehunt-backlog-key: KEY -->` marker across ALL states (open + closed)
    so re-running never creates duplicate issues, even after an issue was closed.

Run from anywhere:
  python -I docs/standards/cloud-kubernetes-scanning/pm/create-github-issues.py --dry-run
  python -I docs/standards/cloud-kubernetes-scanning/pm/create-github-issues.py --apply --only F0
  python -I docs/standards/cloud-kubernetes-scanning/pm/create-github-issues.py --apply
"""
import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.github.com"


def get_token() -> str:
    env_tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if env_tok:
        return env_tok
    proc = subprocess.run(
        ["git", "credential", "fill"],
        input="protocol=https\nhost=github.com\n\n",
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise SystemExit("git credential fill failed; set GITHUB_TOKEN env var with repo scope.")
    for line in proc.stdout.splitlines():
        if line.startswith("password="):
            tok = line[len("password="):].strip()
            if tok:
                return tok
    raise SystemExit("No github.com credential found in git credential manager; set GITHUB_TOKEN.")


class GitHub:
    def __init__(self, token: str):
        self.token = token

    def request(self, method: str, path: str, body=None):
        url = path if path.startswith("http") else API + path
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "kubehunt-pm-backlog",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:1000]
            raise SystemExit(f"GitHub API {method} {path} failed: HTTP {exc.code}: {detail}") from None

    def paginate(self, path: str):
        page = 1
        while True:
            sep = "&" if "?" in path else "?"
            items = self.request("GET", f"{path}{sep}per_page=100&page={page}")
            if not items:
                break
            for item in items:
                yield item
            if len(items) < 100:
                break
            page += 1


def filter_items(data, only_arg: str | None):
    if not only_arg:
        return data["issues"]
    tokens = [t.strip() for t in only_arg.split(",") if t.strip()]
    chosen = []
    for issue in data["issues"]:
        if issue["key"] in tokens or issue["epic"] in tokens or any(issue["key"].startswith(t + "-") for t in tokens):
            chosen.append(issue)
    # Include transitive dependencies so created issues never point at missing blockers silently.
    by_key = {i["key"]: i for i in data["issues"]}
    have = {i["key"] for i in chosen}
    stack = list(have)
    while stack:
        k = stack.pop()
        for dep in by_key[k]["depends_on"]:
            if dep not in have:
                have.add(dep)
                chosen.append(by_key[dep])
                stack.append(dep)
    order = [i["key"] for i in data["issues"]]
    chosen.sort(key=lambda i: order.index(i["key"]))
    return chosen


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--apply", action="store_true", help="Actually create/update on GitHub (default: dry-run).")
    parser.add_argument("--dry-run", action="store_true", help="Explicitly dry-run (default).")
    parser.add_argument("--update", action="store_true", help="Update body/labels/milestone of existing open issues matching marker.")
    parser.add_argument("--only", help="Comma-separated epic IDs (F0,F1) or issue keys (F0-01) to create (dependencies auto-included).")
    parser.add_argument("--repo", help="Override owner/repo (default from backlog.json).")
    args = parser.parse_args()

    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "backlog.json"), encoding="utf-8") as f:
        data = json.load(f)

    repo = args.repo or data["repo"]
    selected = filter_items(data, args.only)

    print(f"Target repo: {repo}")
    print(f"Mode: {'APPLY (writes to GitHub)' if args.apply and not args.dry_run else 'DRY-RUN (no network writes)'}")
    print(f"Milestones in backlog: {len(data['milestones'])} | Issues selected: {len(selected)}")
    for i in selected:
        print(f"  {i['key']} [{i['milestone']}] {i['title']} (deps: {', '.join(i['depends_on']) or '-'})")

    if not args.apply or args.dry_run:
        return

    gh = GitHub(get_token())

    # Ensure labels exist (create missing only; leave existing colors/names untouched).
    existing_labels = {l["name"] for l in gh.paginate(f"/repos/{repo}/labels")}
    for label in data["labels"]:
        if label["name"] not in existing_labels:
            gh.request("POST", f"/repos/{repo}/labels", label)
            existing_labels.add(label["name"])
            print(f"Created label: {label['name']}")

    # Ensure milestones exist (reuse by exact title across open+closed).
    ms_map = {}
    for m in gh.paginate(f"/repos/{repo}/milestones?state=all"):
        ms_map[m["title"]] = m["number"]
    for m in data["milestones"]:
        if m["title"] not in ms_map:
            made = gh.request("POST", f"/repos/{repo}/milestones", {"title": m["title"], "description": m["description"], "state": "open"})
            ms_map[m["title"]] = made["number"]
            print(f"Created milestone #{made['number']}: {m['title']}")

    # Map all existing issues (open and closed, excluding PRs) by marker and by exact title.
    marker_map, title_map = {}, {}
    for issue in gh.paginate(f"/repos/{repo}/issues?state=all"):
        if "pull_request" in issue:
            continue
        title_map.setdefault(issue["title"], issue["number"])
        body = issue.get("body") or ""
        for line in body.splitlines():
            line = line.strip()
            if line.startswith("<!-- kubehunt-backlog-key:") and line.endswith("-->"):
                key = line[len("<!-- kubehunt-backlog-key:"):-3].strip()
                marker_map[key] = (issue["number"], issue.get("state", "open"))

    key_to_number = dict({k: v[0] for k, v in marker_map.items()})
    created, skipped, updated = 0, 0, 0

    for issue in selected:
        key = issue["key"]
        body = issue["body"]
        if issue["depends_on"]:
            refs = []
            for dep in issue["depends_on"]:
                if dep in key_to_number:
                    refs.append(f"#{key_to_number[dep]}")
                else:
                    refs.append(f"`{dep}` (not created yet)")
            body += "\n\n## Blocking dependencies on GitHub\nDepends on: " + ", ".join(refs) + "\n"

        ms_num = ms_map[data_ms_title(data, issue["milestone"])]
        labels = sorted(set(issue["labels"]))
        ms_title = data_ms_title(data, issue["milestone"])

        if key in marker_map or issue["title"] in title_map:
            num, state = marker_map.get(key, (title_map.get(issue["title"]), "open"))
            if args.update and state == "open":
                gh.request("PATCH", f"/repos/{repo}/issues/{num}", {
                    "title": issue["title"],
                    "body": body,
                    "labels": labels,
                    "milestone": ms_num,
                })
                updated += 1
                print(f"Updated #{num}: {issue['title']}")
            else:
                skipped += 1
                print(f"Skipped existing #{num} ({state}): {issue['title']}")
            key_to_number[key] = num
            continue

        made = gh.request("POST", f"/repos/{repo}/issues", {
            "title": issue["title"],
            "body": body,
            "labels": labels,
            "milestone": ms_num,
        })
        key_to_number[key] = made["number"]
        created += 1
        print(f"Created #{made['number']}: {issue['title']} ({ms_title})")

    print(f"\nDone: created={created}, updated={updated}, skipped={skipped}.")
    print(f"Issues page: https://github.com/{repo}/issues?q=label%3Acloud-scan")


def data_ms_title(data, key: str) -> str:
    for m in data["milestones"]:
        if m["key"] == key:
            return m["title"]
    raise KeyError(key)


if __name__ == "__main__":
    main()
