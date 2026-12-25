"""Regenerate an illustrative terminal frame from real synthetic CLI output."""
import html
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
COMMAND = "relicgate examples/release --policy examples/policies/strict-release.json"


def main() -> None:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src")
    result = subprocess.run([sys.executable, "-m", "relicgate", "examples/release", "--policy",
                             "examples/policies/strict-release.json"], cwd=ROOT, env=env,
                            check=True, capture_output=True, text=True)
    lines = ["$ " + COMMAND, *result.stdout.splitlines()]
    svg = ['<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="260" viewBox="0 0 1200 260">',
           '<title>Captured synthetic fixture CLI output</title>',
           '<rect width="1200" height="260" rx="18" fill="#10263B"/>',
           '<circle cx="34" cy="30" r="7" fill="#EF7777"/><circle cx="58" cy="30" r="7" fill="#E1C172"/><circle cx="82" cy="30" r="7" fill="#70E0B3"/>',
           '<text x="112" y="36" fill="#AFC6D6" font-size="17" font-family="monospace">Actual synthetic fixture output · offline</text>']
    for i, line in enumerate(lines):
        color = "#E2F0FA" if i == 0 else "#70E0B3"
        svg.append(f'<text x="30" y="{90 + i * 35}" fill="{color}" font-size="19" font-family="monospace">{html.escape(line)}</text>')
    svg.append("</svg>")
    (ROOT/"assets/demo.svg").write_text("\n".join(svg)+"\n", encoding="utf-8")


if __name__ == "__main__":
    main()
