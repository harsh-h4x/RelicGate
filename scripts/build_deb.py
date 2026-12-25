"""Build a local Debian package from RelicGate source, without networking."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.3.0"


def main() -> None:
    output = ROOT/"dist"
    output.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="relicgate-deb-") as tmp:
        stage = Path(tmp)/"stage"
        control = stage/"DEBIAN"
        control.mkdir(parents=True)
        (control/"control").write_text(
            f"Package: relicgate\nVersion: {VERSION}-1\nSection: utils\n"
            "Priority: optional\nArchitecture: all\nDepends: python3 (>= 3.10)\n"
            "Maintainer: RelicGate maintainers\n"
            "Description: Offline release evidence integrity verifier\n"
            " Verify staged SHA-256 manifests, required evidence and basic SBOM metadata.\n",
            encoding="utf-8")
        lib = stage/"usr/lib/python3/dist-packages/relicgate"
        shutil.copytree(ROOT/"src/relicgate", lib, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        launcher = stage/"usr/bin/relicgate"
        launcher.parent.mkdir(parents=True)
        launcher.write_text("#!/usr/bin/python3\nfrom relicgate.cli import main\nraise SystemExit(main())\n")
        launcher.chmod(0o755)
        doc = stage/"usr/share/doc/relicgate"
        doc.mkdir(parents=True)
        shutil.copyfile(ROOT/"LICENSE", doc/"copyright")
        shutil.copyfile(ROOT/"README.md", doc/"README.md")
        target = output/f"relicgate_{VERSION}-1_all.deb"
        env = os.environ.copy()
        env.setdefault("SOURCE_DATE_EPOCH", "1798243200")
        epoch = int(env["SOURCE_DATE_EPOCH"])
        for entry in [*stage.rglob("*"), stage]:
            os.utime(entry, (epoch, epoch), follow_symlinks=False)
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(stage), str(target)], check=True, env=env)


if __name__ == "__main__":
    main()
