"""Install a local release-shaped archive into an unrelated Go module."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import tempfile
import zipfile

source = Path(__file__).resolve().parents[1]
module = "github.com/assurrussa/laravel-go-audit"
version = "v0.0.0-audit.1"
downloads = Path(subprocess.check_output(["go", "env", "GOMODCACHE"], text=True).strip()) / "cache/download"

with tempfile.TemporaryDirectory(prefix="audit-consumer-") as temporary:
    root = Path(temporary)
    proxy = root / "proxy" / module / "@v"
    proxy.mkdir(parents=True)
    (proxy / "list").write_text(version + "\n")
    (proxy / (version + ".info")).write_text(
        json.dumps({"Version": version, "Time": "2026-12-12T20:00:00Z"})
    )
    shutil.copyfile(source / "go.mod", proxy / (version + ".mod"))
    with zipfile.ZipFile(proxy / (version + ".zip"), "w", zipfile.ZIP_DEFLATED) as archive:
        files = subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=source,
        ).decode().split("\0")
        for name in sorted(files):
            path = source / name
            if name and path.is_file() and not path.is_symlink():
                archive.write(path, f"{module}@{version}/{name}")

    # Only the packaged module and Go's verified dependency downloads are
    # available. Neither a local checkout nor a parent workspace may resolve it.
    consumer = root / "app"
    consumer.mkdir()
    (consumer / "go.mod").write_text(
        f"module example.org/audit-consumer\n\ngo 1.27.4\n\nrequire {module} {version}\n"
    )
    shutil.copyfile(source / "go.sum", consumer / "go.sum")
    shutil.copyfile(source / "examples/standalone/main.go", consumer / "main.go")
    env = dict(
        os.environ,
        GOWORK="off",
        GOFLAGS="",
        GOPROXY=(root / "proxy").as_uri() + "," + downloads.as_uri(),
        GONOPROXY="none",
        GONOSUMDB=module,
        GOCACHE=str(root / "build"),
        GOMODCACHE=str(root / "modules"),
    )

    def go(*args):
        return subprocess.check_output(["go", *args], env=env, text=True, cwd=consumer)

    go("mod", "tidy")
    installed = json.loads(go("list", "-m", "-json", module))
    if "Replace" in installed or installed["Version"] != version:
        raise RuntimeError("not using the candidate archive")
    dependencies = go("list", "-deps", ".").splitlines()
    if any(name.startswith("github.com/assurrussa/flint") for name in dependencies):
        raise RuntimeError("unexpected panel dependency")
    output = go("run", ".")
    expected = "record.updated service/catalog price=150\nrecord.created service/catalog price=100\n"
    if output != expected:
        raise RuntimeError(output)
    print(f"Independent consumer passed for {module}@{version}")
