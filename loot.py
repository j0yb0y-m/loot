import json
import os
import re
import shutil
import subprocess
import sys
import shlex
import tarfile
import threading
import time
import urllib.request
import urllib.error
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

try:
    import distro
except ImportError:
    distro = None

# ── Known tools database (avoids wrong registry matches) ──────────────────
KNOWN_TOOLS = {
    "bloodhound":    ("github-release", "BloodHoundAD/BloodHound"),
    "hashcat":       ("dnf", "hashcat"),
    "hashcat-legacy":("git", "hashcat/hashcat-legacy"),
    "john":          ("dnf", "john"),
    "john-jumbo":    ("git", "openwall/john"),
    "ffuf":          ("go", "github.com/ffuf/ffuf"),
    "gobuster":      ("go", "github.com/OJ/gobuster/v3"),
    "nuclei":        ("go", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei"),
    "subfinder":     ("go", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder"),
    "httpx":         ("go", "github.com/projectdiscovery/httpx/cmd/httpx"),
    "naabu":         ("go", "github.com/projectdiscovery/naabu/v2/cmd/naabu"),
    "feroxbuster":   ("cargo", "feroxbuster"),
    "rustscan":      ("cargo", "rustscan"),
    "responder":     ("git", "lgandx/Responder"),
    "impacket":      ("pip", "impacket"),
    "mitm6":         ("pip", "mitm6"),
    "netexec":       ("pip", "netexec"),
    "pwntools":      ("pip", "pwntools"),
    "sqlmap":        ("pip", "sqlmap"),
    "dirsearch":     ("pip", "dirsearch"),
    "arjun":         ("pip", "arjun"),
    "wfuzz":         ("pip", "wfuzz"),
    "dalfox":        ("go", "github.com/hahwul/dalfox/v2"),
    "katana":        ("go", "github.com/projectdiscovery/katana/cmd/katana"),
    "uncover":       ("go", "github.com/projectdiscovery/uncover/cmd/uncover"),
    "chaos":         ("go", "github.com/projectdiscovery/chaos-client/cmd/chaos"),
    "interactsh":    ("go", "github.com/projectdiscovery/interactsh/cmd/interactsh"),
    "cdncheck":      ("go", "github.com/projectdiscovery/cdncheck/cmd/cdncheck"),
    "mapcidr":       ("go", "github.com/projectdiscovery/mapcidr/cmd/mapcidr"),
    "findomain":     ("cargo", "findomain"),
    "xc":            ("cargo", "xc"),
    "xh":            ("cargo", "xh"),
    "bat":           ("cargo", "bat"),
    "ripgrep":       ("cargo", "ripgrep"),
    "fd-find":       ("cargo", "fd-find"),
    "du-dust":       ("cargo", "du-dust"),
    "bandwhich":     ("cargo", "bandwhich"),
    "websocat":      ("cargo", "websocat"),
    "procs":         ("cargo", "procs"),
}

POST_HINTS = {
    "bloodhound": "Start Neo4j: sudo systemctl start neo4j  &&  bloodhound --no-sandbox",
    "hashcat":    "Check drivers: hashcat -I  |  Benchmark: hashcat -b",
    "john":       "Usage: john --wordlist=/usr/share/wordlists/rockyou.txt <hashfile>",
    "impacket":   "Tools: impacket-scripts, secretsdump.py, smbclient.py etc.",
    "responder":  "Run: sudo python3 ~/tools/Responder/Responder.py -I eth0",
}


def default_manager():
    if distro is None:
        return ["sudo", "dnf", "install", "-y"]
    dist = distro.id()
    return {
        "fedora": ["sudo", "dnf", "install", "-y"],
        "ubuntu": ["sudo", "apt", "install", "-y"],
        "arch": ["sudo", "pacman", "-S"],
        "opensuse": ["sudo", "zypper", "install"],
        "gentoo": ["sudo", "emerge"],
        "alpine": ["sudo", "apk", "add"],
        "freebsd": ["sudo", "pkg", "install"],
    }.get(dist, ["sudo", "dnf", "install", "-y"])


DISTRO_REPO_CMD = None
if distro:
    _dist = distro.id()
    if _dist in ("fedora", "rhel", "centos"):
        DISTRO_REPO_CMD = ["dnf", "list", "--cacheonly"]
    elif _dist in ("ubuntu", "debian", "linuxmint"):
        DISTRO_REPO_CMD = ["apt-cache", "show"]
    elif _dist in ("opensuse-leap", "opensuse-tumbleweed", "suse", "opensuse"):
        DISTRO_REPO_CMD = ["zypper", "--no-refresh", "info"]
    elif _dist in ("arch", "manjaro", "endeavouros"):
        if shutil.which("pacman"):
            DISTRO_REPO_CMD = ["pacman", "-Si"]


MANAGERS = {
    "go": ["go", "install"],
    "pip": ["pip", "install"],
    "rust": ["cargo", "install"],
    "npm": ["npm", "install", "-g"],
    "gem": ["gem", "install"],
    "snap": ["snap", "install"],
    "flatpak": ["flatpak", "install"],
    "brew": ["brew", "install"],
    "apt": ["sudo", "apt", "install", "-y"],
    "pacman": ["sudo", "pacman", "-S"],
    "zypper": ["sudo", "zypper", "install"],
    "emerge": ["sudo", "emerge"],
    "apk": ["sudo", "apk", "add"],
    "pkg": ["sudo", "pkg", "install"],
    "choco": ["choco", "install"],
    "winget": ["winget", "install"],
}

CHECKERS_SIMPLE = {
    "pip": ["pip", "show"],
    "go": ["go", "list", "-m"],
    "npm": ["npm", "list", "-g"],
    "gem": ["gem", "list", "-i"],
    "snap": ["snap", "list"],
    "brew": ["brew", "list"],
    "winget": ["winget", "list"],
}

_lock = threading.Lock()
stats = {"total": 0, "installed": 0, "failed": 0, "already_installed": 0}

AUTO_DETECT = False

# ── Registry cache ────────────────────────────────────────────────────────
CACHE_DIR = os.path.expanduser("~/.cache/loot")
CACHE_FILE = os.path.join(CACHE_DIR, "registry_cache.json")
CACHE_TTL = 1800
_registry_cache = None


def _load_cache():
    global _registry_cache
    if _registry_cache is not None:
        return _registry_cache
    try:
        with open(CACHE_FILE) as f:
            data = json.load(f)
            if time.time() - data.get("cached_at", 0) < CACHE_TTL:
                _registry_cache = data.get("results", {})
                return _registry_cache
    except Exception:
        pass
    _registry_cache = {}
    return _registry_cache


def _save_cache():
    if _registry_cache is None:
        return
    os.makedirs(CACHE_DIR, exist_ok=True)
    data = {"results": _registry_cache, "cached_at": time.time()}
    with open(CACHE_FILE, "w") as f:
        json.dump(data, f)


def _cache_lookup(pkg):
    cache = _load_cache()
    return cache.get(pkg)


def _cache_store(pkg, mgr):
    _load_cache()
    _registry_cache[pkg] = mgr
    _save_cache()


# ── Network helpers ──────────────────────────────────────────────────────
_NETWORK_OK = None


def _has_network():
    global _NETWORK_OK
    if _NETWORK_OK is not None:
        return _NETWORK_OK
    try:
        req = urllib.request.Request(
            "http://clients3.google.com/generate_204",
            headers={"User-Agent": "loot/1.0"},
        )
        with urllib.request.urlopen(req, timeout=2):
            _NETWORK_OK = True
    except Exception:
        _NETWORK_OK = False
    return _NETWORK_OK


def _http_ok(url, timeout=2):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "fedhmachine/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status == 200
    except urllib.error.HTTPError:
        return False
    except Exception:
        return False


def _http_json(url, timeout=5):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "fedhmachine/1.0", "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except Exception:
        return None


def _in_distro_cache(pkg):
    if DISTRO_REPO_CMD is None:
        return False
    cmd = DISTRO_REPO_CMD + [pkg]
    r = subprocess.run(cmd, capture_output=True)
    return r.returncode == 0


def detect_manager(pkg):
    if pkg in KNOWN_TOOLS:
        mgr, _ = KNOWN_TOOLS[pkg]
        _cache_store(pkg, mgr)
        return mgr

    cached = _cache_lookup(pkg)
    if cached is not None:
        return cached

    if _in_distro_cache(pkg):
        _cache_store(pkg, "dnf")
        return "dnf"

    if not _has_network():
        return None

    checks = [
        ("pip", f"https://pypi.org/pypi/{pkg}/json"),
        ("rust", f"https://crates.io/api/v1/crates/{pkg}"),
        ("npm", f"https://registry.npmjs.org/{pkg}/latest"),
        ("gem", f"https://rubygems.org/api/v1/gems/{pkg}.json"),
        ("brew", f"https://formulae.brew.sh/api/formula/{pkg}.json"),
    ]
    with ThreadPoolExecutor(max_workers=2) as exe:
        futures = {exe.submit(_http_ok, url): mgr for mgr, url in checks}
        try:
            for f in as_completed(futures, timeout=3):
                if f.result():
                    mgr = futures[f]
                    _cache_store(pkg, mgr)
                    return mgr
        except:
            pass
    return None


def check_installed(first, pkg):
    if first in CHECKERS_SIMPLE:
        cmd = CHECKERS_SIMPLE[first] + [pkg]
        r = subprocess.run(cmd, capture_output=True)
        return r.returncode == 0

    if first == "rust":
        r = subprocess.run(
            ["cargo", "install", "--list"], capture_output=True, text=True
        )
        return pkg in r.stdout

    if first == "flatpak":
        r = subprocess.run(["flatpak", "list", "--app"], capture_output=True, text=True)
        return pkg in r.stdout

    if first == "choco":
        r = subprocess.run(
            ["choco", "list", "--local-only", pkg], capture_output=True, text=True
        )
        return "[Approved]" in r.stdout

    return False


def has_manager(mgr):
    cmd = MANAGERS[mgr][0]
    return shutil.which(cmd) is not None


def _print_hint(pkg):
    if pkg in POST_HINTS:
        print(f"  Hint: {POST_HINTS[pkg]}")


# ── GitHub releases ──────────────────────────────────────────────────────
def _download(url, dest):
    req = urllib.request.Request(url, headers={"User-Agent": "fedhmachine/1.0"})
    with urllib.request.urlopen(req) as r:
        with open(dest, "wb") as f:
            shutil.copyfileobj(r, f)


def _pick_asset(assets):
    arch_map = {"x86_64": ("amd64", "x86_64", "x64"), "aarch64": ("arm64", "aarch64")}
    os_map = {"linux": ("linux", "Linux", "gnu"), "darwin": ("darwin", "macos", "osx")}

    sys_arch = os.uname().machine
    sys_os = sys.platform.lower()

    def score(asset):
        s = 0
        name = asset.get("name", "").lower()
        if any(a in name for a in os_map.get("linux", ())):
            s += 10
        elif any(a in name for a in os_map.get("darwin", ())):
            s += 5
        if sys_arch in arch_map:
            if any(a in name for a in arch_map[sys_arch]):
                s += 10
        if name.endswith((".tar.gz", ".tar.xz", ".tar.bz2", ".tgz")):
            s += 3
        elif name.endswith(".zip"):
            s += 2
        elif not any(name.endswith(e) for e in (".gz", ".xz", ".bz2", ".zip", ".tgz", ".tar")):
            s += 1
        if "debug" in name or "dbg" in name:
            s -= 20
        if "source" in name:
            s -= 5
        return s

    scored = [(score(a), a) for a in assets]
    scored.sort(key=lambda x: -x[0])
    return scored[0][1] if scored else None


def _extract_asset(asset_path, dest_dir, strip_top=True):
    if asset_path.endswith(".zip"):
        with zipfile.ZipFile(asset_path) as z:
            z.extractall(dest_dir)
    elif tarfile.is_tarfile(asset_path):
        with tarfile.open(asset_path) as t:
            t.extractall(dest_dir)
    else:
        bin_name = os.path.basename(asset_path)
        shutil.move(asset_path, os.path.join(dest_dir, bin_name))
        os.chmod(os.path.join(dest_dir, bin_name), 0o755)
        return

    if strip_top:
        items = sorted(os.listdir(dest_dir))
        if len(items) == 1 and os.path.isdir(os.path.join(dest_dir, items[0])):
            inner = os.path.join(dest_dir, items[0])
            for fname in os.listdir(inner):
                shutil.move(os.path.join(inner, fname), os.path.join(dest_dir, fname))
            os.rmdir(inner)

    for root, dirs, files in os.walk(dest_dir):
        for f in files:
            fp = os.path.join(root, f)
            if os.path.isfile(fp) and not os.access(fp, os.X_OK):
                st = os.stat(fp)
                if st.st_mode & 0o444:
                    os.chmod(fp, st.st_mode | 0o111)


def github_release_install(spec):
    spec = spec.strip().rstrip("/")
    if "/" not in spec:
        return
    user, repo = spec.split("/", 1)
    repo = repo.split("/")[0]
    tools_dir = os.path.expanduser("~/tools")
    dest_dir = os.path.join(tools_dir, repo.lower())
    os.makedirs(tools_dir, exist_ok=True)

    if os.path.exists(dest_dir):
        subprocess.run(["rm", "-rf", dest_dir])

    api_url = f"https://api.github.com/repos/{user}/{repo}/releases/latest"
    data = _http_json(api_url)
    if not data:
        raise RuntimeError(f"Failed to fetch latest release for {user}/{repo}")

    tag = data.get("tag_name", "latest")
    assets = data.get("assets", [])
    if not assets:
        raise RuntimeError(f"No assets found in {user}/{repo} release {tag}")

    asset = _pick_asset(assets)
    if not asset:
        raise RuntimeError(f"No matching asset for {user}/{repo} release {tag}")

    dl_url = asset["browser_download_url"]
    fname = asset["name"]
    tmp = os.path.join(tools_dir, f".{repo}_download_{fname}")

    _download(dl_url, tmp)
    os.makedirs(dest_dir, exist_ok=True)
    _extract_asset(tmp, dest_dir)

    os.remove(tmp)

    for f in os.listdir(dest_dir):
        fp = os.path.join(dest_dir, f)
        if os.path.isfile(fp) and os.access(fp, os.X_OK):
            link = os.path.expanduser(f"~/.local/bin/{f}")
            os.makedirs(os.path.dirname(link), exist_ok=True)
            if os.path.exists(link):
                os.remove(link)
            os.symlink(fp, link)
            print(f"  Linked ~/.local/bin/{f} -> {fp}")


# ── Git clone ────────────────────────────────────────────────────────────
def git_clone(line):
    url = line.strip()
    branch = None

    if "#" in url:
        url, branch = url.split("#", 1)

    url = re.sub(r"\.git$", "", url)

    if re.match(r"^[\w.-]+/[\w.-]+$", url) and "github.com" not in url:
        url = f"https://github.com/{url}"

    if not url.startswith("http"):
        url = f"https://{url}"

    os.makedirs(os.path.expanduser("~/tools"), exist_ok=True)
    name = url.rstrip("/").split("/")[-1]
    dest = os.path.expanduser(f"~/tools/{name}")

    if os.path.exists(dest):
        subprocess.run(["git", "-C", dest, "pull", "--ff-only"], check=True)
    else:
        cmd = ["git", "clone"]
        if branch:
            cmd += ["--branch", branch]
        cmd += [url, dest]
        subprocess.run(cmd, check=True)


# ── Core install logic ───────────────────────────────────────────────────
def install(line):
    line = line.strip()
    line = line.split("#", 1)[0].strip()
    if not line:
        return

    with _lock:
        stats["total"] += 1

    try:
        # GitHub URL → git clone
        if re.match(r"(https?://)?github\.com/", line):
            git_clone(line)
            with _lock:
                stats["installed"] += 1
            return

        # release: prefix → GitHub release download
        if re.match(r"^release:", line):
            spec = line.split(":", 1)[1].strip()
            github_release_install(spec)
            with _lock:
                stats["installed"] += 1
            return

        parts = line.split(maxsplit=1)
        first = parts[0]
        rest = parts[1] if len(parts) > 1 else ""

        # Bare name (not a known manager keyword)
        if first not in MANAGERS:
            pkg_name = first

            # Check known-tools database
            if pkg_name in KNOWN_TOOLS:
                method, target = KNOWN_TOOLS[pkg_name]
                if method == "github-release":
                    github_release_install(target)
                    with _lock:
                        stats["installed"] += 1
                    _print_hint(pkg_name)
                    return
                elif method == "git":
                    git_clone(target)
                    with _lock:
                        stats["installed"] += 1
                    return
                else:
                    first = method
                    rest = target
            elif AUTO_DETECT:
                mgr = detect_manager(pkg_name)
                if mgr and has_manager(mgr):
                    first = mgr
                else:
                    first = "dnf"
                rest = pkg_name
            else:
                first = "dnf"
                rest = pkg_name

        pkgs = shlex.split(rest) if rest else []

        # Go needs @latest suffix
        if first == "go":
            pkgs = [f"{p}@latest" for p in pkgs]

        # Already-installed check (non-distro managers only)
        if first in CHECKERS_SIMPLE or first in ("rust", "flatpak", "choco"):
            filtered = []
            for pkg in pkgs:
                if check_installed(first, pkg):
                    pass
                else:
                    filtered.append(pkg)
            pkgs = filtered
            if not pkgs:
                with _lock:
                    stats["already_installed"] += 1
                return

        cmd = MANAGERS[first] + pkgs
        subprocess.run(cmd, check=True)
        with _lock:
            stats["installed"] += 1

        _print_hint(rest.split()[0] if rest else "")

    except Exception:
        with _lock:
            stats["failed"] += 1


def print_summary():
    s = stats
    parts = [f"Total: {s['total']}", f"Installed: {s['installed']}"]
    if s["already_installed"]:
        parts.append(f"Already installed: {s['already_installed']}")
    if s["failed"]:
        parts.append(f"Failed: {s['failed']}")
    line = "  |  ".join(parts)
    print()
    print("=" * len(line))
    print(line)
    print("=" * len(line))


def main():
    global AUTO_DETECT

    args = []
    workers = 0
    i = 1
    while i < len(sys.argv):
        arg = sys.argv[i]
        if arg == "--auto":
            AUTO_DETECT = True
        elif arg in ("-j", "--parallel", "-p"):
            if i + 1 < len(sys.argv) and sys.argv[i + 1].isdigit():
                workers = int(sys.argv[i + 1])
                i += 1
            else:
                workers = 4
        elif arg.startswith("-j"):
            try:
                workers = int(arg[2:])
            except:
                workers = 4
        elif not arg.startswith("-"):
            args.append(arg)
        i += 1

    if not args:
        print("Usage: python loot.py [--auto] [-j N] <packages.txt>")
        sys.exit(1)

    with open(args[0]) as f:
        lines = [l for l in f]

    if workers:
        with ThreadPoolExecutor(max_workers=workers) as exe:
            list(exe.map(install, lines))
    else:
        for line in lines:
            install(line)

    print_summary()


if __name__ == "__main__":
    main()
