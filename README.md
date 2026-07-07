# loot

**Install any package from a simple text file.**

![Python](https://img.shields.io/badge/python-3.14-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-linux-lightgrey)

`loot` reads a plain-text manifest and dispatches each line to the correct package manager — dnf, apt, pip, cargo, go, npm, gem, snap, flatpak, brew, or GitHub releases. No more remembering 15 different install commands.

---

## Features

- **One manifest to rule them all** — mix packages from every manager in a single file
- **Parallel installs** — `-j 4` installs multiple packages concurrently
- **Auto-detect** — `--auto` queries registries to find the right manager for bare names
- **Known-tools database** — 30+ cybersecurity tools mapped to their correct install method
- **GitHub releases** — `release:user/repo` downloads pre-built binaries, no compilation
- **Already-installed skip** — skips packages already on your system
- **Distro-aware** — detects Fedora, Ubuntu, Arch, openSUSE, Alpine, FreeBSD

## Installation

```bash
git clone https://github.com/j0yb0y-m/loot.git
cd loot

# Install with uv (recommended)
uv sync

# Or install with pip
pip install -e .
```

Now `loot` is available as a CLI command:
```bash
loot packages.txt
```

You can also run it directly without installation:
```bash
python loot.py packages.txt
```

## Quick start

```bash
# Install from a manifest
loot packages.txt
# or: python loot.py packages.txt

# Parallel (4 workers)
loot -j 4 packages.txt

# Auto-detect bare package names
loot --auto packages.txt
```

## Example manifest

```txt
# ── Password cracking ──
hashcat                              # known-tools: dnf
john                                 # known-tools: dnf
bloodhound                           # known-tools: github-release

# ── Web / recon ──
ffuf                                 # known-tools: go install
feroxbuster                          # known-tools: cargo install
subfinder                            # known-tools: go install
dirsearch                            # known-tools: pip install

# ── Explicit formats ──
pip impacket
cargo ripgrep
github.com/lgandx/Responder          # git clone to ~/tools/
release:hashcat/hashcat              # download latest binary
go github.com/ffuf/ffuf
```

## Supported package managers

| Prefix | Manager | Example |
|--------|---------|---------|
| *(bare name)* | distro native (dnf, apt, etc.) | `htop` |
| `pip` | pip | `pip requests` |
| `go` | go install | `go github.com/ffuf/ffuf` |
| `cargo` / `rust` | cargo | `cargo ripgrep` |
| `npm` | npm | `npm prettier` |
| `gem` | gem | `gem rails` |
| `snap` | snap | `snap lxd` |
| `flatpak` | flatpak | `flatpak org.gimp.GIMP` |
| `brew` | Homebrew | `brew htop` |
| `apt` | apt | `apt build-essential` |
| `pacman` | pacman | `pacman -S htop` |
| `zypper` | zypper | `zypper install htop` |
| `emerge` | gentoo emerge | `emerge htop` |
| `apk` | apk (Alpine) | `apk add htop` |
| `choco` | Chocolatey | `choco install htop` |
| `winget` | winget | `winget install htop` |
| `github.com/*` | git clone → ~/tools/ | `github.com/junegunn/fzf` |
| `release:*` | GitHub releases → ~/tools/ | `release:hashcat/hashcat` |

## Auto-detect (`--auto`)

For bare package names without a prefix, `--auto` checks these registries in order:

1. **Known-tools database** — hardcoded map of common tools (always checked first)
2. **Distro repo cache** — `dnf list --cacheonly`, `apt-cache show`, etc. (no network)
3. **PyPI** — pip packages
4. **crates.io** — cargo packages
5. **npm** — Node packages
6. **RubyGems** — gem packages
7. **Homebrew formulae** — brew packages
8. **DNS / network gate** — if offline, skips all remote checks
9. **Distro fallback** — dnf / apt / pacman

Results are cached to `~/.cache/loot/registry_cache.json` for 30 minutes.

## Known tools database

`loot` ships with a built-in map of 30+ common tools so they always use the correct install method — no registry ambiguity.

```python
KNOWN_TOOLS = {
    "bloodhound":    ("github-release", "BloodHoundAD/BloodHound"),
    "hashcat":       ("dnf", "hashcat"),
    "john":          ("dnf", "john"),
    "john-jumbo":    ("git", "openwall/john"),
    "ffuf":          ("go", "github.com/ffuf/ffuf"),
    "gobuster":      ("go", "github.com/OJ/gobuster/v3"),
    "nuclei":        ("go", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei"),
    "feroxbuster":   ("cargo", "feroxbuster"),
    "impacket":      ("pip", "impacket"),
    "responder":     ("git", "lgandx/Responder"),
    "pwntools":      ("pip", "pwntools"),
    "subfinder":     ("go", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder"),
    # ... and more
}
```

## Section markers (`--only` / `--skip`)

Organize your manifest with `[section]` headers and install only the groups you need:

```txt
[general]
rust bat
pip black

[web]
ffuf
gobuster
nuclei

[cracking]
hashcat
john
```

```bash
# Install only web tools
loot --only=web packages.txt

# Install everything except cracking
loot --skip=cracking packages.txt

# Multiple sections
loot --only=web,recon packages.txt
```

Entries without a `[section]` header are always included unless `--only` is used.

## Version pinning

Specify exact versions — loot passes them through to the underlying manager:

```txt
pip requests==2.32.0
npm webpack@5.0.0
cargo ripgrep@14.0.0
go github.com/ffuf/ffuf@v2.23.0
```

Pinned versions are still checked against what's already installed (version spec is stripped for the check — only the base package name is compared).

## Install verification (`--verify`)

After each install, loot checks for the binary in PATH and prints the installed version:

```bash
loot --verify packages.txt
```

Example output:
```
  Verified: ffuf  (v2.1.0)
  Verified: hashcat  (v6.2.6)
  Warning: bloodhound not found in PATH
```

## Dependency hints

After install, loot prints setup tips and dependency reminders for tools that need additional configuration:

```
  Hint: Start Neo4j: sudo systemctl start neo4j  &&  bloodhound --no-sandbox
  Hint: Deps: nuclei templates  |  git clone https://github.com/projectdiscovery/nuclei-templates ~/nuclei-templates
  Hint: Deps: wordlists  |  feroxbuster -u <url> -w <wordlist>
```

## Configuration file (`loot.toml`)

Set persistent defaults by placing a `loot.toml` in the current directory, `~/.config/loot/`, or `~/.loot.toml`:

```toml
[settings]
auto = true
workers = 4
verify = true
# tools_dir = "~/tools"
# dry_run = false
# verbose = false
```

CLI flags override config values for one-off overrides.

## Slow connection optimizations

- **Local distro cache** checked first — answers in ~50ms with zero network
- **Network gate** detects offline state in 2s, skips all remote queries
- **Reduced timeouts** — 2s per request, 3s overall
- **Registry cache** — persisted to disk, 30-minute TTL
- **Parallel HTTP** — max 2 concurrent requests to avoid bandwidth contention

## License

MIT
