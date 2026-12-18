# Xploit

<img width="839" height="641" alt="Screenshot 2026-12-18 100608" src="https://github.com/user-attachments/assets/b75b1c3b-7331-4a76-9f32-d10d7c5d415c" />

Maps a technology and version, a CVE ID, or a common vulnerability name to publicly known exploits. Stop wasting time looking for exploits and streamline your testing workflow with `Xploit`

`xploit` collects CVE IDs from the CVE search API and from Vulners, then checks ExploitDB (through `searchsploit`) and your local Metasploit module database for exploits that match. It can also print a risk profile for a single CVE: description, bug type, CVSS, EPSS, and CISA KEV status. It queries public databases and reads your installed tooling. It does not download, compile, or run exploit code.

## Quick Install
Run the below command sequence to install with Git:

```
git clone https://github.com/Benjamin-Spoolstra/Xploit
cd Xploit
chmod +x xploit.sh
sudo ln -s "$(readlink -f ./xploit.sh)" /usr/local/bin/xploit
xploit -h
```

## Requirements

- `curl`, used in every mode.
- `jq`, needed everywhere except the `searchsploit` fallback, which scrapes EDB-IDs from URLs instead.
- `searchsploit` (ExploitDB), for `-s`.
- Metasploit, for `-m`. Its module metadata database is written the first time you run `msfconsole`.
- A Vulners API key, for `-r`, `-d`, and any common-name (`-n`) input.

Let the script install the dependencies it knows how to fetch:

```
xploit -i
```

This finds your package manager (apt, dnf, yum, pacman, zypper, or brew) and installs `curl`, `jq`, `git`, `searchsploit`, and Metasploit. Run `./xploit -u` later to upgrade the tools and refresh the exploit databases.

To call it as `xploit` from anywhere, symlink it onto your `$PATH`:

```
sudo ln -s "$(readlink -f ./xploit.sh)" /usr/local/bin/xploit
```

## Using a Vulners API key

A key turns lets you access the features of resolving a common name to CVE IDs (`-r`), the per-CVE risk profile (`-d`), and common-name input (`-n`) in the search modes. Without a key the tool still runs against the CVE database for tech-and-version and CVE-ID lookups, and it skips the Vulners-backed features.

Get a key from your Vulners account, then export it before running:

```
export VULNERS_API_KEY="your-key-here"
```

Add that line to your `~/.bashrc` or `~/.zshrc` so it survives new shells. The script reads the key from the environment and never writes it to disk.

Once the key is set, auto mode queries both Vulners and the CVE database and merges the results. Without the key, auto mode falls back to the CVE database alone.

## Modes

| Flag | What it does |
|---|---|
| `-s "<input>"` | Find ExploitDB entries through searchsploit |
| `-m "<input>"` | Find Metasploit modules |
| `-r "<name>"` | Resolve a common name to CVE IDs (needs a key) |
| `-d "<CVE>"` | Describe a CVE, with bug type, CVSS, EPSS, and CISA KEV (needs a key) |
| `-i` | Install dependencies |
| `-u` | Update dependencies and exploit databases |
| `-h` | Show help |

The input type is auto-detected by default. Pin it with one of these, combined with `-s` or `-m`:

| Flag | Input is | Source |
|---|---|---|
| `-c` | a CVE ID | used directly, no search |
| `-n` | a common name | Vulners (needs a key) |
| `-t` | tech and version | CVE database |

## Capping the number of results

By default, resolve mode (`-r`) prints the 2 best-matching CVEs, and the other modes work through every CVE the lookup returned, up to `CVE_MAX`. Pass `-l N` to set your own ceiling on how many CVE results the tool acts on. `N` has to be 2 or more, since 2 is the resolve default and the smallest set worth keeping.

```
xploit -r -l 5 "spring4shell"      # show the top 5 resolved CVEs instead of 2
xploit -s -t -l 20 "apache 2.4"    # check only the 20 newest matching CVEs
xploit -d -n -l 10 "Log4Shell"     # describe at most 10 of the resolved CVEs
```

In `-s` and `-m` the cap trims the CVE list before each entry is checked against ExploitDB or Metasploit, so it bounds the work a broad query sets off. It leaves the direct keyword search alone, because that path matches exploit titles and module names rather than CVEs. Set the same ceiling with the `CVE_LIMIT` environment variable if you would rather not repeat the flag.

## Examples

```
xploit -s -t "apache 2.4.49"     # tech and version, via the CVE database
xploit -m -n "eternalblue"       # common name, via Vulners
xploit -s -c "CVE-2021-44228"    # a known CVE, straight to searchsploit
xploit -r "Log4Shell"            # resolve a name to its CVE IDs
xploit -d "CVE-2021-44228"       # full risk profile for one CVE
```

Resolve mode writes clean CVE IDs to stdout and sends status text to stderr, so you can pipe it into the other modes:

```
xploit -r "Log4Shell" | xargs -n1 xploit -d
```
