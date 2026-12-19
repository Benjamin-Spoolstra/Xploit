# Xploit

<img width="886" height="832" alt="Screenshot 2026-12-18 162714" src="https://github.com/user-attachments/assets/de9707a5-5e53-4f47-9932-60dbffde7752" />

Maps a technology and version, a CVE ID, or a common vulnerability name to publicly known exploits. Stop wasting time looking for exploits and streamline your testing workflow with `Xploit`.

`xploit` collects CVE IDs from the CVE search API and from Vulners, then checks ExploitDB (through `searchsploit`) and your local Metasploit module database for exploits that match. It can also print a risk profile for a single CVE covering description, bug type, CVSS, EPSS, and CISA KEV status. Two more modes round out the workflow. `-g` returns the SploitHound-vetted GitHub PoC for a CVE, the one Vulners has already checked for fake exploits and hidden malware. `-y` finds the Nuclei detection template for a CVE in the templates you already have on disk, so you can scan for the bug instead of only finding code for it.

It queries public databases, reads your installed tooling, and prints links and file paths. It does not clone, download, compile, or run exploit code. `-g` points you at a vetted repo and the analysis behind the verdict, and the decision to fetch or run anything stays yours.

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
- Nuclei and its templates, for `-y`. `xploit -i` installs the engine and downloads the templates.
- A Vulners API key, for `-r`, `-d`, `-g`, and any common-name (`-n`) input. A free key is enough for `-g`.

Let the script install the dependencies it knows how to fetch:

```
xploit -i
```

This finds your package manager (apt, dnf, yum, pacman, zypper, or brew) and installs `curl`, `jq`, `git`, `searchsploit`, Metasploit, and Nuclei, then downloads the Nuclei templates so `-y` works right after a clone. Run `xploit -u` later to upgrade the tools, refresh the exploit databases, and pull the latest Nuclei templates. After `xploit -i`, the only thing left before full use is exporting your Vulners key.

To call it as `xploit` from anywhere, symlink it onto your `$PATH`:

```
sudo ln -s "$(readlink -f ./xploit.sh)" /usr/local/bin/xploit
```

## Using a Vulners API key

A key lets you resolve a common name to CVE IDs (`-r`), read the per-CVE risk profile (`-d`), list GitHub PoC repos (`-g`), and pass a common name (`-n`) to the search modes. A free Vulners key covers all of this, `-g` included. Without a key the tool still runs against the CVE database for tech-and-version and CVE-ID lookups, and it skips the Vulners-backed features.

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
| `-g "<input>"` | Return the SploitHound-vetted GitHub PoC for each CVE (needs a key) |
| `-y "<input>"` | Find the local Nuclei detection template for each CVE (no key needed) |
| `-r "<name>"` | Resolve a common name to CVE IDs (needs a key) |
| `-d "<CVE>"` | Describe a CVE, with bug type, CVSS, EPSS, and CISA KEV (needs a key) |
| `-i` | Install dependencies |
| `-u` | Update dependencies and exploit databases |
| `-h` | Show help |

The input type is auto-detected by default. Pin it with one of these, combined with `-s`, `-m`, `-g`, or `-y`:

| Flag | Input is | Source |
|---|---|---|
| `-c` | a CVE ID | used directly, no search |
| `-n` | a common name | Vulners (needs a key) |
| `-t` | tech and version | CVE database |

Like `-d`, the `-g` and `-y` modes read a CVE ID when you give no `-c`/`-n`/`-t`, since both are keyed on CVEs. Use `-n` to resolve a name first, or `-t` to walk the CVEs for a tech and version.

## Capping the Number of Results

By default, resolve mode (`-r`) prints the 2 best-matching CVEs, and the other modes work through every CVE the lookup returned, up to `CVE_MAX`. Pass `-l N` to set your own ceiling on how many CVE results the tool acts on. `N` has to be 1 or more, since anything less will return no results.

```
xploit -r -l 5 "spring4shell"      # show the top 5 resolved CVEs instead of 2
xploit -s -t -l 20 "apache 2.4"    # check only the 20 newest matching CVEs
xploit -d -n -l 10 "Log4Shell"     # describe at most 10 of the resolved CVEs
```

In `-s` and `-m` the cap trims the CVE list before each entry is checked against ExploitDB or Metasploit, so it bounds the work a broad query sets off. It leaves the direct keyword search alone, because that path matches exploit titles and module names rather than CVEs. The same cap applies to `-g` and `-y`, trimming how many CVEs they act on. Set the ceiling with the `CVE_LIMIT` environment variable if you would rather not repeat the flag.

## SploitHound PoCs (`-g`)

`-g` resolves your input to CVEs, then queries Vulners' `sploithound` collection for each one. SploitHound checks public GitHub repos for fake exploits and hidden malware and measures how well the code matches the CVE it claims, so a `type:sploithound` document is a PoC that already passed that check. For each hit `-g` prints the repo URL, the title, the date it was added, a link to the SploitHound analysis page, and the analysis text itself.

The analysis is the part to read. It describes what the code does, which files are in the repo, and how the behavior lines up with the CVE claim, which is what tells you the PoC is real rather than a stub or a trap. The repo link and the `vulners.com/sploithound/<id>` link both appear in the output, so you can open the evidence before you clone anything.

```
xploit -g -c "CVE-2024-4577"     # the vetted PoC for one CVE
xploit -g -n "Log4Shell"         # resolve the name first, then fetch the PoC
xploit -g -t "apache 2.4.49"     # walk the CVEs for a tech and version
```

The flag needs a Vulners key, and a free key reaches the collection. `-g` reads up to 100 PoCs per CVE in one request, though most CVEs have one.

## Nuclei detections (`-y`)

`-y` resolves your input to CVEs and finds the matching Nuclei detection template in the templates on your disk. It prints the file path and runs nothing, so you can point `nuclei -t <path>` at it or read the matcher yourself.

It searches two ways: a file named after the CVE (`CVE-YYYY-NNNN.yaml`), and any template that references the CVE in its body, since the ID also sits under `classification`. That second pass catches templates filed under `network/`, `javascript/`, or a vendor folder, not only `http/cves/`. Because it reads local files, it works offline and shows exactly what your installed nuclei would run.

The template directory is resolved automatically in nuclei's own order: `NUCLEI_TEMPLATES_PATH` if set, then the `nuclei-templates-directory` recorded in `~/.config/nuclei/`, then the known defaults (`~/.local/nuclei-templates`, `~/.config/nuclei-templates`, `~/nuclei-templates`). If none exist, `-y` stops and tells you to run `xploit -u` or `nuclei -update-templates`.

```
xploit -y -c "CVE-2021-44228"       # find the template for one CVE
xploit -r "Log4Shell" | xargs -n1 xploit -y -c   # a path for each resolved CVE
```

## Examples

```
xploit -s -t "apache 2.4.49"     # tech and version, via the CVE database
xploit -m -n "eternalblue"       # common name, via Vulners
xploit -s -c "CVE-2021-44228"    # a known CVE, straight to searchsploit
xploit -r "Log4Shell"            # resolve a name to its CVE IDs
xploit -d "CVE-2021-44228"       # full risk profile for one CVE
xploit -g -c "CVE-2024-4577"     # SploitHound-vetted PoC for one CVE
xploit -y -c "CVE-2021-44228"    # local Nuclei template for one CVE
```

Resolve mode writes clean CVE IDs to stdout and sends status text to stderr, so you can pipe it into the other modes:

```
xploit -r "Log4Shell" | xargs -n1 xploit -d
```

## Environment variables

| Variable | Used by | What it does |
|---|---|---|
| `VULNERS_API_KEY` | `-r`, `-d`, `-g`, `-n` | Your Vulners key. A free key covers every mode here. |
| `NUCLEI_TEMPLATES_PATH` | `-y` | Force the template directory to search, skipping auto-detection. |
| `NUCLEI_CONFIG_DIR` | `-y` | Where to read nuclei's config for the template path. Defaults to `~/.config/nuclei`. |
| `CVE_LIMIT` | all CVE modes | Same ceiling as `-l`. |
| `SPLOITHOUND_VHREF` | `-g` | Template for the SploitHound analysis link, with `%s` for the document id. |
