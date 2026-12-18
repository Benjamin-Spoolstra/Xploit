#!/usr/bin/env bash
#
set -uo pipefail

# Name the script was invoked as (follows the symlink name, e.g. "xploit").
PROG="$(basename "$0")"
# Absolute path to the real script file (resolves through the symlink).
ABS_SELF="$(readlink -f "$0" 2>/dev/null || echo "$0")"

# Config
CVE_API="https://search.cve.org/webSearch"
VULNERS_API="https://vulners.com/api/v3/search/lucene/"   # name->CVE resolver (needs $VULNERS_API_KEY)
VULNERS_ID_API="https://vulners.com/api/v3/search/id/"    # per-CVE detail lookup (describe mode)
CVE_SIZE=10
# Metasploit module metadata DB. Left empty so it is auto-detected at runtime
# across distros/install methods (see find_msf_db). Export MSF_DB to force a path.
MSF_DB="${MSF_DB:-}"
# Install targets for the git and manual fallbacks (FHS-standard, override via env).
EXPLOITDB_DIR="${EXPLOITDB_DIR:-/opt/exploitdb}"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"

# Use sudo for privileged installs when not already root.
SUDO=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
fi

# Colors (disabled automatically when output is not a terminal)
if [ -t 1 ]; then
    C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'
    C_GREEN=$'\033[32m'; C_RED=$'\033[31m'
    C_YELLOW=$'\033[33m'; C_CYAN=$'\033[36m'; C_DIM=$'\033[2m'
else
    C_RESET=""; C_BOLD=""; C_GREEN=""; C_RED=""; C_YELLOW=""; C_CYAN=""; C_DIM=""
fi

# Banner (printed to stderr on start so stdout stays clean for piping)
banner() {
    {
        [ -t 2 ] && printf '%s' "$C_CYAN"
        cat <<'ART'
   _  __ ____  __    ____  __________
  | |/ // __ \/ /   / __ \/  _/_  __/
  |   // /_/ / /   / / / // /  / /
 /   |/ ____/ /___/ /_/ // /  / /
/_/|_/_/   /_____/\____/___/ /_/
ART
        [ -t 2 ] && printf '%s' "$C_RESET"
        printf '\n'
    } >&2
}

# Logging helpers
ok()   { printf '%s[+] %s%s\n' "$C_GREEN"  "$*" "$C_RESET"; }
info() { printf '%s[*] %s%s\n' "$C_CYAN"   "$*" "$C_RESET"; }
warn() { printf '%s[!] %s%s\n' "$C_YELLOW" "$*" "$C_RESET" >&2; }
die()  { printf '%s[!] %s%s\n' "$C_RED"    "$*" "$C_RESET" >&2; exit 1; }

need() { command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"; }

# Locate the Metasploit module metadata DB across distros and install methods.
# Priority: $MSF_DB override -> user-local ~/.msf4 copy (same path everywhere,
# created on first msfconsole run) -> apt (Kali/Debian) -> omnibus/official ->
# other common package layouts. Prints the first match on stdout, or 1 if none.
find_msf_db() {
    local c candidates=(
        "${MSF_DB:-}"
        "${HOME:-/root}/.msf4/store/modules_metadata_base.json"
        "/usr/share/metasploit-framework/db/modules_metadata_base.json"
        "/opt/metasploit-framework/embedded/framework/db/modules_metadata_base.json"
        "/opt/metasploit/apps/pro/msf3/db/modules_metadata_base.json"
        "/usr/lib/metasploit-framework/db/modules_metadata_base.json"
    )
    for c in "${candidates[@]}"; do
        [ -n "$c" ] && [ -f "$c" ] && { printf '%s' "$c"; return 0; }
    done
    return 1
}

# Help
usage() {
    banner
    cat <<EOF
${C_BOLD}Quick usage:${C_RESET} ${PROG} -s "apache 2.4.49"   ${C_DIM}# find ExploitDB entries for a tech+version${C_RESET}

${C_BOLD}${PROG}${C_RESET} - map a tech+version to known, publicly-verified exploits

${C_BOLD}Modes:${C_RESET}
  ${PROG} -s "<input>"           searchsploit / ExploitDB mode
  ${PROG} -m "<input>"           Metasploit module mode
  ${PROG} -r "<common name>"     resolve a common vuln name to CVE IDs (Vulners; needs \$VULNERS_API_KEY)
  ${PROG} -d "<CVE id>"          describe a CVE: desc, bug type, CVSS/EPSS/CISA KEV (Vulners; needs key)
  ${PROG} -i                     install dependencies (searchsploit, metasploit, jq, curl)
  ${PROG} -u                     update dependencies + exploit databases
  ${PROG} -h                     show this help

${C_BOLD}Input type${C_RESET} (optional, combine with -s/-m; omit to auto-use all sources):
  -c   input is a CVE ID        ${C_DIM}# e.g. CVE-2021-44228 -> used directly, no search${C_RESET}
  -n   input is a common name   ${C_DIM}# e.g. Log4Shell      -> Vulners only (needs key)${C_RESET}
  -t   input is tech + version  ${C_DIM}# e.g. apache 2.4.49  -> CVE database only${C_RESET}

${C_BOLD}Examples:${C_RESET}
  ${PROG} -s -t "apache 2.4.49"  ${C_DIM}# tech+version via CVE database${C_RESET}
  ${PROG} -m -n "eternalblue"    ${C_DIM}# common name via Vulners${C_RESET}
  ${PROG} -s -c "CVE-2021-44228" ${C_DIM}# a known CVE ID, straight to searchsploit${C_RESET}
  ${PROG} -r "Log4Shell"         ${C_DIM}# -> CVE-2021-44228 ...${C_RESET}
  ${PROG} -d "CVE-2021-44228"    ${C_DIM}# full risk profile for one CVE${C_RESET}
  ${PROG} -d -n "Log4Shell"      ${C_DIM}# resolve the name, then describe each CVE${C_RESET}
  ${PROG} -i                     ${C_DIM}# first-time setup${C_RESET}

${C_BOLD}Env:${C_RESET} export ${C_BOLD}VULNERS_API_KEY${C_RESET}=... to auto-resolve common vuln names (e.g. "Log4Shell") to CVEs.

${C_BOLD}Tip:${C_RESET} symlink it onto your \$PATH so you can run it as '${C_BOLD}xploit${C_RESET}' from anywhere:
  ${SUDO:+sudo }ln -s "${ABS_SELF}" /usr/local/bin/xploit
EOF
}

# Dependency install / update

# Echo the first supported package manager found.
detect_pm() {
    local pm
    for pm in apt-get dnf yum pacman zypper brew; do
        command -v "$pm" >/dev/null 2>&1 && { printf '%s' "$pm"; return 0; }
    done
    return 1
}

pm_refresh() {
    case "$1" in
        apt-get) $SUDO apt-get update -y ;;
        pacman)  $SUDO pacman -Sy --noconfirm ;;
        zypper)  $SUDO zypper refresh ;;
        brew)    brew update ;;
        *)       : ;;
    esac
}

pm_install() {
    local pm="$1"; shift
    case "$pm" in
        apt-get) $SUDO apt-get install -y "$@" ;;
        dnf)     $SUDO dnf install -y "$@" ;;
        yum)     $SUDO yum install -y "$@" ;;
        pacman)  $SUDO pacman -S --noconfirm "$@" ;;
        zypper)  $SUDO zypper install -y "$@" ;;
        brew)    brew install "$@" ;;
    esac
}

pm_upgrade() {
    local pm="$1"; shift
    case "$pm" in
        apt-get) $SUDO apt-get install -y --only-upgrade "$@" ;;
        dnf)     $SUDO dnf upgrade -y "$@" ;;
        yum)     $SUDO yum update -y "$@" ;;
        pacman)  $SUDO pacman -S --noconfirm "$@" ;;
        zypper)  $SUDO zypper update -y "$@" ;;
        brew)    brew upgrade "$@" || true ;;
    esac
}

# Install $pkg only if command $cmd is missing.
ensure_pkg() {
    local pm="$1" cmd="$2" pkg="$3"
    if command -v "$cmd" >/dev/null 2>&1; then ok "$cmd already present"; return 0; fi
    info "Installing $pkg..."
    pm_install "$pm" "$pkg" && ok "$cmd installed" || warn "Failed to install $pkg"
}

check_tool() {
    if command -v "$1" >/dev/null 2>&1; then ok "$1 OK -> $(command -v "$1")"
    else warn "$1 MISSING"; fi
}

# Official Rapid7 installer (adds the nightly apt/rpm repo on Debian/Ubuntu/Kali).
msf_official_install() {
    local tmp; tmp="$(mktemp -d)" || return 1
    info "Fetching the official Rapid7 Metasploit installer..."
    if curl -fsSL https://raw.githubusercontent.com/rapid7/metasploit-framework/master/msfinstall \
            -o "$tmp/msfinstall"; then
        chmod +x "$tmp/msfinstall" && $SUDO "$tmp/msfinstall"
    else
        warn "Could not download msfinstall. See https://docs.metasploit.com for manual steps."
    fi
    rm -rf "$tmp"
}

install_searchsploit() {
    if command -v searchsploit >/dev/null 2>&1; then ok "searchsploit already present"; return 0; fi
    local pm; pm="$(detect_pm)" || true
    case "${pm:-}" in
        apt-get) info "Installing exploitdb..."; pm_install apt-get exploitdb && { ok "searchsploit installed"; return 0; } ;;
        pacman)  info "Installing exploitdb..."; pm_install pacman exploitdb && { ok "searchsploit installed"; return 0; } ;;
        brew)    info "Installing exploitdb...";  pm_install brew exploitdb  && { ok "searchsploit installed"; return 0; } ;;
    esac
    # Generic fallback that clones the ExploitDB repo and symlinks the binary.
    info "Package not available via '$pm' - installing ExploitDB from git into $EXPLOITDB_DIR..."
    command -v git >/dev/null 2>&1 || { warn "git required for the git fallback; install git and retry."; return 1; }
    if $SUDO git clone --depth 1 https://gitlab.com/exploit-database/exploitdb.git "$EXPLOITDB_DIR"; then
        $SUDO mkdir -p "$BIN_DIR"
        $SUDO ln -sf "$EXPLOITDB_DIR/searchsploit" "$BIN_DIR/searchsploit" \
            && ok "searchsploit installed (git)" \
            || warn "Cloned repo but could not symlink into $BIN_DIR"
    else
        warn "ExploitDB git clone failed."
    fi
}

install_metasploit() {
    if command -v msfconsole >/dev/null 2>&1; then ok "metasploit-framework already present"; return 0; fi
    local pm; pm="$(detect_pm)" || true
    case "${pm:-}" in
        apt-get)
            info "Installing metasploit-framework via apt..."
            $SUDO apt-get install -y metasploit-framework && { ok "metasploit installed"; return 0; }
            warn "apt package unavailable - falling back to the official installer."
            msf_official_install ;;
        pacman)
            info "Installing metasploit via pacman..."
            pm_install pacman metasploit || warn "pacman 'metasploit' may require the BlackArch repo." ;;
        *)
            msf_official_install ;;
    esac
}

install_deps() {
    banner
    info "Installing dependencies for '${PROG}'..."
    local pm
    if ! pm="$(detect_pm)"; then
        warn "No supported package manager found (apt/dnf/yum/pacman/zypper/brew)."
        warn "Install curl, jq, git, searchsploit and metasploit manually, then re-run."
        return 1
    fi
    info "Package manager: $pm"
    pm_refresh "$pm"

    ensure_pkg "$pm" curl curl
    ensure_pkg "$pm" jq   jq
    ensure_pkg "$pm" git  git

    install_searchsploit
    install_metasploit

    echo
    info "Verifying install..."
    check_tool curl
    check_tool jq
    check_tool searchsploit
    check_tool msfconsole
    if db="$(find_msf_db)"; then
        ok "Metasploit module DB present -> $db"
    else
        warn "Module DB not found in any known location yet."
        warn "Run 'msfconsole' once (or '${PROG} -u') to generate ~/.msf4/store/modules_metadata_base.json before using -m."
    fi
    echo
    ok "Dependency install finished."
}

update_deps() {
    banner
    info "Updating dependencies and exploit databases..."
    local pm; pm="$(detect_pm)" || true

    if [ -n "${pm:-}" ]; then
        info "Refreshing packages via $pm..."
        pm_refresh "$pm"
        pm_upgrade "$pm" jq curl || warn "jq/curl upgrade reported issues"
        case "$pm" in
            apt-get) $SUDO apt-get install -y --only-upgrade metasploit-framework exploitdb 2>/dev/null || true ;;
            pacman)  $SUDO pacman -S --noconfirm metasploit 2>/dev/null || true ;;
        esac
    else
        warn "No supported package manager found; skipping package upgrades."
    fi

    # Refresh the ExploitDB database used by searchsploit.
    if command -v searchsploit >/dev/null 2>&1; then
        info "Updating ExploitDB (searchsploit -u)..."
        searchsploit -u || warn "searchsploit update reported issues (try: ${SUDO:+sudo }searchsploit -u)"
    else
        warn "searchsploit not installed - run '${PROG} -i' first."
    fi

    # Update Metasploit itself (omnibus/binary installs ship msfupdate).
    if command -v msfupdate >/dev/null 2>&1; then
        info "Updating Metasploit (msfupdate)..."
        $SUDO msfupdate || warn "msfupdate reported issues"
    elif ! command -v msfconsole >/dev/null 2>&1; then
        warn "metasploit not installed - run '${PROG} -i' first."
    fi

    echo
    ok "Update finished."
}

# Core logic for CVE fetching and exploit lookups

# Escape a string for safe inclusion inside a JSON double-quoted value.
json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"   # backslash first
    s="${s//\"/\\\"}"   # then double quotes
    s="${s//$'\n'/ }"   # flatten newlines
    s="${s//$'\t'/ }"   # flatten tabs
    printf '%s' "$s"
}

# Query the CVE search API and emit a de-duplicated list of CVE IDs, in the order the API returned them.
fetch_cves() {
    local query="$1" payload
    payload="{\"query\":\"$(json_escape "$query")\",\"size\":${CVE_SIZE}}"

    curl -s -X POST "$CVE_API" \
        -H "Content-Type: application/json" \
        --data "$payload" \
    | grep -oE '"cveId"[[:space:]]*:[[:space:]]*"[^"]*"' \
    | grep -oE 'CVE-[0-9]{4}-[0-9]+' \
    | awk '!seen[$0]++'
}

# Resolve a common vulnerability name to CVE IDs via the Vulners Lucene API.
fetch_vulners_cves() {
    local query="$1" resp payload
    [ -n "${VULNERS_API_KEY:-}" ] || return 0
    if [ "$HAVE_JQ" -ne 1 ]; then
        warn "jq required for Vulners name resolution - skipping (CVE search still runs)."
        return 0
    fi

    payload="{\"query\":\"$(json_escape "$query")\",\"size\":${CVE_SIZE},\"fields\":[\"id\",\"title\",\"cvelist\"]}"
    resp="$(curl -sS -XPOST "$VULNERS_API" \
        -H "Content-Type: application/json" \
        -H "X-Api-Key: ${VULNERS_API_KEY}" \
        --data "$payload" 2>/dev/null)"

    # Surface an API-level error (bad key, rate limit) without aborting the run.
    if printf '%s' "$resp" | jq -e '.result? == "error"' >/dev/null 2>&1; then
        warn "Vulners API error: $(printf '%s' "$resp" | jq -r '.data.error? // "unknown error"')"
        return 0
    fi

    # Vulners returns the same CVE across multiple search hits. De-duplicate here,
    # preserving order, so every caller of this function gets unique CVEs.
    printf '%s' "$resp" \
        | jq -r '.data.search[]?._source.cvelist[]?' 2>/dev/null \
        | grep -oE 'CVE-[0-9]{4}-[0-9]+' \
        | awk '!seen[$0]++'
}

# Resolve names via Vulners (if a key is set)
resolve_cves() {
    local query="$1"
    {
        case "${INPUT_TYPE:-auto}" in
            cve)  # already CVE ID(s) -> pass through (no search). Accept bare
                  # "YYYY-NNNN" too by prefixing "CVE-"; the outer grep filters.
                  printf '%s\n' "$query" \
                      | grep -oiE '(CVE-)?[0-9]{4}-[0-9]{4,}' \
                      | awk '{ id=toupper($0); if (id !~ /^CVE-/) id="CVE-" id; print id }' ;;
            name) fetch_vulners_cves "$query" ;;  # common name       -> Vulners only
            tech) fetch_cves "$query" ;;          # tech + version    -> CVE database only
            *)    fetch_vulners_cves "$query"     # auto (default)    -> both sources, merged
                  fetch_cves "$query" ;;
        esac
    } | grep -oE 'CVE-[0-9]{4}-[0-9]+' | awk '!seen[$0]++'
}

# Echo the EDB-ID(s) for a CVE, one per line. Nothing on no result.
searchsploit_lookup() {
    local cve="$1"
    if [ "$HAVE_JQ" -eq 1 ]; then
        searchsploit --cve "$cve" -j 2>/dev/null \
            | jq -r '.RESULTS_EXPLOIT[]?."EDB-ID" // empty' 2>/dev/null \
            | awk '!seen[$0]++'
    else
        # Fallback that asks searchsploit for URLs and scrapes the numeric EDB-ID.
        searchsploit --cve "$cve" -w 2>/dev/null \
            | grep -oE 'exploit-db\.com/exploits/[0-9]+' \
            | grep -oE '[0-9]+$' \
            | awk '!seen[$0]++'
    fi
}

# Echo the Metasploit module path(s) for a CVE, one per line. Nothing on no result.
metasploit_lookup() {
    local cve="$1" cve_lc="${1,,}"
    # --arg keeps the CVE out of the jq program text (no injection, no quoting pain).
    jq -r --arg cve "$cve_lc" '
        to_entries[]
        | select(.value.references[]? | ascii_downcase | contains($cve))
        | .key
    ' "$MSF_DB" 2>/dev/null | awk '!seen[$0]++'
}

# Vulners describe, per-CVE detail (description, bug type, CVSS/EPSS/CISA KEV)

# Map CVSS base score -> qualitative severity (CVSS v3 bands).
severity_label() {
    case "$1" in
        ''|N/A|null|*[!0-9.]*) printf 'Unknown'; return ;;
    esac
    awk -v s="$1" 'BEGIN{
        if (s+0>=9.0)      print "Critical";
        else if (s+0>=7.0) print "High";
        else if (s+0>=4.0) print "Medium";
        else if (s+0>0)    print "Low";
        else               print "None";
    }'
}

# Format an EPSS probability/percentile (0..1 float) as a percentage.
fmt_epss() {
    case "$1" in
        ''|N/A|null) printf 'N/A'; return ;;
        *[!0-9.]*)   printf '%s' "$1"; return ;;
    esac
    awk -v v="$1" 'BEGIN{ printf "%.1f%%", v*100 }'
}

# Derive bug type(s) from CWE IDs and title/description keywords. Heuristic, so it
# favours full phrases and CWE numbers over bare acronyms to avoid false hits.
classify_bug() {
    local t tags=""
    t="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
    case "$t" in *"remote code execution"*|*"arbitrary code execution"*|*"command injection"*|*"os command"*|*"cwe-94"*|*"cwe-78"*|*"cwe-77"*) tags+=$'RCE/Command Injection\n';; esac
    case "$t" in *"cross-site scripting"*|*"cross site scripting"*|*"cwe-79"*|*"xss"*) tags+=$'XSS\n';; esac
    case "$t" in *"sql injection"*|*"sqli"*|*"cwe-89"*) tags+=$'SQLi\n';; esac
    case "$t" in *"cross-site request forgery"*|*"csrf"*|*"cwe-352"*) tags+=$'CSRF\n';; esac
    case "$t" in *"server-side request forgery"*|*"ssrf"*|*"cwe-918"*) tags+=$'SSRF\n';; esac
    case "$t" in *"path traversal"*|*"directory traversal"*|*"cwe-22"*) tags+=$'Path Traversal\n';; esac
    case "$t" in *"deserialization"*|*"cwe-502"*) tags+=$'Insecure Deserialization\n';; esac
    case "$t" in *"buffer overflow"*|*"out-of-bounds"*|*"cwe-120"*|*"cwe-787"*|*"cwe-125"*) tags+=$'Memory Corruption\n';; esac
    case "$t" in *"use after free"*|*"use-after-free"*|*"cwe-416"*) tags+=$'Use-After-Free\n';; esac
    case "$t" in *"integer overflow"*|*"cwe-190"*) tags+=$'Integer Overflow\n';; esac
    case "$t" in *"privilege escalation"*|*"elevation of privilege"*|*"cwe-269"*) tags+=$'Privilege Escalation\n';; esac
    case "$t" in *"authentication bypass"*|*"improper authentication"*|*"cwe-287"*|*"cwe-288"*) tags+=$'Auth Bypass\n';; esac
    case "$t" in *"information disclosure"*|*"sensitive information"*|*"cwe-200"*) tags+=$'Info Disclosure\n';; esac
    case "$t" in *"denial of service"*|*"cwe-400"*|*"cwe-770"*) tags+=$'DoS\n';; esac
    case "$t" in *"xml external entit"*|*"xxe"*|*"cwe-611"*) tags+=$'XXE\n';; esac
    case "$t" in *"file upload"*|*"cwe-434"*) tags+=$'File Upload\n';; esac
    [ -n "$tags" ] || { printf 'Uncategorized'; return; }
    printf '%s' "$tags" | awk 'NF && !seen[$0]++ {a[++n]=$0}
        END{ for(i=1;i<=n;i++) printf "%s%s", (i>1 ? ", " : ""), a[i] }'
}

# Fetch one CVE's bulletin JSON from Vulners and echo it (compact) on stdout.
# fields=["*"] is REQUIRED. Without it Vulners returns only a default subset and
# omits CVSS/CWE/EPSS/exploitation data. Tries the documented per-ID endpoint
# first, then falls back to the Lucene search (same endpoint the resolver uses).
# Document extraction is defensive about the response envelope. Returns 1 on miss.
vulners_fetch_doc() {
    local cve="$1" resp doc

    # 1) Documented per-ID endpoint, POST /api/v3/search/id/ with fields:["*"].
    resp="$(curl -sS -XPOST "$VULNERS_ID_API" \
        -H "Content-Type: application/json" \
        -H "X-Api-Key: ${VULNERS_API_KEY}" \
        --data "{\"id\":\"$(json_escape "$cve")\",\"fields\":[\"*\"]}" 2>/dev/null)"
    doc="$(printf '%s' "$resp" | jq -c --arg id "$cve" '
        ( (try .data.documents[$id] catch empty)          # classic v3 envelope
          // (try .[$id] catch empty)                      # top-level keyed by ID
          // (try (.data.search[]? | select((._source.id // "") == $id) | ._source) catch empty)
          // empty )' 2>/dev/null | head -n1)"
    if [ -n "$doc" ] && [ "$doc" != "null" ]; then printf '%s' "$doc"; return 0; fi

    # 2) Fallback to a Lucene search for the exact CVE, then pick its own document.
    resp="$(curl -sS -XPOST "$VULNERS_API" \
        -H "Content-Type: application/json" \
        -H "X-Api-Key: ${VULNERS_API_KEY}" \
        --data "{\"query\":\"$(json_escape "$cve")\",\"size\":20,\"fields\":[\"*\"]}" 2>/dev/null)"
    doc="$(printf '%s' "$resp" | jq -c --arg id "$cve" '
        [ .data.search[]?._source | select((.id // "") == $id) ] | .[0] // empty' 2>/dev/null)"
    if [ -n "$doc" ] && [ "$doc" != "null" ]; then printf '%s' "$doc"; return 0; fi
    return 1
}

# Fetch a CVE's record and print an enriched summary block.
# Returns 0 when the CVE was found, 1 otherwise (so the caller can count misses).
vulners_describe() {
    local cve="${1^^}" doc title desc cwe cvss_score cvss_vector epss epss_perc kev sev bug kev_color
    doc="$(vulners_fetch_doc "$cve")"
    if [ -z "$doc" ] || [ "$doc" = "null" ]; then
        printf '%s[-] %s: not found in Vulners%s\n' "$C_YELLOW" "$cve" "$C_RESET"
        return 1
    fi

    # Scalar fields in one shot (description kept separate, since it can contain tabs).
    # CVSS v3 is preferred (cvss3.cvssV3.*), falling back to the v2-style cvss.*.
    # CISA KEV has no boolean field, so infer it from enchantments.exploitation.
    IFS=$'\t' read -r title cvss_score cvss_vector cwe epss epss_perc kev < <(
        printf '%s' "$doc" | jq -r '
            [ (.title // "N/A"),
              (.cvss3.cvssV3.baseScore // .cvss.score // "N/A" | tostring),
              (.cvss3.cvssV3.vectorString // .cvss.vector // "N/A"),
              ((.cwe // []) | join(", ") | if . == "" then "N/A" else . end),
              (.epss[0].epss // "N/A" | tostring),
              (.epss[0].percentile // "N/A" | tostring),
              ( if ([.enchantments.exploitation.wildExploitedSources[]? | select(.type == "cisa_kev")] | length) > 0
                then "Yes (CISA KEV)"
                elif (.enchantments.exploitation.wildExploited == true)
                then "Exploited in the wild"
                else "No / not listed" end )
            ] | @tsv')
    desc="$(printf '%s' "$doc" | jq -r '.description // "No description available."')"

    sev="$(severity_label "$cvss_score")"
    bug="$(classify_bug "$title $desc $cwe")"
    case "$kev" in
        Yes*)       kev_color="$C_RED" ;;
        Exploited*) kev_color="$C_YELLOW" ;;
        *)          kev_color="$C_RESET" ;;
    esac

    printf '\n%s======================================================================%s\n' "$C_BOLD" "$C_RESET"
    printf '%s %s%s   %s[%s]%s\n' "$C_BOLD$C_GREEN" "$cve" "$C_RESET" "$C_YELLOW" "$sev" "$C_RESET"
    printf '%s----------------------------------------------------------------------%s\n' "$C_DIM" "$C_RESET"
    printf ' %sTitle   :%s %s\n' "$C_CYAN" "$C_RESET" "$title"
    printf ' %sBug type:%s %s\n' "$C_CYAN" "$C_RESET" "$bug"
    printf ' %sCVSS    :%s %s (%s)  %s%s%s\n' "$C_CYAN" "$C_RESET" "$cvss_score" "$sev" "$C_DIM" "$cvss_vector" "$C_RESET"
    printf ' %sEPSS    :%s %s (percentile %s)\n' "$C_CYAN" "$C_RESET" "$(fmt_epss "$epss")" "$(fmt_epss "$epss_perc")"
    printf ' %sCISA KEV:%s %s%s%s\n' "$C_CYAN" "$C_RESET" "$kev_color" "$kev" "$C_RESET"
    printf ' %sCWE     :%s %s\n' "$C_CYAN" "$C_RESET" "$cwe"
    printf '%s----------------------------------------------------------------------%s\n' "$C_DIM" "$C_RESET"
    printf '%s' "$desc" | fold -s -w 68 | sed 's/^/ /'
    printf '\n'
    return 0
}

# Argument parsing
MODE=""
ACTION=""
INPUT_TYPE="auto"   # auto | cve | name | tech  (set by -c / -n / -t)
while getopts ":smrdcntiuh" opt; do
    case "$opt" in
        s) MODE="searchsploit" ;;
        m) MODE="metasploit" ;;
        r) MODE="resolve" ;;
        d) MODE="describe" ;;
        c) INPUT_TYPE="cve" ;;
        n) INPUT_TYPE="name" ;;
        t) INPUT_TYPE="tech" ;;
        i) ACTION="install" ;;
        u) ACTION="update" ;;
        h) usage; exit 0 ;;
        \?) die "unknown flag: -$OPTARG (use -h for help)" ;;
    esac
done
shift $((OPTIND - 1))

# -i and -u are standalone actions that run and exit, no query needed.
if [ -n "$ACTION" ]; then
    case "$ACTION" in
        install) install_deps ;;
        update)  update_deps ;;
    esac
    exit $?
fi

[ -n "$MODE" ] || { usage; exit 1; }
QUERY="$*"
[ -n "$QUERY" ] || die "no search terms given. Example: ${PROG} -$( [ "$MODE" = searchsploit ] && echo s || echo m ) \"apache 2.4.49\""

# Describe mode is CVE-ID-centric, so treat input as CVE IDs by default unless
# the user explicitly routes it via -n (name) or -t (tech+version).
[ "$MODE" = "describe" ] && [ "$INPUT_TYPE" = "auto" ] && INPUT_TYPE="cve"

# Dependency checks
need curl
HAVE_JQ=0
command -v jq >/dev/null 2>&1 && HAVE_JQ=1

# Common-name input (-n) routes to Vulners only, so it needs a key and jq.
# Checked before the mode-specific prerequisites, since it's about the input itself.
if [ "$INPUT_TYPE" = "name" ]; then
    [ -n "${VULNERS_API_KEY:-}" ] || die "Common-name input (-n) needs a Vulners key - export VULNERS_API_KEY=... (or use -t for tech+version, -c for a CVE ID)."
    [ "$HAVE_JQ" -eq 1 ] || die "Common-name input (-n) needs jq - run '${PROG} -i' to install it."
fi

case "$MODE" in
    searchsploit)
        command -v searchsploit >/dev/null 2>&1 || die "searchsploit not found - run '${PROG} -i' to install dependencies."
        [ "$HAVE_JQ" -eq 1 ] || printf '%s[i] jq not found - using URL-scrape fallback for EDB-IDs%s\n' \
            "$C_YELLOW" "$C_RESET" >&2
        ;;
    metasploit)
        [ "$HAVE_JQ" -eq 1 ] || die "jq is required for Metasploit mode - run '${PROG} -i' to install it."
        MSF_DB="$(find_msf_db)" || die "Metasploit module metadata not found in any known location - run '${PROG} -u' (or 'msfconsole' once) to generate it, or export MSF_DB=/path/to/modules_metadata_base.json."
        ;;
    resolve)
        [ -n "${VULNERS_API_KEY:-}" ] || die "Resolve mode needs a Vulners key - export VULNERS_API_KEY=... first."
        [ "$HAVE_JQ" -eq 1 ] || die "jq is required for resolve mode - run '${PROG} -i' to install it."
        ;;
    describe)
        [ -n "${VULNERS_API_KEY:-}" ] || die "Describe mode (-d) needs a Vulners key - export VULNERS_API_KEY=... first."
        [ "$HAVE_JQ" -eq 1 ] || die "jq is required for describe mode - run '${PROG} -i' to install it."
        ;;
esac

# Run
banner

# Resolve mode does a direct Vulners name -> CVE lookup. CVE IDs print to stdout
# (clean and pipeable, e.g. `xploit -r Log4Shell | xargs ...`), and status goes to stderr.
if [ "$MODE" = "resolve" ]; then
    printf '%s[*] Resolving "%s" via Vulners...%s\n' "$C_BOLD" "$QUERY" "$C_RESET" >&2
    mapfile -t CVES < <(fetch_vulners_cves "$QUERY")
    if [ "${#CVES[@]}" -eq 0 ]; then
        printf '%s[-] No CVEs found for "%s".%s\n' "$C_YELLOW" "$QUERY" "$C_RESET" >&2
        exit 0
    fi
    printf '%s\n' "${CVES[@]}"
    printf '%s[+] %d CVE(s) resolved.%s\n' "$C_GREEN" "${#CVES[@]}" "$C_RESET" >&2
    exit 0
fi

# Describe mode: enrich each CVE with description, bug type, and risk scores.
if [ "$MODE" = "describe" ]; then
    printf '%s[*] Describing via Vulners (input: %s)...%s\n' "$C_BOLD" "$INPUT_TYPE" "$C_RESET"
    mapfile -t CVES < <(resolve_cves "$QUERY")
    if [ "${#CVES[@]}" -eq 0 ]; then
        printf '%s[-] No CVEs to describe for "%s".%s\n' "$C_YELLOW" "$QUERY" "$C_RESET"
        exit 0
    fi
    described=0; missing=0
    for cve in "${CVES[@]}"; do
        if vulners_describe "$cve"; then described=$((described + 1)); else missing=$((missing + 1)); fi
    done
    printf '\n%s======================================================================%s\n' "$C_BOLD" "$C_RESET"
    printf '%s[*] Summary:%s %d described | %s%d not found%s\n' \
        "$C_BOLD" "$C_RESET" "$described" "$C_YELLOW" "$missing" "$C_RESET"
    exit 0
fi

printf '%s[*] Mode:%s %s\n' "$C_BOLD" "$C_RESET" "$MODE"
printf '%s[*] Query:%s %s\n' "$C_BOLD" "$C_RESET" "$QUERY"
case "$INPUT_TYPE" in
    cve)  printf '%s[*] Input: CVE ID - using it directly (no lookup).%s\n' "$C_CYAN" "$C_RESET" ;;
    name) printf '%s[*] Input: common name - resolving via Vulners.%s\n' "$C_CYAN" "$C_RESET" ;;
    tech) printf '%s[*] Input: tech+version - searching the CVE database.%s\n' "$C_CYAN" "$C_RESET" ;;
    *)    if [ -n "${VULNERS_API_KEY:-}" ]; then
              printf '%s[*] Input: auto - Vulners + CVE database (use -c/-n/-t to target one).%s\n' "$C_CYAN" "$C_RESET"
          else
              printf '%s[*] Input: auto - CVE database%s %s(set VULNERS_API_KEY or use -c/-n/-t)%s\n' \
                  "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
          fi ;;
esac

mapfile -t CVES < <(resolve_cves "$QUERY")

if [ "${#CVES[@]}" -eq 0 ]; then
    printf '%s[-] No CVE IDs returned by the search API for that query.%s\n' "$C_YELLOW" "$C_RESET"
    exit 0
fi

printf '%s[+] %d CVE(s) found. Checking for exploits...%s\n\n' \
    "$C_GREEN" "${#CVES[@]}" "$C_RESET"

hits=0
no_results=0

for cve in "${CVES[@]}"; do
    if [ "$MODE" = "searchsploit" ]; then
        mapfile -t found < <(searchsploit_lookup "$cve")
    else
        mapfile -t found < <(metasploit_lookup "$cve")
    fi

    if [ "${#found[@]}" -gt 0 ]; then
        hits=$((hits + 1))
        printf '%s[+] %s%s\n' "$C_GREEN$C_BOLD" "$cve" "$C_RESET"
        for item in "${found[@]}"; do
            if [ "$MODE" = "searchsploit" ]; then
                printf '      %s EDB-ID:%s %s\n' "$C_CYAN" "$C_RESET" "$item"
            else
                printf '      %s module:%s %s\n' "$C_CYAN" "$C_RESET" "$item"
            fi
        done
    else
        # Omit per-CVE "no results" lines to keep output clean. Only the
        # running total is reported in the summary below.
        no_results=$((no_results + 1))
    fi
done

# Summary
printf '\n%s----------------------------------------%s\n' "$C_BOLD" "$C_RESET"
printf '%s[*] Summary:%s %d CVE(s) checked | %s%d with exploits%s | %s%d with no results%s\n' \
    "$C_BOLD" "$C_RESET" \
    "${#CVES[@]}" \
    "$C_GREEN" "$hits" "$C_RESET" \
    "$C_YELLOW" "$no_results" "$C_RESET"
