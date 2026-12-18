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
# Results per API request. Vulners caps this at 100/request (its documented max);
# search.cve.org is requested at the same page size. Override via env.
CVE_SIZE="${CVE_SIZE:-100}"
# Total CVEs to pull across pages (Vulners paginates with `skip`; its hard window
# is 10000 docs). Default keeps one page per source; raise it to dig deeper.
CVE_MAX="${CVE_MAX:-100}"
# How many of the resolved CVE results to act on. This caps what resolve mode prints
# and what -s/-m/-d work through. Left empty it means no cap, so every mode behaves
# as it always has (resolve keeps its top 2, the others check every CVE that
# resolve_cves returned). Set it with -l N, where N is 2 or more, because 2 was
# resolve mode's original window and the smallest result set worth keeping.
CVE_LIMIT="${CVE_LIMIT:-}"
# Scratch file where fetch_cves records the CVE database's full match count, so the
# main run can flag an over-broad query. Set at runtime (see the run section).
CVE_TOTAL_FILE=""
# Metasploit module metadata DB. Left empty so it is auto-detected at runtime
# across distros/install methods (see find_msf_db). Export MSF_DB to force a path.
MSF_DB="${MSF_DB:-}"
# Install targets for the git and manual fallbacks (FHS-standard, override via env).
EXPLOITDB_DIR="${EXPLOITDB_DIR:-/opt/exploitdb}"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"

# GitHub PoC mode (-g) reads Vulners' sploithound collection. SploitHound vets
# public GitHub repos for fake exploits and hidden malware and files the ones
# worth running as type:sploithound documents, so one Lucene query by CVE returns
# the vetted PoC with a link to the repo and a link to the evidence. A free key
# reaches it. The sploithound endpoint is a single Vulners search call.
VULNERS_SEARCH_API="${VULNERS_SEARCH_API:-https://vulners.com/api/v3/search/lucene}"
# Vulners page for a sploithound document, where the full analysis lives. %s is
# the document id. -g prints this so you can read the evidence before you run anything.
SPLOITHOUND_VHREF="${SPLOITHOUND_VHREF:-https://vulners.com/sploithound/%s}"

# Nuclei mode (-y) searches the templates you already have on disk, so it works
# offline and matches what nuclei will actually run. The directory is resolved at
# runtime (see resolve_nuclei_dir); set NUCLEI_TEMPLATES_PATH to force a path, or
# NUCLEI_CONFIG_DIR to point at a non-default config location.
NUCLEI_TEMPLATES_PATH="${NUCLEI_TEMPLATES_PATH:-}"
NUCLEI_CONFIG_DIR="${NUCLEI_CONFIG_DIR:-$HOME/.config/nuclei}"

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
  ${PROG} -g "<input>"           SploitHound-vetted GitHub PoCs from Vulners (needs key)
  ${PROG} -y "<input>"           Nuclei detection template path for each CVE, from your local templates
  ${PROG} -r "<common name>"     resolve a common vuln name to CVE IDs (Vulners; needs \$VULNERS_API_KEY)
  ${PROG} -d "<CVE id>"          describe a CVE: desc, bug type, CVSS/EPSS/CISA KEV (Vulners; needs key)
  ${PROG} -i                     install dependencies (searchsploit, metasploit, nuclei, jq, curl)
  ${PROG} -u                     update dependencies, exploit databases, and nuclei templates
  ${PROG} -h                     show this help

${C_BOLD}Input type${C_RESET} (optional, combine with -s/-m/-g/-y; omit to auto-use all sources):
  -c   input is a CVE ID        ${C_DIM}# e.g. CVE-2021-44228 -> used directly, no search${C_RESET}
  -n   input is a common name   ${C_DIM}# e.g. Log4Shell      -> Vulners only (needs key)${C_RESET}
  -t   input is tech + version  ${C_DIM}# e.g. apache 2.4.49  -> CVE database only${C_RESET}

${C_BOLD}Result cap${C_RESET} (optional):
  -l <N>   keep at most N CVE results, N >= 2   ${C_DIM}# resolve shows 2 by default; raise it, or cap -s/-m/-d/-g/-y${C_RESET}

${C_BOLD}Examples:${C_RESET}
  ${PROG} -s -t "apache 2.4.49"  ${C_DIM}# tech+version via CVE database${C_RESET}
  ${PROG} -m -n "eternalblue"    ${C_DIM}# common name via Vulners${C_RESET}
  ${PROG} -s -c "CVE-2021-44228" ${C_DIM}# a known CVE ID, straight to searchsploit${C_RESET}
  ${PROG} -r "Log4Shell"         ${C_DIM}# -> CVE-2021-44228 ...${C_RESET}
  ${PROG} -r -l 5 "spring4shell" ${C_DIM}# resolve a name, show the top 5 CVEs instead of 2${C_RESET}
  ${PROG} -s -t -l 20 "apache 2.4" ${C_DIM}# check the 20 newest matching CVEs for exploits${C_RESET}
  ${PROG} -d "CVE-2021-44228"    ${C_DIM}# full risk profile for one CVE${C_RESET}
  ${PROG} -d -n "Log4Shell"      ${C_DIM}# resolve the name, then describe each CVE${C_RESET}
  ${PROG} -g -c "CVE-2024-4577"  ${C_DIM}# SploitHound-vetted GitHub PoC for one CVE${C_RESET}
  ${PROG} -g -n "Log4Shell"      ${C_DIM}# resolve the name, then list vetted PoCs${C_RESET}
  ${PROG} -y -c "CVE-2021-44228" ${C_DIM}# find the local Nuclei template path for one CVE${C_RESET}
  ${PROG} -r "Log4Shell" | xargs -n1 ${PROG} -y -c   ${C_DIM}# resolve a name, then locate each template${C_RESET}
  ${PROG} -i                     ${C_DIM}# first-time setup${C_RESET}

${C_BOLD}Env:${C_RESET} export ${C_BOLD}VULNERS_API_KEY${C_RESET}=... for -r, -d, -g and common-name (-n) input.
     ${C_BOLD}NUCLEI_TEMPLATES_PATH${C_RESET}=... forces the template directory -y searches (otherwise auto-detected).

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

# Install nuclei, the engine behind -y. Most package managers that ship it call
# the package "nuclei"; otherwise build it with Go, which needs the toolchain on
# PATH. The templates are a separate download, handled by nuclei_update_templates.
install_nuclei() {
    if command -v nuclei >/dev/null 2>&1; then ok "nuclei already present"; return 0; fi
    local pm; pm="$(detect_pm)" || true
    case "${pm:-}" in
        apt-get) info "Installing nuclei via apt..."; $SUDO apt-get install -y nuclei && { ok "nuclei installed"; return 0; } ;;
        brew)    info "Installing nuclei via brew...";  pm_install brew nuclei  && { ok "nuclei installed"; return 0; } ;;
        pacman)  info "Installing nuclei via pacman..."; pm_install pacman nuclei && { ok "nuclei installed"; return 0; } ;;
    esac
    # Fallback: build it with Go.
    if command -v go >/dev/null 2>&1; then
        info "Package unavailable via '${pm:-none}' - building nuclei with 'go install'..."
        if go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest; then
            if ! command -v nuclei >/dev/null 2>&1; then
                local gobin; gobin="$(go env GOBIN 2>/dev/null)"; [ -n "$gobin" ] || gobin="$(go env GOPATH 2>/dev/null)/bin"
                warn "nuclei built into $gobin, which is not on your PATH yet. Add it, then re-run."
            fi
            ok "nuclei installed (go)"; return 0
        fi
        warn "go install failed."
    fi
    warn "Could not install nuclei automatically. Grab a release binary from https://github.com/projectdiscovery/nuclei/releases."
    return 1
}

# Download or refresh the nuclei template store so -y has templates to search.
# Runs as the invoking user so the templates land in that user's config, not root's.
nuclei_update_templates() {
    command -v nuclei >/dev/null 2>&1 || { warn "nuclei not installed - skipping templates. Run '${PROG} -i' first."; return 1; }
    info "Downloading/refreshing nuclei templates..."
    if nuclei -update-templates >/dev/null 2>&1; then
        local dir; dir="$(resolve_nuclei_dir)"
        ok "nuclei templates ready -> ${dir}"
    else
        warn "nuclei template update reported issues (try: nuclei -update-templates)"
    fi
}

install_deps() {
    banner
    info "Installing dependencies for '${PROG}'..."
    local pm
    if ! pm="$(detect_pm)"; then
        warn "No supported package manager found (apt/dnf/yum/pacman/zypper/brew)."
        warn "Install curl, jq, git, searchsploit, metasploit and nuclei manually, then re-run."
        return 1
    fi
    info "Package manager: $pm"
    pm_refresh "$pm"

    ensure_pkg "$pm" curl curl
    ensure_pkg "$pm" jq   jq
    ensure_pkg "$pm" git  git

    install_searchsploit
    install_metasploit
    install_nuclei
    # Pull the templates now so -y works straight after a clone and install.
    nuclei_update_templates

    echo
    info "Verifying install..."
    check_tool curl
    check_tool jq
    check_tool searchsploit
    check_tool msfconsole
    check_tool nuclei
    if db="$(find_msf_db)"; then
        ok "Metasploit module DB present -> $db"
    else
        warn "Module DB not found in any known location yet."
        warn "Run 'msfconsole' once (or '${PROG} -u') to generate ~/.msf4/store/modules_metadata_base.json before using -m."
    fi
    if command -v nuclei >/dev/null 2>&1; then
        local ndir; ndir="$(resolve_nuclei_dir)"
        if [ -d "$ndir" ]; then ok "Nuclei templates present -> $ndir"
        else warn "Nuclei templates not found yet - run '${PROG} -u' (or 'nuclei -update-templates') before using -y."; fi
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
            apt-get) $SUDO apt-get install -y --only-upgrade metasploit-framework exploitdb nuclei 2>/dev/null || true ;;
            pacman)  $SUDO pacman -S --noconfirm metasploit nuclei 2>/dev/null || true ;;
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

    # Refresh the nuclei template store used by -y, and the engine where it can.
    if command -v nuclei >/dev/null 2>&1; then
        info "Updating nuclei engine..."
        nuclei -update >/dev/null 2>&1 || warn "nuclei engine update reported issues (a package-managed nuclei updates with its package)"
        nuclei_update_templates
    else
        warn "nuclei not installed - run '${PROG} -i' first."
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

# Pull the first "key":"value" string out of a JSON blob without needing jq.
# Used for light error reporting on the CVE path, which stays jq-free.
json_grab() {
    printf '%s' "$2" \
        | grep -oE "\"$1\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" \
        | head -n1 \
        | sed -E "s/^\"$1\"[[:space:]]*:[[:space:]]*\"//; s/\"$//"
}

# Query the CVE search API and emit a de-duplicated list of CVE IDs, in the order the API returned them.
# The endpoint is OpenSearch-backed: `size` is the page length and `from` is the
# offset. Unknown body fields are rejected with an error object, and the response
# carries resultsTotal so we know when to stop. Paging past from+size=10000 hits
# the OpenSearch max_result_window, so we cap there.
fetch_cves() {
    local query="$1" payload resp ids id from=0 page added total
    declare -A seen_ids=()

    while [ "$from" -lt "$CVE_MAX" ] && [ "$from" -lt 10000 ]; do
        page=$(( CVE_MAX - from )); [ "$page" -gt "$CVE_SIZE" ] && page="$CVE_SIZE"
        [ "$page" -gt 100 ] && page=100
        [ $(( from + page )) -gt 10000 ] && page=$(( 10000 - from ))
        payload="{\"query\":\"$(json_escape "$query")\",\"size\":${page},\"from\":${from}}"

        resp="$(curl -s -X POST "$CVE_API" \
            -H "Content-Type: application/json" \
            --data "$payload")"

        # A rejected request comes back as [{"error":"...","message":"..."}] rather
        # than results. The closing quote in the pattern keeps it from matching the
        # normal "errors":[] field. Report the reason and stop.
        if printf '%s' "$resp" | grep -q '"error"[[:space:]]*:'; then
            warn "CVE API error: $(json_grab message "$resp")"
            break
        fi
        # A query that parsed but failed server-side flips searchStatus off "ok".
        if printf '%s' "$resp" | grep -q '"searchStatus"' \
           && ! printf '%s' "$resp" | grep -q '"searchStatus"[[:space:]]*:[[:space:]]*"ok"'; then
            warn "CVE API search failed for \"$query\"."
            break
        fi

        ids="$(printf '%s' "$resp" \
            | grep -oE '"cveId"[[:space:]]*:[[:space:]]*"[^"]*"' \
            | grep -oE 'CVE-[0-9]{4}-[0-9]+')"
        [ -n "$ids" ] || break

        added=0
        while IFS= read -r id; do
            [ -n "$id" ] || continue
            if [ -z "${seen_ids[$id]:-}" ]; then
                seen_ids[$id]=1
                printf '%s\n' "$id"
                added=$(( added + 1 ))
            fi
        done <<< "$ids"
        [ "$added" -eq 0 ] && break

        # resultsTotal is the full match count for the query. Once from+page reaches
        # it there is nothing left to fetch. Stash it so the caller can tell the user
        # when a term matched far more than CVE_MAX pulled.
        total="$(printf '%s' "$resp" \
            | grep -oE '"resultsTotal"[[:space:]]*:[[:space:]]*[0-9]+' \
            | grep -oE '[0-9]+$' | head -n1)"
        [ -n "$total" ] && [ -n "${CVE_TOTAL_FILE:-}" ] && printf '%s' "$total" > "$CVE_TOTAL_FILE"
        [ -n "$total" ] && [ $(( from + page )) -ge "$total" ] && break

        from=$(( from + page ))
    done
}

# Resolve a common vulnerability name to CVE IDs via the Vulners Lucene API.
fetch_vulners_cves() {
    local query="$1"
    [ -n "${VULNERS_API_KEY:-}" ] || return 0
    if [ "$HAVE_JQ" -ne 1 ]; then
        warn "jq required for Vulners name resolution - skipping (CVE search still runs)."
        return 0
    fi

    # Vulners returns at most maxSearchSize hits per request (100 on a standard
    # key), so page through with `skip` up to CVE_MAX and the API's 10000-doc
    # window. The same CVE shows up under several bulletins, so de-duplicate across
    # all pages while keeping first-seen order.
    local resp payload skip=0 page n cap=100 m
    {
        while [ "$skip" -lt "$CVE_MAX" ] && [ "$skip" -lt 10000 ]; do
            page=$(( CVE_MAX - skip )); [ "$page" -gt "$CVE_SIZE" ] && page="$CVE_SIZE"
            [ "$page" -gt "$cap" ] && page="$cap"
            payload="{\"query\":\"$(json_escape "$query")\",\"size\":${page},\"skip\":${skip},\"fields\":[\"id\",\"title\",\"cvelist\"]}"
            resp="$(curl -sS -XPOST "$VULNERS_API" \
                -H "Content-Type: application/json" \
                -H "X-Api-Key: ${VULNERS_API_KEY}" \
                --data "$payload" 2>/dev/null)"

            # A bad key, a rate limit, or a malformed query comes back as an error
            # envelope. Say why and stop the run instead of looping on it.
            if printf '%s' "$resp" | jq -e '.result? == "error"' >/dev/null 2>&1; then
                warn "Vulners API error: $(printf '%s' "$resp" | jq -r '.data.error? // "unknown error"')"
                break
            fi

            # The server reports its own per-request ceiling. Honor it from here so a
            # key capped below 100 still pages correctly.
            m="$(printf '%s' "$resp" | jq -r '.data.maxSearchSize // empty' 2>/dev/null)"
            [[ "$m" =~ ^[0-9]+$ ]] && [ "$m" -gt 0 ] && cap="$m"

            n="$(printf '%s' "$resp" | jq -r '(.data.search // []) | length' 2>/dev/null)"
            [[ "$n" =~ ^[0-9]+$ ]] && [ "$n" -gt 0 ] || break
            printf '%s' "$resp" | jq -r '.data.search[]?._source.cvelist[]?' 2>/dev/null
            [ "$n" -lt "$page" ] && break    # short page means the result set ran out
            skip=$(( skip + page ))
        done
    } | grep -oE 'CVE-[0-9]{4}-[0-9]+' | awk '!seen[$0]++'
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

# The two lookups above map a known CVE to an exploit. A bare keyword such as "smb"
# resolves to the newest few hundred CVEs, which almost never carry a public exploit
# yet, so that path comes up empty on general terms. The two functions below search
# the exploit sources by keyword instead, which is where "smb" turns up EternalBlue,
# MS08-067 and the like. read -ra splits the query on whitespace without glob
# expansion, and every token must match (AND), so "smb 1.0" still narrows.

# Echo "EDB-ID<TAB>Title" for each ExploitDB entry matching the raw keyword(s).
searchsploit_keyword() {
    local -a terms; read -ra terms <<< "$1"
    [ "${#terms[@]}" -gt 0 ] || return 0
    if [ "$HAVE_JQ" -eq 1 ]; then
        searchsploit "${terms[@]}" -j 2>/dev/null \
            | jq -r '.RESULTS_EXPLOIT[]? | [.["EDB-ID"], .Title] | @tsv' 2>/dev/null \
            | awk -F'\t' 'NF && !seen[$1]++'
    else
        # No jq, so scrape numeric IDs from the -w URL listing. Titles are lost here.
        searchsploit "${terms[@]}" -w 2>/dev/null \
            | grep -oE 'exploit-db\.com/exploits/[0-9]+' \
            | grep -oE '[0-9]+$' | awk '!seen[$0]++'
    fi
}

# Echo Metasploit module path(s) whose name, fullname or description contain every
# keyword token. DB comes in on stdin so --args can take the tokens as positionals.
metasploit_keyword() {
    local -a toks; read -ra toks <<< "${1,,}"
    [ "${#toks[@]}" -gt 0 ] || return 0
    jq -r --args '
        [ $ARGS.positional[] ] as $t
        | to_entries[]
        | ( .key + " " + (.value.name // "") + " " + (.value.description // "")
            | ascii_downcase ) as $hay
        | select( all($t[]; . as $w | $hay | contains($w)) )
        | .key
    ' "${toks[@]}" < "$MSF_DB" 2>/dev/null | awk 'NF && !seen[$0]++'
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

# SploitHound PoCs (-g) and local Nuclei detections (-y)

# Pull the SploitHound-vetted PoC(s) for one CVE. SploitHound checks public
# GitHub repos for fake exploits and hidden malware, and Vulners files the ones
# worth running as type:sploithound documents, so a single Lucene query by CVE
# returns the vetted PoC with its repo href. A free key reaches this collection.
# Emits one TSV row per PoC:  <id>\t<href>\t<published>\t<title>\t<description>
vulners_sploithound() {
    local cve="${1^^}" resp size="$CVE_SIZE"
    [ "$size" -gt 100 ] && size=100
    resp="$(curl -sS -XPOST "$VULNERS_SEARCH_API" \
        -H "Content-Type: application/json" \
        -H "X-Api-Key: ${VULNERS_API_KEY}" \
        --data "{\"query\":\"type:sploithound AND $(json_escape "$cve")\",\"skip\":0,\"size\":${size},\"fields\":[\"id\",\"title\",\"description\",\"published\",\"href\",\"sourceHref\",\"cvelist\"]}" 2>/dev/null)"

    if printf '%s' "$resp" | jq -e '.result? == "error"' >/dev/null 2>&1; then
        warn "Vulners API error for $cve: $(printf '%s' "$resp" | jq -r '.data.error? // "unknown"')"
        return 1
    fi

    printf '%s' "$resp" | jq -r '
        .data.search[]?._source
        | [ (.id // "N/A"),
            (.href // .sourceHref // "N/A"),
            ((.published // "") | sub("T.*"; "")),
            ((.title // "N/A") | gsub("[\t\n]"; " ")),
            ((.description // "") | gsub("[\t\n]"; " ")) ]
        | @tsv' 2>/dev/null
}

# Print the SploitHound report for one CVE. Returns 0 when a vetted PoC exists.
sploithound_report_cve() {
    local cve="${1^^}" rows id href pub title desc found=0
    mapfile -t rows < <(vulners_sploithound "$cve")
    if [ "${#rows[@]}" -eq 0 ]; then
        printf '%s[-] %s: no SploitHound-vetted PoC%s\n' "$C_YELLOW" "$cve" "$C_RESET"
        return 1
    fi
    printf '%s[+] %s%s  %s(%d vetted PoC)%s\n' \
        "$C_GREEN$C_BOLD" "$cve" "$C_RESET" "$C_DIM" "${#rows[@]}" "$C_RESET"
    local r
    for r in "${rows[@]}"; do
        IFS=$'\t' read -r id href pub title desc <<< "$r"
        found=$((found + 1))
        printf '      %srepo :%s %s\n' "$C_CYAN" "$C_RESET" "$href"
        printf '      %swhat :%s %s%s%s\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$title" "$C_RESET"
        [ -n "$pub" ] && printf '      %sadded:%s %s\n' "$C_CYAN" "$C_RESET" "$pub"
        # The sploithound page carries the full analysis: what the code does and
        # whether the CVE claim holds. Read it before you run anything.
        [ "$id" != "N/A" ] && printf '      %svet  :%s '"$SPLOITHOUND_VHREF"'\n' "$C_CYAN" "$C_RESET" "$id"
        if [ -n "$desc" ]; then
            printf '      %sanalysis:%s\n' "$C_CYAN" "$C_RESET"
            printf '%s' "$desc" | fold -s -w 66 | sed 's/^/        /'
        fi
        printf '\n'
    done
    return 0
}

# Resolve the directory nuclei keeps its templates in. Precedence matches
# nuclei's own: NUCLEI_TEMPLATES_PATH wins, then the path recorded in the config,
# then the known defaults, first that exists. Prints the path. Returns 1 when
# nothing on disk matches, so the caller can tell the user to run -u.
resolve_nuclei_dir() {
    local d="${NUCLEI_TEMPLATES_PATH:-}" cfg="${NUCLEI_CONFIG_DIR}/.templates-config.json" c
    if [ -z "$d" ] && command -v jq >/dev/null 2>&1 && [ -f "$cfg" ]; then
        d="$(jq -r '."nuclei-templates-directory" // empty' "$cfg" 2>/dev/null)"
    fi
    if [ -z "$d" ] && [ -f "${NUCLEI_CONFIG_DIR}/config.yaml" ]; then
        d="$(grep -oE 'nuclei-templates-directory:[[:space:]]*[^[:space:]]+' "${NUCLEI_CONFIG_DIR}/config.yaml" 2>/dev/null | awk '{print $2}' | head -n1)"
    fi
    for c in "$d" "$HOME/.local/nuclei-templates" "$HOME/.config/nuclei-templates" "$HOME/nuclei-templates"; do
        [ -n "$c" ] && [ -d "$c" ] && { printf '%s' "$c"; return 0; }
    done
    printf '%s' "${d:-$HOME/.local/nuclei-templates}"   # best-effort path for the message
    return 1
}

# Print the local Nuclei template path(s) for one CVE. Looks first for a file
# named after the CVE, then for any template referencing it, since the id also
# lives inside under classification. Prints paths, runs nothing.
nuclei_for_cve() {
    local cve="${1^^}" dir hits
    dir="$NUCLEI_DIR"
    hits="$( { find "$dir" -type f \( -iname "${cve}.yaml" -o -iname "${cve}.yml" \) 2>/dev/null
               grep -rIlw --include='*.yaml' --include='*.yml' "$cve" "$dir" 2>/dev/null; } | sort -u )"
    if [ -z "$hits" ]; then
        printf '%s[-] %s: no local Nuclei template%s\n' "$C_YELLOW" "$cve" "$C_RESET"
        return 1
    fi
    printf '%s[+] %s%s\n' "$C_GREEN$C_BOLD" "$cve" "$C_RESET"
    local p
    while IFS= read -r p; do
        [ -n "$p" ] || continue
        printf '      %spath:%s %s\n' "$C_CYAN" "$C_RESET" "$p"
    done <<< "$hits"
    printf '\n'
    return 0
}

# Argument parsing
MODE=""
ACTION=""
INPUT_TYPE="auto"   # auto | cve | name | tech  (set by -c / -n / -t)
while getopts ":smrdgycntiuhl:" opt; do
    case "$opt" in
        s) MODE="searchsploit" ;;
        m) MODE="metasploit" ;;
        r) MODE="resolve" ;;
        d) MODE="describe" ;;
        g) MODE="github" ;;
        y) MODE="nuclei" ;;
        c) INPUT_TYPE="cve" ;;
        n) INPUT_TYPE="name" ;;
        t) INPUT_TYPE="tech" ;;
        l) CVE_LIMIT="$OPTARG" ;;
        i) ACTION="install" ;;
        u) ACTION="update" ;;
        h) usage; exit 0 ;;
        :) die "flag -$OPTARG needs a value (e.g. -l 10)" ;;
        \?) die "unknown flag: -$OPTARG (use -h for help)" ;;
    esac
done
shift $((OPTIND - 1))

# Validate the -l / CVE_LIMIT cap when one was supplied (via the flag or the env).
# It has to be a whole number of at least 2: 2 is resolve mode's original window and
# the floor the feature was asked for.
if [ -n "$CVE_LIMIT" ]; then
    case "$CVE_LIMIT" in
        ''|*[!0-9]*) die "result cap (-l) must be a whole number >= 2 (got: $CVE_LIMIT)" ;;
    esac
    [ "$CVE_LIMIT" -ge 1 ] || die "result cap (-l) must be at least 1 (got: $CVE_LIMIT)"
fi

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

# Describe, GitHub and Nuclei modes are CVE-ID-centric, so treat input as CVE IDs
# by default unless the user explicitly routes it via -n (name) or -t (tech+version).
case "$MODE" in
    describe|github|nuclei) [ "$INPUT_TYPE" = "auto" ] && INPUT_TYPE="cve" ;;
esac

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
    github)
        [ -n "${VULNERS_API_KEY:-}" ] || die "SploitHound mode (-g) needs a Vulners key - export VULNERS_API_KEY=... first."
        [ "$HAVE_JQ" -eq 1 ] || die "jq is required for -g - run '${PROG} -i' to install it."
        ;;
    nuclei)
        # -y reads local templates, so it needs find and grep (always present).
        # Resolve the directory now and fail early with a clear fix if it is missing.
        NUCLEI_DIR="$(resolve_nuclei_dir)" || die "No nuclei templates found (looked in $NUCLEI_DIR). Run '${PROG} -u' or 'nuclei -update-templates' first, or set NUCLEI_TEMPLATES_PATH."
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
    # Keep the best matches in the relevance order Vulners returned them. The window
    # is 2 unless -l (or CVE_LIMIT in the environment) raised it.
    top="${CVE_LIMIT:-2}"
    [ "${#CVES[@]}" -lt "$top" ] && top="${#CVES[@]}"
    printf '%s\n' "${CVES[@]:0:top}"
    printf '%s[+] %d CVE(s) resolved, showing top %d.%s\n' \
        "$C_GREEN" "${#CVES[@]}" "$top" "$C_RESET" >&2
    exit 0
fi

# Describe mode: enrich each CVE with description, bug type, and risk scores.
if [ "$MODE" = "describe" ]; then
    printf '%s[*] Describing via Vulners (input: %s)...%s\n' "$C_BOLD" "$INPUT_TYPE" "$C_RESET"
    mapfile -t CVES < <(resolve_cves "$QUERY")
    # Honour the -l / CVE_LIMIT cap, keeping the first N (resolve_cves returns the
    # newest or most relevant first). No cap set means describe them all.
    if [ -n "$CVE_LIMIT" ] && [ "${#CVES[@]}" -gt "$CVE_LIMIT" ]; then
        CVES=( "${CVES[@]:0:CVE_LIMIT}" )
    fi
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

# GitHub mode: resolve the input to CVEs, then list the SploitHound-vetted PoC
# for each. The resolve step and the -l cap work exactly as they do for describe.
if [ "$MODE" = "github" ]; then
    printf '%s[*] SploitHound-vetted GitHub PoCs via Vulners (input: %s)...%s\n' \
        "$C_BOLD" "$INPUT_TYPE" "$C_RESET"
    mapfile -t CVES < <(resolve_cves "$QUERY")
    if [ -n "$CVE_LIMIT" ] && [ "${#CVES[@]}" -gt "$CVE_LIMIT" ]; then
        CVES=( "${CVES[@]:0:CVE_LIMIT}" )
    fi
    if [ "${#CVES[@]}" -eq 0 ]; then
        printf '%s[-] No CVEs to check for "%s".%s\n' "$C_YELLOW" "$QUERY" "$C_RESET"
        exit 0
    fi
    with=0; without=0
    for cve in "${CVES[@]}"; do
        if sploithound_report_cve "$cve"; then with=$((with + 1)); else without=$((without + 1)); fi
    done
    printf '%s----------------------------------------%s\n' "$C_BOLD" "$C_RESET"
    printf '%s[*] Summary:%s %d CVE(s) checked | %s%d with a vetted PoC%s | %s%d without%s\n' \
        "$C_BOLD" "$C_RESET" "${#CVES[@]}" "$C_GREEN" "$with" "$C_RESET" "$C_YELLOW" "$without" "$C_RESET"
    printf '%s[i] SploitHound vets the repo, but read the analysis before you run anything.%s\n' \
        "$C_DIM" "$C_RESET"
    exit 0
fi

# Nuclei mode: resolve the input to CVEs, then print each template path.
if [ "$MODE" = "nuclei" ]; then
    printf '%s[*] Nuclei templates (input: %s, searching %s)...%s\n' \
        "$C_BOLD" "$INPUT_TYPE" "$NUCLEI_DIR" "$C_RESET"
    mapfile -t CVES < <(resolve_cves "$QUERY")
    if [ -n "$CVE_LIMIT" ] && [ "${#CVES[@]}" -gt "$CVE_LIMIT" ]; then
        CVES=( "${CVES[@]:0:CVE_LIMIT}" )
    fi
    if [ "${#CVES[@]}" -eq 0 ]; then
        printf '%s[-] No CVEs to check for "%s".%s\n' "$C_YELLOW" "$QUERY" "$C_RESET"
        exit 0
    fi
    with=0; without=0
    for cve in "${CVES[@]}"; do
        if nuclei_for_cve "$cve"; then with=$((with + 1)); else without=$((without + 1)); fi
    done
    printf '%s----------------------------------------%s\n' "$C_BOLD" "$C_RESET"
    printf '%s[*] Summary:%s %d CVE(s) checked | %s%d with templates%s | %s%d without%s\n' \
        "$C_BOLD" "$C_RESET" "${#CVES[@]}" "$C_GREEN" "$with" "$C_RESET" "$C_YELLOW" "$without" "$C_RESET"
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

# fetch_cves records the database's full match count here, so we can flag a query
# that matched far more than CVE_MAX pulled.
CVE_TOTAL_FILE="$(mktemp)"
trap 'rm -f "$CVE_TOTAL_FILE"' EXIT

mapfile -t CVES < <(resolve_cves "$QUERY")

# Honour the -l / CVE_LIMIT cap on the resolved set, keeping the first N (they come
# newest or most relevant first). The keyword search below runs on the raw query and
# stays untouched, since it returns exploit IDs rather than CVEs.
if [ -n "$CVE_LIMIT" ] && [ "${#CVES[@]}" -gt "$CVE_LIMIT" ]; then
    CVES=( "${CVES[@]:0:CVE_LIMIT}" )
fi

# Direct keyword search of the exploit source, run on the raw query. This is what
# makes a general term work: it matches exploit titles and module names outright,
# instead of leaning on the CVE path, whose newest-first results seldom carry a
# public exploit. Skipped only when the input is already a CVE ID.
kw_hits=0
if [ "$INPUT_TYPE" != "cve" ]; then
    if [ "$MODE" = "searchsploit" ]; then
        mapfile -t KW < <(searchsploit_keyword "$QUERY")
    else
        mapfile -t KW < <(metasploit_keyword "$QUERY")
    fi
    if [ "${#KW[@]}" -gt 0 ]; then
        printf '%s[+] Direct %s matches for "%s":%s\n' "$C_GREEN$C_BOLD" "$MODE" "$QUERY" "$C_RESET"
        for item in "${KW[@]}"; do
            [ -n "$item" ] || continue
            if [ "$MODE" = "searchsploit" ]; then
                id="${item%%$'\t'*}"; title="${item#*$'\t'}"
                [ "$title" = "$item" ] && title=""
                printf '      %sEDB-ID:%s %-7s %s%s%s\n' "$C_CYAN" "$C_RESET" "$id" "$C_DIM" "$title" "$C_RESET"
            else
                printf '      %smodule:%s %s\n' "$C_CYAN" "$C_RESET" "$item"
            fi
            kw_hits=$(( kw_hits + 1 ))
        done
        printf '\n'
    fi
fi

# When the database matched many more CVEs than CVE_MAX pulled, the checked set is
# only the newest slice. Say so and point at how to narrow or widen it.
if [ "$INPUT_TYPE" != "cve" ] && [ -s "$CVE_TOTAL_FILE" ]; then
    total_matched="$(cat "$CVE_TOTAL_FILE")"
    if [[ "$total_matched" =~ ^[0-9]+$ ]] && [ "$total_matched" -gt "${#CVES[@]}" ]; then
        printf '%s[!] "%s" matched %s CVEs in the database; only the newest %d were checked.%s\n' \
            "$C_YELLOW" "$QUERY" "$total_matched" "${#CVES[@]}" "$C_RESET"
        printf '%s    Add a version to narrow it, or raise CVE_MAX to check more.%s\n\n' \
            "$C_DIM" "$C_RESET"
    fi
fi

if [ "${#CVES[@]}" -eq 0 ]; then
    [ "$kw_hits" -eq 0 ] && printf '%s[-] No CVE IDs or direct matches for that query.%s\n' "$C_YELLOW" "$C_RESET"
    printf '\n%s----------------------------------------%s\n' "$C_BOLD" "$C_RESET"
    printf '%s[*] Summary:%s 0 CVE(s) checked | %s%d direct keyword match(es)%s\n' \
        "$C_BOLD" "$C_RESET" "$C_GREEN" "$kw_hits" "$C_RESET"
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
        # One quiet per-CVE miss. Only the running total lands in the summary.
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
[ "$INPUT_TYPE" != "cve" ] && printf '%s[*] Direct keyword matches:%s %s%d%s\n' \
    "$C_BOLD" "$C_RESET" "$C_GREEN" "$kw_hits" "$C_RESET"
