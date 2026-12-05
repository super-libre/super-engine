#!/bin/bash
# End-to-end install verification: performs a REAL install of a product's
# REAL published release onto THIS machine, asserts the complete installed
# tree, then runs the product's uninstall.sh and asserts nothing is left
# behind.
#
# This is the counterpart to a product's scripts/test-install.sh, which only
# covers install.sh's pure, network-free logic (arch detection, channel
# validation, tag resolution from fixture JSON). Nothing there — and nothing
# in the installer's own `--dry-run` e2e test — ever writes a file, escalates,
# or runs post-install. That is what this script covers.
#
# Two passes run per channel, each install → assert → uninstall → assert-clean:
#
#   1. Bootstrap pass. `install.sh --<channel>`, the documented `curl | bash`
#      path: it resolves the release, downloads the installer asset published
#      with it, and execs that. This is the released installer, so the pass
#      verifies the bootstrap's own resolution and asset naming against a real
#      release.
#   2. Local pass. The same install driven by a locally built installer
#      ($<PREFIX>_INSTALLER_BIN), so changes to the installer in a PR are what
#      is under test rather than whatever the last release shipped.
#
# The fixture is deliberately the *published* tarball rather than one built
# here: it makes the job cheap (only the installer binary compiles — no GUI
# crates) and it tests exactly the path real users and the in-app updater take.
# The trade-off is that a change to the dist layout (a new resource in the
# product's release.yml that stage::build_manifest starts requiring) fails this
# test until that release actually ships.
#
# The COSMIC applet comes from its own releases, in
# super-libre/super-cosmic-applet, which the local pass's installer installs
# the newest of. So that pass also needs one published there.
#
# Usage, from the root of the product's checkout:
#
#   <PREFIX>_INSTALL_E2E_YES=1 GITHUB_REPOSITORY=<owner>/<repo> \
#       bash test-install-e2e.sh <slug> <short name> [stable|beta]
#
# <slug> and <short name> are the product's, as in super-engine-protocol's
# Product: `super-stt stt` for Super STT. <PREFIX> is the slug in upper case,
# with `_` for `-` (SUPER_STT). GITHUB_REPOSITORY names the repo whose releases
# are installed, and Actions sets it. CI runs this through action.yml next to
# it; a product runs it locally as `just test-install-e2e [stable|beta]`.

set -uo pipefail

SLUG="${1:-}"
SHORT_NAME="${2:-}"
CHANNEL="${3:-stable}"
REPO_ROOT="$PWD"
GITHUB_REPO="${GITHUB_REPOSITORY:-}"

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'
info() { echo -e "${GREEN}[INFO]${NC} $1"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
err() { echo -e "${RED}[ERROR]${NC} $1"; }

if ! [[ "$SLUG" =~ ^[a-z][a-z0-9-]*$ && "$SHORT_NAME" =~ ^[a-z][a-z0-9-]*$ ]]; then
    err "usage: test-install-e2e.sh <slug> <short name> [stable|beta]"
    err "The slug and short name are lower case, as in super-stt and stt."
    exit 2
fi
PREFIX="${SLUG^^}"
PREFIX="${PREFIX//-/_}"
YES_VAR="${PREFIX}_INSTALL_E2E_YES"
INSTALLER_VAR="${PREFIX}_INSTALLER_BIN"

# ---- Destructive-run guard ------------------------------------------------

# This script installs to, and then deletes from, the real /usr/local and
# /usr/lib/systemd/user — the installer hardcodes both prefixes, so there is
# no sandbox to point it at. That is fine on a disposable CI runner and fine
# in a container; it is not something to run by accident on a workstation
# that has the product installed. Opting in is explicit and never defaulted.
if [ "${!YES_VAR:-}" != "1" ]; then
    err "This test performs a REAL install into /usr/local and /usr/lib/systemd/user,"
    err "then uninstalls it. It will remove an existing $SLUG install on this host."
    err ""
    err "Run it on a disposable machine (CI) or in a container, and opt in explicitly:"
    err "  $YES_VAR=1 just test-install-e2e [stable|beta]"
    exit 2
fi

case "$CHANNEL" in
    stable | beta) ;;
    *)
        err "Unknown channel '$CHANNEL' — expected 'stable' or 'beta'."
        exit 2
        ;;
esac

if [ -z "$GITHUB_REPO" ]; then
    err "Set GITHUB_REPOSITORY to the <owner>/<repo> whose releases to install."
    exit 2
fi
if [ ! -f "$REPO_ROOT/install.sh" ] || [ ! -f "$REPO_ROOT/uninstall.sh" ]; then
    err "Run this from the root of the product's checkout."
    err "There is no install.sh and uninstall.sh in $REPO_ROOT."
    exit 2
fi

# ---- Tooling preflight ----------------------------------------------------

# `script` (util-linux) is load-bearing, not a convenience: a non-dry-run
# install always escalates, and escalate::pick_method only picks `sudo` when
# stderr is a TTY — otherwise it picks `pkexec`, which has no agent to talk to
# on a headless runner. Running the installer under a pty is what puts it on
# the sudo path, where CI's passwordless sudo just works.
MISSING=()
for tool in curl jq tar sudo script; do
    command -v "$tool" >/dev/null 2>&1 || MISSING+=("$tool")
done
if [ "${#MISSING[@]}" -ne 0 ]; then
    err "missing required tools: ${MISSING[*]}"
    exit 2
fi

INSTALLER_BIN="${!INSTALLER_VAR:-}"

WORK_DIR=$(mktemp -d)
trap 'rm -rf "$WORK_DIR"' EXIT

PASS=0
FAIL=0
XFAIL=0
SKIPPED=0

pass() {
    PASS=$((PASS + 1))
    echo "  ok    - $1"
}

fail() {
    FAIL=$((FAIL + 1))
    echo "  FAIL  - $1"
    if [ "$#" -gt 1 ]; then
        echo "          expected: [$2]"
        echo "          actual:   [$3]"
    fi
}

xfail() {
    XFAIL=$((XFAIL + 1))
    echo "  xfail - $1"
}

skip() {
    SKIPPED=$((SKIPPED + 1))
    echo "  skip  - $1"
}

note() { echo "  note  - $1"; }

# ---- The complete installed tree ------------------------------------------

# Every file `--components=all` installs, as `mode:path`, mirroring
# super-engine-installer's stage::build_manifest. The short-name wrapper has
# no source in the tarball — build_manifest generates it — and
# `<slug>-install` is the installer copying its own binary into place; both
# are as much a part of a complete install as anything unpacked from the
# release.
UNIT="/usr/lib/systemd/user/$SLUG.service"

CORE_FILES=(
    "755:/usr/local/bin/$SLUG-daemon"
    "755:/usr/local/bin/$SLUG-cli"
    "755:/usr/local/bin/$SLUG-consent"
    "755:/usr/local/bin/$SLUG-app"
    "755:/usr/local/bin/$SLUG-install"
    "755:/usr/local/bin/$SHORT_NAME"
    "644:$UNIT"
    "644:/usr/local/share/applications/$SLUG-app.desktop"
    "644:/usr/local/share/icons/hicolor/scalable/apps/$SLUG-app.svg"
    "644:/usr/local/share/metainfo/$SLUG-app.metainfo.xml"
)

# The COSMIC applet's files, `$1` being its binary's name: the product's own
# (`<slug>-cosmic-applet`), or the shared one (super-cosmic-applet) that
# replaces it. An installer from before the applet had releases installs the
# applet its product's tarball carries, which may be either. One from after
# installs the shared one from the applet's own releases, always.
applet_files() {
    printf '%s\n' \
        "755:/usr/local/bin/$1" \
        "644:/usr/local/share/applications/$1-full.desktop" \
        "644:/usr/local/share/applications/$1-left.desktop" \
        "644:/usr/local/share/applications/$1-right.desktop" \
        "644:/usr/local/share/icons/hicolor/scalable/apps/$1.svg"
}
SHARED_APPLET=super-cosmic-applet
mapfile -t PRODUCT_APPLET_FILES < <(applet_files "$SLUG-cosmic-applet")
mapfile -t SHARED_APPLET_FILES < <(applet_files "$SHARED_APPLET")

path_of() { echo "${1#*:}"; }
mode_of() { echo "${1%%:*}"; }

# ---- Release resolution ---------------------------------------------------

gh_api() {
    if [ -n "${GITHUB_TOKEN:-}" ]; then
        curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" "$1"
    else
        curl -fsSL "$1"
    fi
}

latest_stable_tag() {
    gh_api "https://api.github.com/repos/$GITHUB_REPO/releases/latest" \
        | jq -r '.tag_name // empty'
}

newest_prerelease_tag() {
    gh_api "https://api.github.com/repos/$GITHUB_REPO/releases" \
        | jq -r '.[] | select(.prerelease == true and .draft != true) | .tag_name' \
        | highest_tag
}

# Reads tags on stdin, one per line, and echoes the highest by semver: the
# numbers compared as numbers, a release above its own prereleases
# (v0.3.0 > v0.3.0-beta.9), and prerelease identifiers compared one by one,
# numbers as numbers (beta.10 > beta.9). A tag that isn't a version is left
# out. Written here rather than taken from install.sh, so the bootstrap pass
# does not check install.sh against itself.
highest_tag() {
    awk '
        {
            tag = $0
            v = tag
            sub(/^v/, "", v)
            pre = ""
            dash = index(v, "-")
            if (dash > 0) {
                pre = substr(v, dash + 1)
                v = substr(v, 1, dash - 1)
            }
            if (split(v, core, ".") != 3) next
            for (i = 1; i <= 3; i++) if (core[i] !~ /^[0-9]+$/) next
            # A release sorts above its prereleases: 1 after the core, not 0.
            key = sprintf("%010d.%010d.%010d.%d", core[1], core[2], core[3], pre == "" ? 1 : 0)
            n = split(pre, ids, ".")
            for (i = 1; i <= n; i++) {
                # Numeric identifiers sort below alphanumeric ones.
                if (ids[i] ~ /^[0-9]+$/) key = key sprintf(".0%010d", ids[i])
                else key = key ".1" ids[i]
            }
            print key "\t" tag
        }
    ' | LC_ALL=C sort | tail -n 1 | cut -f2
}

# `is_accepted <tag> <space-separated accepted tags>`
is_accepted() {
    local candidate="$1" accepted="$2" t
    for t in $accepted; do
        [ "$t" = "$candidate" ] && return 0
    done
    return 1
}

# Render an accepted-tag list for an assertion message.
accepted_desc() {
    if [ "$(echo "$1" | wc -w)" -gt 1 ]; then
        echo "one of: $1"
    else
        echo "$1"
    fi
}

# ---- Running an install ---------------------------------------------------

# Run `$1` under a pty (see the `script` note in the preflight above),
# capturing everything it writes to `$2`. Returns the child's exit status.
run_under_pty() {
    local cmd="$1" log="$2"
    script -qec "$cmd" /dev/null >"$log" 2>&1
}

# Assert an install run's outcome from its --json-progress event stream.
# $1 exit status, $2 log path, $3 accepted tags, $4 label.
#
# Two outcomes are accepted:
#   - a `complete` event for an accepted tag and all three components; or
#   - a `post_install_failed` error whose message is the daemon start/restart
#     step. That step is the only hard error in the whole post-install
#     sequence (every other step logs a warning), and it cannot succeed on a
#     headless runner: `systemctl --user` has no user session bus to talk to,
#     and the daemon fail-fasts without a keyring even if it did. Every file
#     is already on disk by the time post-install runs, and the tree
#     assertions below are the real gate — so this is tolerated, narrowly, by
#     message. Any other error code, and any other post_install_failed
#     message, is a real failure.
assert_install_outcome() {
    local status="$1" log="$2" accepted="$3" label="$4"
    local events complete_evt error_code error_msg

    # install.sh prints its own non-JSON `[INFO]` lines before exec'ing the
    # installer, and the pty leaves CR line endings behind; keep only the
    # lines that parse as JSON.
    events=$(tr -d '\r' <"$log" | jq -R 'fromjson? // empty' -c 2>/dev/null)

    complete_evt=$(echo "$events" | jq -c 'select(.event=="complete")' | tail -1)
    error_code=$(echo "$events" | jq -r 'select(.event=="error") | .code' | tail -1)
    error_msg=$(echo "$events" | jq -r 'select(.event=="error") | .message' | tail -1)

    if [ -n "$complete_evt" ]; then
        local got_version got_components
        got_version=$(echo "$complete_evt" | jq -r '.installed_version')
        got_components=$(echo "$complete_evt" | jq -r '.components | join(",")')
        if is_accepted "$got_version" "$accepted"; then
            pass "$label: completed on $got_version"
        else
            fail "$label: completed on a release of the $CHANNEL channel" \
                "$(accepted_desc "$accepted")" "$got_version"
        fi
        if [ "$got_components" = "daemon,app,applet" ]; then
            pass "$label: installed all three components"
        else
            fail "$label: installed all three components" "daemon,app,applet" "$got_components"
        fi
        if [ "$status" -ne 0 ]; then
            fail "$label: exited 0 after completing" "0" "$status"
        fi
        return
    fi

    if [ "$error_code" = "post_install_failed" ] \
        && echo "$error_msg" | grep -qE "daemon (start|restart) failed"; then
        xfail "$label: daemon start (no user systemd session on this host): $error_msg"
        note "files are all installed by this point — the tree assertions below are the gate"
        return
    fi

    fail "$label: install run reported a usable outcome" \
        "complete, or post_install_failed on the daemon start step" \
        "exit $status, error code '${error_code:-none}': ${error_msg:-no error event}"
    echo "--- last 40 lines of $label output ---"
    tail -40 "$log" | sed 's/^/          /'
    echo "--- end ---"
}

# ---- Assertions on the installed tree -------------------------------------

# $1 accepted tags, $2 label, $3 the applet the install must have: `shared`,
# or `either` for a released installer that may predate the applet's releases.
assert_installed_tree() {
    local accepted="$1" label="$2" applet="$3" entry path mode actual missing=0 wrong_mode=0
    local installed_files replaced_files

    # The shared applet, with the product's own gone, or the product's own.
    if [ "$applet" = shared ] || [ -e "/usr/local/bin/$SHARED_APPLET" ]; then
        installed_files=("${CORE_FILES[@]}" "${SHARED_APPLET_FILES[@]}")
        replaced_files=("${PRODUCT_APPLET_FILES[@]}")
        note "$label: installs the shared applet"
    else
        installed_files=("${CORE_FILES[@]}" "${PRODUCT_APPLET_FILES[@]}")
        replaced_files=()
    fi

    for entry in "${replaced_files[@]}"; do
        path="$(path_of "$entry")"
        if [ -e "$path" ] || [ -L "$path" ]; then
            fail "$label: $path is replaced by the shared applet" "absent" "still present"
        fi
    done

    for entry in "${installed_files[@]}"; do
        path="$(path_of "$entry")"
        mode="$(mode_of "$entry")"
        if [ ! -f "$path" ]; then
            fail "$label: $path is installed" "a regular file" "missing"
            missing=$((missing + 1))
            continue
        fi
        actual=$(stat -c '%a' "$path")
        if [ "$actual" != "$mode" ]; then
            fail "$label: $path has mode $mode" "$mode" "$actual"
            wrong_mode=$((wrong_mode + 1))
        fi
    done
    if [ "$missing" -eq 0 ]; then
        pass "$label: every file of a complete install is present (${#installed_files[@]} files)"
    fi
    if [ "$wrong_mode" -eq 0 ]; then
        pass "$label: every installed file carries its manifest mode"
    fi

    # The unit is what `systemctl --user enable <slug>` will read; a
    # truncated or mangled copy would still satisfy the existence check above.
    if grep -q '^\[Service\]' "$UNIT" \
        && grep -q '^ExecStart=' "$UNIT"; then
        pass "$label: the systemd unit has a [Service] section with ExecStart"
    else
        fail "$label: the systemd unit has a [Service] section with ExecStart" \
            "a parseable unit" "$(head -5 "$UNIT" 2>&1)"
    fi

    # The installed binaries are the real release binaries, so they must run —
    # and the version they report is what proves a release of the requested
    # channel landed, not merely that some files did.
    # A CLI names itself by its binary (`super-stt-cli 0.2.4`) or by the short
    # name it is typed as (`voice 0.3.0`). Either is followed by the version.
    local cli_out version
    cli_out=$("/usr/local/bin/$SLUG-cli" --version 2>&1)
    version="${cli_out#"$SLUG-cli "}"
    if [ "$version" = "$cli_out" ]; then
        version="${cli_out#"$SHORT_NAME "}"
    fi
    if [ "$cli_out" != "$version" ] && is_accepted "v$version" "$accepted"; then
        pass "$label: the installed CLI runs and reports $version"
    else
        fail "$label: the installed CLI runs and reports its version" \
            "$SLUG-cli or $SHORT_NAME <$(accepted_desc "$accepted")>" "$cli_out"
    fi

    # The generated short-name wrapper is what keyboard shortcuts invoke; a
    # wrapper pointing at the wrong prefix would be invisible to every check
    # above.
    local wrapper_out
    wrapper_out=$("/usr/local/bin/$SHORT_NAME" --version 2>&1)
    if [ "$wrapper_out" = "$cli_out" ]; then
        pass "$label: the $SHORT_NAME wrapper execs the installed CLI"
    else
        fail "$label: the $SHORT_NAME wrapper execs the installed CLI" "$cli_out" "$wrapper_out"
    fi
}

assert_clean_tree() {
    local label="$1" entry path leftovers=0

    for entry in "${CORE_FILES[@]}" "${PRODUCT_APPLET_FILES[@]}" "${SHARED_APPLET_FILES[@]}"; do
        path="$(path_of "$entry")"
        if [ -e "$path" ] || [ -L "$path" ]; then
            fail "$label: $path is removed" "absent" "still present"
            leftovers=$((leftovers + 1))
        fi
    done
    if [ "$leftovers" -eq 0 ]; then
        pass "$label: uninstall left nothing behind"
    fi
}

# ---- Passes ---------------------------------------------------------------

run_uninstall() {
    local label="$1" log="$WORK_DIR/uninstall.log"
    if bash "$REPO_ROOT/uninstall.sh" >"$log" 2>&1; then
        pass "$label: uninstall.sh exited 0"
    else
        fail "$label: uninstall.sh exited 0" "0" "$?"
        tail -20 "$log" | sed 's/^/          /'
    fi
}

# install.sh resolves the channel's release and pins it with `--version=`,
# so the bootstrap pass expects exactly $EXPECTED_TAG.
bootstrap_pass() {
    local log="$WORK_DIR/bootstrap.log" accepted="$EXPECTED_TAG" status
    echo "== bootstrap pass: install.sh --$CHANNEL =="
    run_under_pty \
        "bash '$REPO_ROOT/install.sh' --$CHANNEL --non-interactive --json-progress --components=all" \
        "$log"
    status=$?
    assert_install_outcome "$status" "$log" "$accepted" "bootstrap"
    assert_installed_tree "$accepted" "bootstrap" either
    run_uninstall "bootstrap"
    assert_clean_tree "bootstrap"
}

# The installer's own `--beta` means "prereleases are *also* eligible", and
# resolve::pick_release then takes the highest semver of the two, as
# install.sh does. So this pass expects $EXPECTED_TAG as well, and checks
# that it is what actually ended up on disk.
local_pass() {
    local log="$WORK_DIR/local.log" accepted="$EXPECTED_TAG" flags="" status
    echo "== local pass: the installer built from this tree =="
    if [ -z "$INSTALLER_BIN" ]; then
        skip "local pass: set $INSTALLER_VAR to a built $SLUG-install to run it"
        return
    fi
    if [ ! -x "$INSTALLER_BIN" ]; then
        fail "local pass: $INSTALLER_VAR is executable" \
            "an executable installer" "$INSTALLER_BIN"
        return
    fi
    if [ "$CHANNEL" = "beta" ]; then
        flags="--beta"
    fi
    run_under_pty \
        "'$INSTALLER_BIN' $flags --non-interactive --json-progress --components=all" \
        "$log"
    status=$?
    assert_install_outcome "$status" "$log" "$accepted" "local"
    assert_installed_tree "$accepted" "local" shared
    run_uninstall "local"
    assert_clean_tree "local"
}

# ---- Main -----------------------------------------------------------------

# Starting dirty would make a leftover file read as a successful install (or
# an uninstall failure), so refuse rather than clobber whatever is here.
PREEXISTING=()
for entry in "${CORE_FILES[@]}" "${PRODUCT_APPLET_FILES[@]}" "${SHARED_APPLET_FILES[@]}"; do
    path="$(path_of "$entry")"
    [ -e "$path" ] && PREEXISTING+=("$path")
done
if [ "${#PREEXISTING[@]}" -ne 0 ]; then
    err "$SLUG is already installed on this host — refusing to run:"
    printf '        %s\n' "${PREEXISTING[@]}"
    err "Uninstall it first (bash uninstall.sh), or run this in a container."
    exit 2
fi

# Resolved straight from the API with `jq` rather than by sourcing install.sh's
# own resolvers: reusing those here would make the bootstrap pass assert
# install.sh against itself. Their logic is already pinned against fixtures in
# the product's scripts/test-install.sh.
STABLE_TAG=$(latest_stable_tag)
if [ -z "$STABLE_TAG" ]; then
    err "Could not resolve a stable release for $GITHUB_REPO"
    exit 2
fi
# The release both passes expect. The stable channel installs the latest
# stable release. The beta channel installs the highest by semver of it and
# the newest prerelease: a stable v0.3.0 outranks v0.3.0-beta.9, and
# v0.3.1-beta.1 outranks v0.3.0.
BETA_TAG=""
EXPECTED_TAG="$STABLE_TAG"
if [ "$CHANNEL" = "beta" ]; then
    BETA_TAG=$(newest_prerelease_tag)
    if [ -z "$BETA_TAG" ]; then
        err "Could not resolve a beta release for $GITHUB_REPO"
        exit 2
    fi
    EXPECTED_TAG=$(printf '%s\n' "$STABLE_TAG" "$BETA_TAG" | highest_tag)
    if [ -z "$EXPECTED_TAG" ]; then
        err "Neither $STABLE_TAG nor $BETA_TAG is a version"
        exit 2
    fi
fi

info "channel=$CHANNEL latest stable=$STABLE_TAG${BETA_TAG:+ newest prerelease=$BETA_TAG} expected=$EXPECTED_TAG"
if [ -n "$INSTALLER_BIN" ]; then
    info "local installer=$INSTALLER_BIN"
fi
echo

bootstrap_pass
echo
local_pass

echo
echo "passed=$PASS failed=$FAIL xfail=$XFAIL skipped=$SKIPPED"
if [ "$FAIL" -ne 0 ]; then
    exit 1
fi
