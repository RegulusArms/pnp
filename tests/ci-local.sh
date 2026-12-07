#!/usr/bin/env bash
# The CI workflow (.github/workflows/deb.yml) run locally, the way GitHub runs it: every job in a fresh container
# from mirror.gcr.io (image pulled again each run), tools installed with apt from nothing each time, the job's steps
# run as written there, and jobs that run side by side on GitHub run side by side here. Keep the two in step: when a
# step in deb.yml changes, change it here too.
#
#   tests/ci-local.sh                 every job, on the working tree (tracked + new files, as they are now)
#   tests/ci-local.sh --committed     on HEAD only, as GitHub would check it out
#   tests/ci-local.sh --only test,analyze      just those jobs (test sanitize analyze fuzz xcheck deb package apt apt-check)
#   tests/ci-local.sh --fuzz-seconds 60        (default 60, as CI)
#
# Needs docker. Before starting, containers left from an earlier run are removed; at the end (pass, fail or Ctrl-C)
# all of this run's are. Logs, the .deb and fuzz crashes go to .ci-local/ (one folder per run, the newest also as
# .ci-local/last). publish, apt and apt-check need the repo's signing key and a push, so here "apt" builds the dev
# suite with reprepro into a local folder, signed with a throwaway key made in the container, and "apt-check" installs
# from it (file:) on every release, as CI does from its copy of gh-pages. Nothing is published or pushed.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
MIRROR=mirror.gcr.io/library
TEST_IMAGES=(ubuntu:22.04 ubuntu:26.04 debian:13)
PKG_IMAGES=(ubuntu:22.04 ubuntu:24.04 ubuntu:26.04 debian:12 debian:13)
ALL_JOBS="test sanitize analyze fuzz xcheck deb package apt apt-check"
COMMITTED=0 ONLY="$ALL_JOBS" FUZZ_SECONDS=60

while (($#)); do
    case "$1" in
    --committed) COMMITTED=1 ;;
    --only) ONLY="${2//,/ }" && shift ;;
    --fuzz-seconds) FUZZ_SECONDS="$2" && shift ;;
    -h | --help) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//' && exit 0 ;;
    *) echo "ci-local: unknown option $1 (see --help)" >&2 && exit 2 ;;
    esac
    shift
done
want() { [[ " $ONLY " == *" $1 "* ]]; }
command -v docker >/dev/null || { echo "ci-local: needs docker" >&2 && exit 2; }

# Clean slate: every container this script starts carries the label pnp-ci-local. Any left from an earlier run (one
# stopped with Ctrl-C, a crashed docker client) are removed before starting, and all of this run's are removed when it
# ends, however it ends (pass, fail, Ctrl-C).
LABEL=pnp-ci-local
cleanup() {
    local ids
    ids=$(docker ps -aq --filter "label=$LABEL")
    [[ -n $ids ]] && docker rm -f $ids >/dev/null 2>&1
    ids=$(docker ps -aq --filter "label=$LABEL")
    if [[ -n $ids ]]; then
        echo "ci-local: couldn't remove containers: $ids" >&2
        return 1
    fi
    return 0
}
old=$(docker ps -aq --filter "label=$LABEL" | wc -l)
((old)) && echo "ci-local: removing $old container(s) left from an earlier run"
cleanup || exit 2
trap 'trap - INT TERM; kill $(jobs -p) 2>/dev/null; cleanup; exit 130' INT TERM
trap 'cleanup && echo "ci-local: no containers left"' EXIT

RUN="$ROOT/.ci-local/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RUN/out"
ln -sfn "$RUN" "$ROOT/.ci-local/last"
SHA=$(git rev-parse HEAD)

# The checkout: a tarball every job unpacks into its own fresh container (with .git, as actions/checkout leaves one:
# the deb job takes its timestamp from the commit). Working tree: tracked and new (not ignored) files as they are now.
SRC="$RUN/src.tar"
if ((COMMITTED)); then
    git archive --format=tar HEAD >"$SRC"
    note="HEAD $SHA"
else
    git ls-files -z -co --exclude-standard | while IFS= read -r -d '' f; do [[ -e $f ]] && printf '%s\0' "$f"; done |
        tar --null -T - -cf "$SRC"   # (a deleted but still tracked file is left out, as a commit would)
    note="working tree on $SHA$(git diff --quiet HEAD -- . 2>/dev/null || echo ' (with uncommitted changes)')"
fi
tar -rf "$SRC" .git
echo "ci-local: $note"
echo "ci-local: logs in $RUN"

# job NAME IMAGE SCRIPT [docker options...]: SCRIPT runs with bash -e (as GitHub's run steps) in a new container,
# in the checkout at GitHub's path, as root (GitHub's container jobs run as root too). /out is the run's folder.
job() {
    local name="$1" image="$2" script="$3"
    shift 3
    local log="$RUN/$name.log"
    local start=$SECONDS
    docker run --rm -i --pull always --label "$LABEL" --name "pnp-ci-$name-$$" -v "$RUN/out:/out" \
        -e GITHUB_REF=refs/heads/DEV -e GITHUB_RUN_NUMBER=0 -e GITHUB_SHA="$SHA" -e "FUZZ_SECONDS=$FUZZ_SECONDS" \
        "$@" "$image" bash -c "set -e; mkdir -p /__w/pnp/pnp; cd /__w/pnp/pnp; tar --no-same-owner -xf -; $script" \
        <"$SRC" >"$log" 2>&1
    local rc=$?
    local t=$((SECONDS - start))
    if ((rc == 0)); then
        printf '  PASS  %-24s %4ds\n' "$name" "$t" | tee -a "$RUN/summary"
    else
        printf '  FAIL  %-24s %4ds  (exit %d, %s)\n' "$name" "$t" "$rc" "$log" | tee -a "$RUN/summary"
        tail -25 "$log" | sed 's/^/        | /'
    fi
    return $rc
}

# parallel NAME... : wait for the background jobs started since, 1 if any failed
FAILED=0
waitall() {
    local rc=0
    for p in "$@"; do wait "$p" || rc=1; done
    ((rc)) && FAILED=1
    return $rc
}
tag() { echo "${1//[:.]/}"; }   # ubuntu:22.04 -> ubuntu2204

# --- test, sanitize, analyze, fuzz (side by side, as on GitHub) -------------------------------------------------------------
pids=()
if want test; then
    for img in "${TEST_IMAGES[@]}"; do
        job "test-$(tag "$img")" "$MIRROR/$img" '
            # Install build tools
            sh .github/apt-mirror.sh
            apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y build-essential
            if [ "'"$img"'" = "ubuntu:22.04" ]; then DEBIAN_FRONTEND=noninteractive apt-get install -y gcc-12; fi
            # Test
            useradd -m tester
            chown -R tester .
            cc=cc; [ "'"$img"'" = "ubuntu:22.04" ] && cc=gcc-12
            su tester -c "make -j$(nproc) WERROR=1 CC=$cc test"
        ' &
        pids+=($!)
    done
fi
if want sanitize; then
    # split by part of tests/run.sh, as deb.yml's matrix is
    for parts in "remote-pkg" "remote-drop" "remote-tui" "remote-layers" "group" "remote-cyl remote-ids remote-sign unit core hidden build"; do
        job "sanitize-${parts%% *}" "$MIRROR/ubuntu:26.04" '
            sh .github/apt-mirror.sh && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y build-essential
            useradd -m tester
            chown -R tester .
            su tester -c "make -j$(nproc) sanitize SAN_PARTS='"'$parts'"'"
        ' &
        pids+=($!)
    done
fi
if want analyze; then
    job analyze "$MIRROR/ubuntu:26.04" '
        sh .github/apt-mirror.sh && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y build-essential clang clang-tools cppcheck
        make -j$(nproc) analyze
    ' &
    pids+=($!)
fi
if want fuzz; then
    job fuzz "$MIRROR/ubuntu:26.04" '
        sh .github/apt-mirror.sh && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y build-essential clang
        useradd -m fuzzer
        chown -R fuzzer .
        su fuzzer -c "make -j$(nproc) --output-sync=target fuzz-run FUZZ_SECONDS=$FUZZ_SECONDS" || { mkdir -p /out/fuzz-crashes; cp build/fuzz/crash-* /out/fuzz-crashes/ 2>/dev/null; exit 1; }
    ' &
    pids+=($!)
fi
if want xcheck; then
    job xcheck "$MIRROR/ubuntu:26.04" '
        sh .github/apt-mirror.sh && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y build-essential cmake git libssl-dev
        tests/xcheck/liboqs.sh
        useradd -m tester
        chown -R tester .
        su tester -c "make -j$(nproc) WERROR=1 xcheck xcheck-test"
    ' &
    pids+=($!)
fi
((${#pids[@]})) && waitall "${pids[@]}"

# --- deb: needs test, sanitize, analyze, fuzz, xcheck ---------------------------------------------------------------------------------
if want deb; then
    if ((FAILED)); then
        echo "  SKIP  deb and later (an earlier job failed, as on GitHub)" | tee -a "$RUN/summary"
    else
        job deb "$MIRROR/ubuntu:22.04" '
            # Install build tools (GitHub checks out twice: before, for this script, and after, with git)
            sh .github/apt-mirror.sh
            apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y build-essential gcc-12 git
            git config --global --add safe.directory "$PWD"
            # Version
            version=$(cat VERSION)
            [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-z]+\.[0-9]+)?$ ]] || { echo "VERSION is not like 0.1.0 or 0.1.0-alpha.1: $version"; exit 1; }
            deb="${version//-/\~}"
            [[ "$GITHUB_REF" == refs/heads/main ]] || deb="$deb+dev${GITHUB_RUN_NUMBER}.g${GITHUB_SHA::7}"
            # Build
            export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
            useradd -m builder
            chown -R builder .
            su builder -c "make WERROR=1 CC=gcc-12 deb DEB_VERSION=$deb SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH"
            dpkg-deb -I build/*.deb
            # Build again and compare
            cp -r . /tmp/rebuild && rm -rf /tmp/rebuild/build && chown -R builder /tmp/rebuild
            su builder -c "cd /tmp/rebuild && umask 077 && make WERROR=1 CC=gcc-12 deb DEB_VERSION=$deb SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH" >/dev/null
            sha256sum build/*.deb /tmp/rebuild/build/*.deb
            cmp build/*.deb /tmp/rebuild/build/*.deb || { echo "the two builds differ: the build is not reproducible"; exit 1; }
            mkdir -p /out/debs && cp build/*.deb /out/debs/
        ' || FAILED=1
    fi
fi

# --- package: the .deb on every release ----------------------------------------------------------------------------
DEBS="$RUN/out/debs"
if want package && ((!FAILED)); then
    if ! ls "$DEBS"/*.deb >/dev/null 2>&1; then
        echo "  SKIP  package (no .deb: run with the deb job)" | tee -a "$RUN/summary"
    else
        pids=()
        for img in "${PKG_IMAGES[@]}"; do
            job "package-$(tag "$img")" "$MIRROR/$img" '
                mkdir debs && cp /out/debs/*.deb debs/
                sh .github/apt-mirror.sh && bash tests/check_package.sh debs/*.deb
            ' &
            pids+=($!)
        done
        waitall "${pids[@]}"
    fi
fi

# --- apt: the dev suite, built as CI's apt job does, signed with a throwaway key ------------------------------------
if want apt && ((!FAILED)) && ls "$DEBS"/*.deb >/dev/null 2>&1; then
    job apt "$MIRROR/ubuntu:24.04" '
        sh .github/apt-mirror.sh
        apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y reprepro gnupg
        mkdir debs && cp /out/debs/*.deb debs/
        # a throwaway key in place of APT_GPG_PRIVATE_KEY: made here, gone with the container
        gpg --batch --passphrase "" --quick-gen-key "pnp ci-local throwaway" rsa3072 sign 1d
        fpr=$(gpg --list-keys --with-colons | awk -F: "/^fpr/{print \$10; exit}")
        mkdir -p repo/conf
        sed "s/^SignWith: .*/SignWith: $fpr/" .github/apt/distributions > repo/conf/distributions
        gpg --armor --export "$fpr" > repo/pnp.asc
        for page in index.html p-np.html drop-example.html drop-example-v2.html drop-example-v1.html; do cp ".github/apt/$page" "repo/$page"; done
        echo pnp.regulusarms.com > repo/CNAME
        touch repo/.nojekyll
        reprepro -b repo includedeb dev debs/*.deb
        reprepro -b repo ls pnp
        rm -rf /out/repo && cp -r repo /out/repo
    ' || FAILED=1
fi

# --- apt-check: install from that suite on every release ------------------------------------------------------------
if want apt-check && ((!FAILED)); then
    if [[ ! -d "$RUN/out/repo" ]]; then
        echo "  SKIP  apt-check (no repo: run with the apt job)" | tee -a "$RUN/summary"
    else
        pids=()
        for img in "${PKG_IMAGES[@]}"; do
            job "apt-check-$(tag "$img")" "$MIRROR/$img" '
                cp -r /out/repo repo
                sh .github/apt-mirror.sh && bash tests/check_package.sh --apt repo dev
            ' &
            pids+=($!)
        done
        waitall "${pids[@]}"
    fi
fi

echo
if ((FAILED)); then
    echo "ci-local: FAILED ($RUN)"
    exit 1
fi
echo "ci-local: all jobs passed ($note)"
