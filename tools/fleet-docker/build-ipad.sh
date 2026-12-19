#!/usr/bin/env bash
# Build only from committed files. Never pass the checkout, credentials, or Docker socket to the builder.
set -euo pipefail
die() { echo "Stopped: $*" >&2; exit 1; }

cd "$(dirname "$(realpath "$0")")/../.."
revision=$(git rev-parse --verify HEAD)
tag="fleet-local:5.0.0-ipad-${revision:0:12}"
git diff --quiet HEAD -- || die 'use a clean, trusted checkout'
[[ $(uname -sm) == 'Linux x86_64' ]] || die 'requires Linux x86-64'
[[ -S /var/run/docker.sock ]] && command -v docker >/dev/null || die 'local Docker Engine and CLI required'

umask 077
work=$(mktemp -d /var/tmp/fleet-ipad.XXXXXXXX)
mkdir "$work/docker" "$work/image"
trap 'rm -f "$work/go.tar" "$work/image/fleet" "$work/image/Dockerfile"; rmdir "$work/image"' EXIT
unset DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH BUILDX_BUILDER BUILDKIT_HOST
export DOCKER_HOST=unix:///var/run/docker.sock DOCKER_CONFIG="$work/docker" DOCKER_BUILDKIT=1
root=$(docker info --format '{{.DockerRootDir}}') || die 'no local Docker access'
[[ $(docker info --format '{{.OSType}} {{.Architecture}} {{.MemoryLimit}}') =~ ^linux\ (x86_64|amd64)\ true$ ]] || die 'requires Linux x86-64 Docker with memory limits'
[[ $(docker info --format '{{.NCPU}}') -ge 4 ]] || die 'need at least four CPUs'
awk '/^MemAvailable:/ {ok=($2 >= 12*1024*1024)} END {exit !ok}' /proc/meminfo || die 'need 12 GiB available RAM'
for path in "$root" /var/lib /var/tmp; do
    df -Pk "$path" | awk 'NR==2 {ok=($4 >= 20*1024*1024)} END {exit !ok}' || die "need 20 GiB free at $path"
done
check_tag() {
    local existing
    existing=$(docker image ls --quiet --filter "reference=$tag")
    [[ -z $existing ]] || die "will not replace $tag"
}
check_tag

go_image=golang:1.27.4-bookworm@sha256:8c4f7ee39e95f12739404475e5be21f2be462ddeb4470eb0f88f5edbd330a375
node_image=node:24-bookworm@sha256:6d0f2491e51b4048eed896495be5b492622e469ccfd8f232ca01304ad639c40c
limits=(--rm --platform linux/amd64 --cpus 2 --memory 8g --memory-swap 8g --pids-limit 512 --cap-drop ALL --security-opt no-new-privileges)
docker run "${limits[@]}" --network none --entrypoint tar "$go_image" -C /usr/local -cf - go > "$work/go.tar"
git archive "$revision" | docker run "${limits[@]}" -i --user "$(id -u):$(id -g)" \
    --mount "type=bind,src=$work/go.tar,dst=/go.tar,readonly" \
    --mount "type=bind,src=$work/image,dst=/out" \
    --entrypoint bash "$node_image" -euc '
    export HOME=/tmp PATH="/tmp/go/bin:$PATH" GOPATH=/tmp/gopath GIT_TERMINAL_PROMPT=0 GOTOOLCHAIN=local
    export GOMAXPROCS=2 NODE_OPTIONS=--max-old-space-size=4096
    cd /tmp
    tar --no-same-owner -xf /go.tar
    mkdir src
    cd src
    tar --no-same-owner -xf -
    test "$(go env GOVERSION)" = go1.27.4
    test "$(yarn --version)" = 1.22.22
    yarn install --frozen-lockfile --non-interactive
    # Run the production frontend steps without git clean in the fresh archive.
    yarn generate:osquery-sql-parser
    NODE_ENV=production yarn run webpack
    make generate-go fleet-static VERSION=5.0.0 REVISION="$1" BRANCH=HEAD USER=local
    test -s frontend/templates/react.tmpl
    test -s server/bindata/generated.go
    compgen -G "assets/bundle-*.js" >/dev/null
    compgen -G "assets/bundle-*.css" >/dev/null
    grep -aFq FLEET_MDM_IPAD_REMOVAL_PASSWORD_FILE build/fleet
    grep -aFq IPAD_SCEP_CHALLENGE build/fleet
    grep -aFq com.apple.profileRemovalPassword build/fleet
    install -m 755 build/fleet /out/fleet
' build "$revision"

git show "$revision:tools/fleet-docker/Dockerfile" > "$work/image/Dockerfile"
expected=$(sha256sum "$work/image/fleet")
check_tag
docker build --platform linux/amd64 --build-arg FLEET_VERSION=5.0.0 \
    --label "org.opencontainers.image.revision=$revision" -t "$tag" "$work/image"
image=$(docker image inspect --format '{{.Id}}' "$tag")
run=(docker run "${limits[@]}" --pull=never --network none --read-only)
info=$("${run[@]}" --entrypoint /usr/bin/fleet "$image" version --full)
printf '%s\n' "$info"
grep -Fxq 'fleet - version 5.0.0' <<<"$info"
grep -Eq "revision:[[:space:]]+$revision$" <<<"$info"
grep -Eq 'go version:[[:space:]]+go1\.27\.4$' <<<"$info"
actual=$("${run[@]}" --entrypoint /bin/busybox "$image" sha256sum /usr/bin/fleet)
test "${actual%% *}" = "${expected%% *}"
echo "Verified $tag $image $actual"
