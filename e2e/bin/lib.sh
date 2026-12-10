# shellcheck shell=bash
# Shared by the scripts in this directory: paths, pinned versions, and which container engine kind
# runs on. Sourced, never executed, so what looks unused here is used by the sourcing script.
# shellcheck disable=SC2034

E2E_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_DIR="$(dirname "$E2E_DIR")"
# shellcheck source=../versions.env
source "$E2E_DIR/versions.env"

CLUSTER=ansible-e2e
CONTEXT="kind-$CLUSTER"
# The control plane is tainted: none of the pods the tests start run on it.
WORKERS="$CLUSTER-worker,$CLUSTER-worker2"
NODE_IMAGE="ansible-e2e-node:${KIND_NODE_IMAGE#*:}"
NODE_IMAGE="${NODE_IMAGE%%@*}"

# Which engine runs the cluster's nodes, decided the way kind decides: KIND_EXPERIMENTAL_PROVIDER
# if set, else Docker if it is installed, else Podman. E2E_ENGINE overrides, for a machine where the
# engine kind uses is not the one on PATH under its usual name.
if [[ -n "${E2E_ENGINE:-}" ]]; then
    ENGINE="$E2E_ENGINE"
elif [[ -n "${KIND_EXPERIMENTAL_PROVIDER:-}" ]]; then
    ENGINE="$KIND_EXPERIMENTAL_PROVIDER"
elif type -P docker > /dev/null; then
    ENGINE=docker
elif type -P podman > /dev/null; then
    ENGINE=podman
else
    ENGINE=docker # require_tools reports it as missing
fi
# Fedora's podman-docker package installs a `docker` that is Podman. Kind sees through it and builds
# the cluster on Podman, which names local images localhost/<name>, so the scripts must too.
if [[ "$ENGINE" == docker ]] && type -P docker > /dev/null \
    && docker --version 2> /dev/null | grep -qi podman; then
    ENGINE=podman
fi
# kind must agree with the scripts, or it would build the cluster on another engine than the one the
# images are built and loaded with.
export KIND_EXPERIMENTAL_PROVIDER="$ENGINE"

# Podman qualifies a locally built image as localhost/<name>, and the cluster has to ask for it that
# way: containerd would read a bare `ansible-operator` as docker.io/library/ansible-operator.
PREFIX=""
[[ "$ENGINE" == podman ]] && PREFIX="localhost/"

# Every kubectl and helm call in these scripts goes to the e2e cluster, whatever context is current:
# they create cluster-scoped objects and restart the operator, and must never do that to another one.
kubectl() { command kubectl --context "$CONTEXT" "$@"; }
helm() { command helm --kube-context "$CONTEXT" "$@"; }

die() { echo "error: $*" >&2; exit 1; }

require_tools() {
    local tool
    for tool in "$@"; do
        type -P "$tool" > /dev/null || die "$tool is not installed (see e2e/README.md)"
    done
}

# True when the first version is at least the second.
version_at_least() {
    [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" == "$2" ]]
}

stage() { printf '\n==> %s\n' "$*"; STAGE_START=$SECONDS; }
stage_done() { printf '    (%ss)\n' $((SECONDS - STAGE_START)); }
