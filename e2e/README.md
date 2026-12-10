# End-to-end tests

These tests run the operator the way a user does: in a real Kubernetes cluster ([kind]), installed
from the Helm chart, driving real `PlaybookPlan`s that run Ansible on real nodes through the
managed-ssh proxy. They cover what the unit tests cannot: the kubelet, the apiserver, RBAC, the Job
and the proxy pods actually working together.

The first suite covers the per-host Secrets feature (`hostSecrets`), including the security
invariants INV-3b and INV-10 from [`THREAT_MODEL.md`](../THREAT_MODEL.md). Tests are written with
[Chainsaw], a declarative runner: a test is YAML that applies manifests and asserts on `.status`.

[kind]: https://kind.sigs.k8s.io/
[Chainsaw]: https://kyverno.github.io/chainsaw/

## What you need

- **A container engine**, Docker or Podman. kind runs the cluster's nodes as containers.
- **kind** and **Chainsaw**, at the versions pinned in [`versions.env`](versions.env).
- **kubectl** and **Helm 3**, any recent version.
- Optional: [`just`](https://just.systems/), for the short recipe names below.

The machine needs room for three node containers, a Rust build and a few images: roughly 8 GB of
free memory and 15 GB of disk is comfortable. Nothing here runs on a cluster you already have; the
scripts create their own, called `ansible-e2e`, and refuse to run against any other.

### Installing kind and Chainsaw

On Linux with an x86-64 CPU one command installs both at the pinned versions, checking each download
against its pinned sha256, into `~/.local/bin`:

```sh
e2e/bin/install-tools           # or: e2e/bin/install-tools /some/dir/on/your/PATH
```

On anything else, install the versions named in `versions.env` from the projects' release pages
([kind](https://github.com/kubernetes-sigs/kind/releases),
[Chainsaw](https://github.com/kyverno/chainsaw/releases)). Other versions may work, but only the
pinned ones are tested; a newer kind needs a matching node image in `versions.env`.

### Podman

The scripts use Docker if it is installed and Podman if it is not, as kind does. With both
installed, choose Podman before running anything, in the same shell:

```sh
export KIND_EXPERIMENTAL_PROVIDER=podman
```

With Podman 6 you need kind v0.33.0 or newer: older kind cannot list its clusters
([kind#4231](https://github.com/kubernetes-sigs/kind/issues/4231)). `e2e/bin/up` checks this and
says so. Rootless Podman needs cgroup v2 with the controllers delegated to your user, as kind's own
[rootless documentation](https://kind.sigs.k8s.io/docs/user/rootless/) describes. The suite has
been run with Podman 6 on Fedora; it has not been run with rootless Docker.

### Where the engine cannot run containers (agent sandbox, CI container)

kind nodes are privileged containers. If local `podman` fails (`Cannot connect to Podman`,
`/dev/net/tun` or `fuse` errors), run the engine in a VM and point the scripts at it. The VM needs:

- rootful Podman or Docker;
- the checkout at the **same path** inside the VM, because `bin/up` bind-mounts it into the build
  container (`podman machine init -v /path/to/checkout:/path/to/checkout`);
- the memory and disk named above (for example 6 CPUs, 10 GB, 40 GB).

Export the connection in every shell that runs `e2e/bin/*`, `kubectl` or `just e2e*`:

```sh
export CONTAINER_CONNECTION=<rootful connection>   # podman system connection list
export KIND_EXPERIMENTAL_PROVIDER=podman
```

In the agent sandbox the `sandbox-vm` helper does this (the first `up` downloads the VM image from
`quay.io`):

```sh
sandbox-vm up
eval "$(sandbox-vm env)"
e2e/bin/up && e2e/bin/test && e2e/bin/down
sandbox-vm down
```

Do not export the variables globally in the sandbox: its local Podman cannot start containers.

## Running the tests

```sh
e2e/bin/up      # once: create the cluster, build and load the images, install the operator
e2e/bin/test    # run every test
e2e/bin/down    # delete the cluster when you are done
```

With `just`, the same three are `just e2e-up`, `just e2e` and `just e2e-down`.

The first `up` is the slow one: it builds the operator in a `rust:1-bookworm` container, which
compiles every dependency (a few minutes), and pulls the Ansible image. Both are cached afterwards in
named container volumes and in the cluster, so a later `up` takes a couple of minutes. A whole test
run takes a few minutes, and one convergence on a warm cluster about 15 seconds.

### Run one test

```sh
e2e/bin/test --include-test-regex 'wait-then-run'
```

Everything after `e2e/bin/test` is passed to `chainsaw test`; `chainsaw test --help` lists the
options. The test names are the directory names under `tests/`.

### The edit-and-test loop

After changing the operator's code or the chart:

```sh
e2e/bin/up --operator-only     # or: just e2e-reload
e2e/bin/test --include-test-regex 'the-test-you-are-working-on'
```

This rebuilds the image, loads it into the nodes, upgrades the chart and restarts the operator.
After changing only a test file, run `e2e/bin/test` again: there is nothing to rebuild.

### Using the proxy image from your checkout

The operator starts its node-root proxy pods from the image the chart pins. To test a change to
`Containerfile.sshd` instead:

```sh
E2E_PROXY_IMAGE=local e2e/bin/up
```

## When a test fails

Chainsaw prints what differed between the expected and the actual object, and each step's `catch`
block dumps the plans and the operator's log. Beyond that, the cluster is a normal one:

```sh
kubectl --context kind-ansible-e2e get playbookplan,play,job,pods -n e2e-host-secrets
kubectl --context kind-ansible-e2e logs -n ansible-system deploy/ansible-operator
e2e/bin/node-exec ansible-e2e-worker cat /etc/e2e/app.conf    # look inside a node
```

To keep a failed test's objects around for inspection, add `--skip-delete`:
`e2e/bin/test --include-test-regex 'wait-then-run' --skip-delete`. The next run applies the same
object names, so delete them (`kubectl delete playbookplan,secret --all -n e2e-host-secrets`) first.

| Symptom | Cause |
|---|---|
| `Cannot connect to Podman`, or `/dev/net/tun` / `fuse` errors | No usable engine. Start Podman or Docker, or use a VM: see [Where the engine cannot run containers](#where-the-engine-cannot-run-containers-agent-sandbox-ci-container). |
| `kind … cannot list clusters under Podman 6` | kind is older than v0.33.0. Run `e2e/bin/install-tools`. |
| `executable file python3 not found` | The cluster was created from a node image without Python. `e2e/bin/down`, then `up`. |
| `ErrImageNeverPull` on the operator or playbook pod | An image was not loaded into the nodes, or (Podman) was loaded under another name. Run `e2e/bin/up` again. |
| `namespaces "e2e-…" not found` during `up` | An enrolled namespace is missing; `up` creates them before installing the chart, so a half-finished earlier run is the usual cause. Run it again. |
| `UnauthorizedNamespace` | A test uses a namespace that is not listed in `watchNamespaces` in `values.yaml`. |
| A test waits the full timeout, then fails | Read the operator log and the plan's `.status.summary` first; a slow node is rarely it. |

`e2e/bin/down --cache` also removes the build caches (the `ansible-e2e-cargo` and
`ansible-e2e-target` volumes), which brings back the slow first build.

## How it works

- **The cluster** (`kind.yaml`): one control-plane node and two workers, named `ansible-e2e-worker`
  and `ansible-e2e-worker2`. The nodes' names are the hosts a `ClusterInventory` resolves to, which
  is what lets a test name them. The nodes are built from the pinned `kindest/node` plus Python
  (`node/Containerfile`): current node images ship none, and Ansible runs its modules with the
  *target's* Python.
- **The operator image** is built from your working tree, inside `rust:1-bookworm`, because the
  runtime image (`gcr.io/distroless/cc-debian12`) has Debian 12's glibc and a binary built on a newer
  distribution may not start in it. It is the release profile without link-time optimisation, which
  would make every build many minutes slower.
- **The chart** is installed from `../chart` with `values.yaml`: three enrolled namespaces
  (`e2e-smoke`, `e2e-host-secrets`, `e2e-host-secrets-clamped`) and short run deadlines, so a stuck
  run fails the test instead of holding it for hours. The namespaces are created by `up` and never by
  Chainsaw, which deletes a namespace it created, and the operator's Role in it.
- **What a test checks on a node.** The test playbooks copy a file to `/etc/e2e/app.conf` and append
  a line to `/etc/e2e/runs`, so a test can tell *which* nodes a run reached and how many times,
  without relying on timestamps. `bin/node-exec`, `bin/node-runs` and `bin/reset-nodes` are the
  helpers; nodes outlive tests, so every test starts with `reset-nodes`.
- **Cleanup.** Chainsaw deletes what a test applied when it ends, including the cluster-scoped
  `NodeAccessPolicy`. Nothing the operator created is left behind in `ansible-system` afterwards;
  if that ever stops being true, it is a finding, not a flaky test.

## Layout

```
versions.env          every pinned version: kind, the node image, Chainsaw, the playbook image
kind.yaml             the cluster
values.yaml           Helm values for the operator under test
.chainsaw.yaml        Chainsaw's timeouts and settings
node/Containerfile    the node image: pinned kindest/node plus python3
bin/up, down, test    cluster lifecycle and the test run (see above)
bin/install-tools     kind and Chainsaw at the pinned versions
bin/node-exec, node-runs, reset-nodes, wait-until    helpers the tests call by name
common/               manifests shared by tests: the inventory, the policy, a plan, two Secrets
tests/00-smoke/       the operator is up and a plain plan converges
tests/host-secrets/   one directory per scenario of the per-host Secrets feature
```

## Writing a test

A test is a directory with a `chainsaw-test.yaml`, plus the manifests it applies. Start from
`tests/host-secrets/wait-then-run`, which has two steps. The conventions that keep tests reliable:

- **Pick the namespace on purpose.** `spec.namespace` must be one of those in `values.yaml`. Tests
  run one at a time and share the two nodes, so they do not need separate namespaces, only enrolled
  ones; a test that needs a different `NodeAccessPolicy` (like `only-clamped-hosts-mounted`) gets its
  own namespace. A new namespace needs adding to `values.yaml` and an `up` to take effect.
- **Start with `reset-nodes`** and end with assertions on the nodes as well as on `.status`.
- **Wait for the thing that is new.** A plan is `Succeeded` while some hosts still wait (documented
  behaviour), so after the event under test assert on that host's own `hostsStatus`, not on `phase`.
- **A negative needs a positive after it.** "Nothing was mounted" is only meaningful once the
  operator has demonstrably reconciled, so assert something that only happens after (another host
  succeeded) before the negative.
- **Scripts run with `sh`**, not bash, and a `! command` does not fail a `set -e` script. Use
  `if command; then exit 1; fi`.
- Use `wait-until <seconds> '<condition>'` for what Chainsaw cannot assert on, such as a file on a
  node.

## In CI

The `e2e` job of [`build-test-push.yml`](../.github/workflows/build-test-push.yml) runs on
`ubuntu-latest` for every pull request, for pushes to `main` and weekly. It does not compile the
operator: the workflow's `compile` and `build` jobs produce the release image once, and `e2e` loads
that archive into the cluster (`E2E_OPERATOR_IMAGE_TAR=<file> e2e/bin/up`, which expects the image
to be tagged `ansible-operator:e2e`). The `push` job publishes that same image, and only after
`e2e` and the other checks have passed. A failing run uploads Chainsaw's JUnit report and
`kind export logs` as an artifact.

CI and your machine run the same scripts with the same pinned versions, so a failure there
reproduces with the commands above. The one difference is the binary: locally it is built without
LTO to keep the edit loop short, in CI it is the release build.
