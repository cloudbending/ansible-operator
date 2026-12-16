# Variables and files

A playbook usually needs data: variables (often secret) and sometimes files (configs, binaries,
archives). Both are supplied under `spec.template` and are folded into the
[execution hash](./scheduling-and-modes.md#drift-detection), so changing them re-triggers the
affected hosts.

## Variables

`template.variables` is a list; each entry is one of two shapes. Every entry is passed to Ansible as
`--extra-vars`, so later entries win over earlier ones on key collisions, exactly as with
`ansible-playbook`.

A value reaches the playbook with the type it has in the plan. Ansible reads YAML 1.1, where a bare
`yes`, `on`, `no` or `off` is a boolean, so the operator quotes such a string when it writes inline
variables and inventory group variables for Ansible: `permit_root_login: "no"` stays the string
`no` and does not become `False`.

### Inline

Literal values written straight into the plan. Good for non-secret configuration.

```yaml
template:
  variables:
    - inline:
        package_state: latest
        reboot_allowed: false
        nested:
          key: value
```

### From a Secret

Pull variables from a Kubernetes Secret in the plan's namespace — the right choice for credentials,
tokens, or anything you would not commit in plaintext. The Secret **must** contain a data key named
exactly **`variables.yaml`**, whose value is a YAML mapping of variables:

```yaml
template:
  variables:
    - secretRef:
        name: playbook-secrets
```

Create such a Secret from a YAML file:

```sh
kubectl create secret generic playbook-secrets \
  --namespace my-team \
  --from-file=variables.yaml=./secret-vars.yaml
```

You can combine both kinds — e.g. inline non-secret defaults plus a `secretRef` for the sensitive
values. Because the operator watches referenced Secrets, editing the Secret changes the execution
hash and re-applies the plan.

## Files

`template.files` makes blobs available inside the run's **workspace** — the directory
`/run/ansible-operator`, which is also the playbook's working directory. Each entry has a `name`
(which becomes a subdirectory under `files/`) and a source. A file entry named `my-assets` is mounted
at:

```text
/run/ansible-operator/files/my-assets/...
```

so the playbook can read it there, or via the relative path `files/my-assets/...`.

The `name` is that one directory, so it has to be a single path component: not empty, not `.` or
`..`, and with no `/`, `:` or control characters in it. Anything else is refused with a message on
the plan and no run is started — a name that is a *path* would mount your Secret somewhere else in
the run's pod entirely. Two entries may not share a name either: they would claim one directory, and
the operator will not pick between them for you. Letters, digits, dots, dashes and underscores are
all fine, in any case: `TLS_certs` and `assets.v2` are valid names. An entry without a `name`, or
with one that YAML does not read as a string, is refused already by `kubectl apply`: quote names
such as `"2024"` or `"yes"`.

### From a Secret

Mounts a Secret's keys as files under the entry's directory — the way to ship certificates, config
files, or small credentials to the run:

```yaml
template:
  files:
    - name: tls
      secretRef:
        name: some-configs        # each key of this Secret becomes a file under files/tls/
```

### Per-host Secrets

Some nodes need configuration of their own that no playbook can template: a token, a certificate
issued for that machine, an enrollment key. When an external system writes it as one Secret per
node, some time after the node joined, `hostSecrets` picks those Secrets up by label and hands each
host only its own:

```yaml
template:
  files:
    - name: nodeconf
      hostSecrets:
        selector:
          matchLabels:
            app.kubernetes.io/part-of: node-config
```

The producer binds each Secret to a host with an annotation. The selector picks the candidates, and
the annotation says which host a candidate belongs to:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: anything-the-producer-likes
  namespace: my-team
  labels:
    app.kubernetes.io/part-of: node-config
  annotations:
    ansible.cloudbending.dev/host: node-a
data:
  app.conf: ...
```

Each host's Secret is mounted under the host's name, so the playbook needs no naming convention of
its own:

```text
/run/ansible-operator/files/nodeconf/<host>/<key>
```

```yaml
- hosts: all
  tasks:
    - name: Install this node's configuration
      ansible.builtin.copy:
        src: "files/nodeconf/{{ inventory_hostname }}/app.conf"
        dest: /etc/app/app.conf
```

The host name in the annotation is the inventory host name. For a
[ClusterInventory](./cluster-nodes.md) that is the Node's `metadata.name`, and for a
[StaticInventory](./external-hosts.md) it is the name exactly as written in the inventory. It is an
annotation and not a label because label values stop at 63 characters and Node names do not.

**What the selector may say.** Only Secrets in the plan's own namespace are considered. The selector
needs at least one positive term: a non-empty `matchLabels`, or a `matchExpressions` entry with `In`
or `Exists`. An empty selector, or one made only of `NotIn` and `DoesNotExist`, would pick up every
Secret in the namespace and is refused. The version operators `Gt`, `Ge`, `Lt` and `Le` are refused
too, since the API server cannot evaluate them for labels, and so is any label key in the
`ansible.cloudbending.dev` domain (its subdomains included) or one that is not valid label syntax.
Secrets that the operator itself created for a run, or that belong to a `PlaybookPlan`, are never
picked up, whatever the selector says. A refused selector is reported on the plan like any other
unusable `files` entry (see [The plan's inputs cannot be
read](./results-and-troubleshooting.md#the-plans-inputs-cannot-be-read)) and starts no run.

**Every Secret the selector picks has to carry the annotation.** A Secret that does not is listed
under `unboundSecrets` in the plan's status rather than guessed at. Data that every host should get
belongs in a plain [`secretRef`](#from-a-secret-1) entry.

#### Hosts that wait

A host without a Secret is not run. It waits, indefinitely, without using up an attempt, and the
rest of the plan carries on: a new node does not fail its first run for want of data that is still
on its way, and the plan does not stand still for it either. When the Secret appears, that host runs
on its own. A plan can therefore be `Succeeded` while some hosts still wait. If *every* host waits,
the plan reports `Pending` (`Delayed` for a `Recurring` plan) rather than `Succeeded`, since a wait
is not convergence.

The problems are per host and never stop the whole run:

- a host has **no Secret yet**, or only one with no keys (`waitingHosts`);
- a Secret has **no host annotation**, or names a host the plan does not target or may not reach
  (`unboundSecrets`);
- **two or more Secrets name the same host** (`conflictingHosts`): the operator will not guess which
  is right, so the host does not run until one is removed;
- a host whose name **cannot be a directory** name, such as one containing a `/` (`invalidHosts`).

`status.files` lists the entries that have a problem, and only those. Each list shows at most the
first 20 names, and the `HostSecretsWaiting` condition carries the full counts:

```sh
kubectl get playbookplan web -n my-team -o jsonpath='{.status.files}'
kubectl get playbookplan web -n my-team \
  -o jsonpath='{.status.conditions[?(@.type=="HostSecretsWaiting")].message}'
```

When every host of every entry has exactly one Secret and no Secret is left over, `status.files` is
absent and the condition is `False`. A Secret bound to no host holds no host back, so it leaves the
condition `False` and only adds a hint to its message; it is still listed in `status.files`. A plan
without a `hostSecrets` entry has neither.

#### What a producer has to do

Create each Secret **complete, in one step**. The operator cannot tell a half-written Secret from a
finished one. A Secret with no keys at all counts as not produced yet, and its host waits like one
with no Secret. One that is created with some keys and extended afterwards causes one run with
partial data, followed by a second run of that host once the data changes.

**Update** a Secret in one write as well, with every key that belongs together, such as a
certificate, its private key and the CA chain. The files are mounted live and the kubelet refreshes
them while the run is in progress, so a run can see a later write. Ansible reads each file when the
task that uses it runs, so a change landing between two tasks can leave the node with the old
certificate and the new key. A data change is also what starts the host's run, so a producer that
writes the certificate and the key in two updates starts a run with the first write and lands the
second inside it. Tools that write the whole Secret at once, such as cert-manager, are not affected.

**Name** each Secret after its host, and never reuse a Secret's name for a different host. The
operator decides which host a Secret belongs to from its annotation when it prepares a run, but the
run's pod mounts the Secret by name. A Secret that is re-annotated, or deleted and recreated under
the same name for another host, while a run is starting or in progress delivers the other host's
data under the original host's directory. To move data to another host, create a new Secret under a
new name and delete the old one.

A Node that is deleted and re-registered under the same name is treated as a new machine and runs
again (see [Scheduling and modes](./scheduling-and-modes.md#drift-detection)), and it is handed
whatever Secret is bound to that name. Where the data is specific to the machine, replace the Secret
before the new Node joins.

#### Files, modes and isolation

The files are mode `0400`, readable by root only, unless the plan sets
`securityContext.runAsNonRoot` or a `runAsUser` above 0, in which case they are `0444` (a
`secretRef` entry is `0644`). An image that runs as a non-root user has to set one of those two
fields, as it does for [SSH keys](./playbook-plans.md#running-as-a-non-root-user).

Only the Secrets of the hosts a run targets are mounted into it, so a run across a large fleet puts
that many Secrets into one pod: the Job object grows with them, and the files live in memory (tmpfs)
on the Node that runs the pod. Keep each Secret small.

Everything mounted is visible to the whole run's pod. There is one playbook, and the playbook
decides what reaches which node. `hostSecrets` keeps the data of hosts a run does *not* target out
of its pod; it does not keep one targeted host's data from a task that runs on another.

### From another Kubernetes volume

Any entry that is neither a `secretRef` nor a `hostSecrets` is passed through as a raw Kubernetes
[Volume](https://kubernetes.io/docs/concepts/storage/volumes/): whatever fields you put next to
`name` are interpreted as a volume source. This makes larger, non-secret blobs available without
rebaking them into your Ansible `image`. The main use is an
[image volume](https://kubernetes.io/docs/tasks/configure-pod-container/image-volumes/), which mounts
the contents of an OCI image (binaries, archives, static assets):

```yaml
template:
  files:
    - name: binary-assets
      image:
        reference: my.registry.example.com/the-assets:v2
        pullPolicy: IfNotPresent
```

The playbook then reads them from `/run/ansible-operator/files/binary-assets/...`.

Only the volume types the `restricted` Pod Security Standard allows are accepted, plus image
volumes: `configMap`, `csi`, `downwardAPI`, `emptyDir`, `ephemeral`, `image`,
`persistentVolumeClaim`, `projected` and `secret`. Anything else — `hostPath` above all — is refused:
the operator creates the Job for you, and such a volume would reach into the Node the pod runs on.

Each entry must name exactly one volume source that the operator's Kubernetes API version
recognizes, and its fields must survive typed decoding intact. The operator performs this check
before it records a new run or acquires host locks, so an unknown source or a nested typo such as
`configMap.nmae` is refused on the `PlaybookPlan` instead of leaving an uncreatable Job holding its
hosts.

> **Note:** image volumes are a newer Kubernetes feature and are not yet supported by every container
> runtime. If your runtime lacks support, ship the blob a different way (a Secret file, or bake it
> into the `image`). Because the field is a pass-through, an unsupported volume may still fail when
> Kubernetes starts the Job even after its shape passes the operator's preflight check.

## Requirements (collections)

Distinct from files and variables, `template.requirements` is an Ansible `requirements.yml` installed
before the playbook runs — see
[Playbook plans → choosing the image](./playbook-plans.md#choosing-the-image).
