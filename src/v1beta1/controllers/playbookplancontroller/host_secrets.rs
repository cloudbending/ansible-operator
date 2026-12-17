//! `hostSecrets` file entries: one tenant Secret per inventory host, picked up by label, bound to its
//! host by annotation, and mounted for that host's run only.
//!
//! Everything here is a **pure function** of what the reconciler hands it — the plan's selector, the
//! result of one live Secret `List`, and the hosts of the NodeAccessPolicy-clamped groups — so every
//! decision this feature makes can be pinned by a unit test without a cluster. The reconciler owns
//! the I/O and the wiring (`reconciler.rs`); `job_builder.rs` owns where the volume ends up.
//!
//! The design in one paragraph. The selector chooses *candidates* ([`to_label_selector`] decides what
//! may be selected, [`is_operator_owned`] what never is). The `ansible.cloudbending.dev/host`
//! annotation binds each candidate to exactly one host ([`bind_host_secrets`]). A host without a
//! Secret waits, and a host with an ambiguous one is refused — per host, never for the whole run. The
//! bound Secrets never enter the execution hash: each host gets its own digest
//! ([`HostSecretBindings::digest`]), which `HostStatus` carries next to `lastAppliedHash`, so a data
//! change re-applies the playbook to that one host.
//!
//! The security rules are INV-10 in `THREAT_MODEL.md`: a selector needs a positive term, may not name
//! an operator-domain label key and is checked for label syntax before it is rendered for the
//! apiserver; a Secret the operator owns is never a candidate; a run mounts only the Secrets of the
//! hosts it renders.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash as _, Hasher as _};

use k8s_openapi::api::core::v1::{
    KeyToPath, ProjectedVolumeSource, Secret, SecretProjection, Volume, VolumeProjection,
};

use crate::v1beta1::{
    FileEntryStatus, LabelSelector, ResolvedInventoryGroup, SelectorOperator, labels,
};

use super::job_builder;

/// How many names each list of a [`FileEntryStatus`] carries. The plan object is written on every
/// reconcile and stored in etcd, and a fleet of thousands of Nodes all waiting for their Secret must
/// not turn it into a megabyte. The `HostSecretsWaiting` condition has the full counts.
pub const MAX_LISTED: usize = 20;

/// Why a `hostSecrets` selector was refused. One value per rule, so each can be pinned by a test and
/// reported to the user in words (`reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectorRefusal {
    /// No `matchLabels` entry and no `matchExpressions`: it would select every Secret.
    Empty,
    /// Only `NotIn` / `DoesNotExist` terms: non-empty, yet it selects nearly every Secret too.
    NoPositiveTerm,
    /// `In` or `NotIn` without any value, which the apiserver refuses.
    EmptyValues,
    /// `Exists` or `DoesNotExist` with values, which the apiserver refuses.
    ValuesNotAllowed,
    /// `Gt` / `Ge` / `Lt` / `Le`, which the apiserver cannot evaluate on a label selector.
    VersionOperator,
    /// A key in the operator's own `ansible.cloudbending.dev` label domain (INV-10).
    ReservedKey,
    /// A key that is not a Kubernetes qualified name.
    InvalidKey,
    /// A value that is not a Kubernetes label value (or is empty where the syntax cannot carry it).
    InvalidValue,
}

impl SelectorRefusal {
    /// The sentence the plan's status shows. `&'static` because `ReconcileError::InvalidFileEntry`
    /// carries its reason that way.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Empty => {
                "hostSecrets.selector is empty, which would select every Secret in the namespace"
            }
            Self::NoPositiveTerm => {
                "hostSecrets.selector needs at least one positive term (a matchLabels entry, or an In or Exists expression)"
            }
            Self::EmptyValues => "a hostSecrets.selector In or NotIn expression needs values",
            Self::ValuesNotAllowed => {
                "a hostSecrets.selector Exists or DoesNotExist expression takes no values"
            }
            Self::VersionOperator => {
                "hostSecrets.selector cannot use Gt, Ge, Lt or Le: the API server cannot evaluate them on Secrets"
            }
            Self::ReservedKey => {
                "hostSecrets.selector cannot use a key in the ansible.cloudbending.dev domain: those labels belong to the operator"
            }
            Self::InvalidKey => "a hostSecrets.selector key is not a valid label key",
            Self::InvalidValue => "a hostSecrets.selector value is not a valid label value",
        }
    }
}

/// Whether `key` is in the operator's label domain: its prefix (the part before `/`) is
/// `ansible.cloudbending.dev` or a subdomain of it.
///
/// The second form is what the Node labels a `provides` plan publishes look like
/// (`<namespace>.plan.ansible.cloudbending.dev/<plan>`), and the operator may add more.
fn in_operator_domain(key: &str) -> bool {
    let Some((prefix, _)) = key.split_once('/') else {
        return false;
    };
    prefix == labels::OPERATOR_DOMAIN
        || prefix
            .strip_suffix(labels::OPERATOR_DOMAIN)
            .is_some_and(|rest| rest.ends_with('.'))
}

/// Kubernetes' label *name* syntax: at most 63 characters, alphanumeric at both ends and
/// alphanumerics, `-`, `_` and `.` between.
fn is_label_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let (Some(first), Some(last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    bytes.len() <= 63
        && first.is_ascii_alphanumeric()
        && last.is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Kubernetes' label *value* syntax: empty, or a label name.
fn is_label_value(value: &str) -> bool {
    value.is_empty() || is_label_name(value)
}

/// A DNS subdomain as a label key's optional prefix: at most 253 characters of lowercase
/// alphanumerics, `-` and `.`, in dot-separated labels that start and end alphanumeric.
fn is_dns_subdomain(prefix: &str) -> bool {
    prefix.len() <= 253
        && !prefix.is_empty()
        && prefix.split('.').all(|label| {
            let bytes = label.as_bytes();
            let (Some(first), Some(last)) = (bytes.first(), bytes.last()) else {
                return false;
            };
            let alphanumeric = |byte: &u8| byte.is_ascii_digit() || byte.is_ascii_lowercase();
            bytes.len() <= 63
                && alphanumeric(first)
                && alphanumeric(last)
                && bytes.iter().all(|byte| alphanumeric(byte) || *byte == b'-')
        })
}

/// Kubernetes' qualified-name syntax for a label key: an optional DNS-subdomain prefix and `/`, then
/// a label name. Two slashes leave a `/` in the name, which is not one.
fn is_label_key(key: &str) -> bool {
    match key.split_once('/') {
        Some((prefix, name)) => is_dns_subdomain(prefix) && is_label_name(name),
        None => is_label_name(key),
    }
}

/// Renders a `hostSecrets` selector as the label-selector string for the apiserver's `List`, or says
/// why it may not be used.
///
/// **The string is built only from parts that passed a syntax check**, which is what makes it safe to
/// concatenate: a value such as `x,ansible.cloudbending.dev/run-id` would otherwise add a term of its
/// own and step round the reserved-key rule, and would make what the apiserver selects differ from
/// what [`selector_matches_fail_closed`](crate::v1beta1::controllers::nodeselector) says about the
/// same selector in the Secret watch mapper. A value that is not label syntax cannot match a label
/// anyway, so refusing it costs nothing.
///
/// A value in an `In` / `NotIn` set must be non-empty: only `matchLabels` may name an empty value
/// (`key=`). The empty set element is the one place the selector grammar is subtle, and the safe
/// direction is to refuse it.
///
/// Stricter than the apiserver on purpose — a positive term is required (INV-10), and the version
/// operators are not available.
pub fn to_label_selector(selector: &LabelSelector) -> Result<String, SelectorRefusal> {
    let match_labels = selector.match_labels.as_ref().filter(|map| !map.is_empty());
    let expressions = selector
        .match_expressions
        .as_deref()
        .filter(|list| !list.is_empty());
    if match_labels.is_none() && expressions.is_none() {
        return Err(SelectorRefusal::Empty);
    }

    let check_key = |key: &str| {
        if !is_label_key(key) {
            Err(SelectorRefusal::InvalidKey)
        } else if in_operator_domain(key) {
            Err(SelectorRefusal::ReservedKey)
        } else {
            Ok(())
        }
    };

    let mut terms = Vec::new();
    let mut positive = false;

    for (key, value) in match_labels.into_iter().flatten() {
        check_key(key)?;
        if !is_label_value(value) {
            return Err(SelectorRefusal::InvalidValue);
        }
        terms.push(format!("{key}={value}"));
        positive = true;
    }

    for expression in expressions.into_iter().flatten() {
        check_key(&expression.key)?;
        let key = &expression.key;
        let values = expression.values.as_deref().unwrap_or_default();
        match expression.operator {
            SelectorOperator::In | SelectorOperator::NotIn => {
                if values.is_empty() {
                    return Err(SelectorRefusal::EmptyValues);
                }
                if values.iter().any(|value| !is_label_name(value)) {
                    return Err(SelectorRefusal::InvalidValue);
                }
                let (word, is_positive) = match expression.operator {
                    SelectorOperator::In => ("in", true),
                    _ => ("notin", false),
                };
                terms.push(format!("{key} {word} ({})", values.join(",")));
                positive |= is_positive;
            }
            SelectorOperator::Exists | SelectorOperator::DoesNotExist => {
                if !values.is_empty() {
                    return Err(SelectorRefusal::ValuesNotAllowed);
                }
                if expression.operator == SelectorOperator::Exists {
                    terms.push(key.clone());
                    positive = true;
                } else {
                    terms.push(format!("!{key}"));
                }
            }
            SelectorOperator::Gt
            | SelectorOperator::Ge
            | SelectorOperator::Lt
            | SelectorOperator::Le => return Err(SelectorRefusal::VersionOperator),
        }
    }

    if !positive {
        return Err(SelectorRefusal::NoPositiveTerm);
    }
    Ok(terms.join(","))
}

/// Whether a Secret belongs to the operator, and so is **never** a `hostSecrets` candidate whatever
/// the selector says (INV-10).
///
/// Two independent signs, either of which is enough:
///
///   - it is owner-referenced by a `PlaybookPlan` — any plan, not only the one selecting. The
///     workspace Secret is, and so is the per-run managed-ssh client certificate Secret (A3, which
///     holds a signed certificate and its private key);
///   - it carries a label in the operator's domain. `labels::RUN_ID` is on the A3 Secret, and the
///     per-host proxy Secrets carry the run labels too; a label the operator adds later is covered
///     without anyone having to remember this function.
///
/// This is a *filter*, not a refusal: an innocent selector must not fail intermittently whenever
/// another run happens to be active in the namespace.
pub fn is_operator_owned(secret: &Secret) -> bool {
    let owned_by_a_plan = secret
        .metadata
        .owner_references
        .iter()
        .flatten()
        .any(|owner| {
            owner.kind == "PlaybookPlan"
                && owner
                    .api_version
                    .split_once('/')
                    .is_some_and(|(group, _)| group == labels::OPERATOR_DOMAIN)
        });
    let operator_label = secret
        .metadata
        .labels
        .iter()
        .flatten()
        .any(|(key, _)| in_operator_domain(key));
    owned_by_a_plan || operator_label
}

/// Whether a host name can be the first path segment of `files/<entry>/<host>/<key>`.
///
/// Refuses what Kubernetes would refuse in a volume item's `path` (anything starting with `..`, an
/// absolute or multi-segment path) and what would escape or confuse the directory (`.`, `..`, a `/`,
/// a control character). A `StaticInventory` host is the only way to get one — a Node name is a DNS
/// subdomain — but the value comes from a tenant's inventory and the cost of trusting it is a Job
/// the apiserver rejects after the run holds its Leases and proxy pods.
pub fn host_is_path_segment(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with("..")
        && host != "."
        && !host.contains('/')
        && !host.chars().any(char::is_control)
}

/// The distinct hosts of a set of groups.
pub fn hosts_of(groups: &[ResolvedInventoryGroup]) -> BTreeSet<String> {
    groups
        .iter()
        .flat_map(|group| group.hosts().hosts.iter().cloned())
        .collect()
}

/// The Secret a host is bound to, reduced to what the rest of the pipeline needs.
///
/// The data is **not kept**: it is read once, here, into `content` — a hash of every key and value —
/// and the key names. A fleet of thousands of Nodes with a few kilobytes each would otherwise sit in
/// memory for the whole tick for the sake of a volume that needs only names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundSecret {
    pub name: String,
    /// Sorted, as `Secret::data` is.
    pub keys: Vec<String>,
    /// XxHash3-64 over every `(key, value)` in key order. The Secret's name is not in it: the name
    /// does not affect the path, so a producer recreating a Secret under a new name with the same
    /// data must not re-run the host.
    pub content: u64,
}

impl BoundSecret {
    fn of(secret: &Secret) -> Self {
        let mut hasher = twox_hash::XxHash3_64::new();
        let mut keys = Vec::new();
        for (key, value) in secret.data.iter().flatten() {
            key.hash(&mut hasher);
            value.0.hash(&mut hasher);
            keys.push(key.clone());
        }
        Self {
            name: secret.metadata.name.clone().unwrap_or_default(),
            keys,
            content: hasher.finish(),
        }
    }
}

/// What one `hostSecrets` entry resolved to for the plan's hosts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntryBindings {
    pub entry: String,
    /// Host → its Secret. Only hosts of the inventory, each with exactly one.
    pub bound: BTreeMap<String, BoundSecret>,
    /// Inventory hosts with no Secret yet, or only one with no keys (created empty, to be filled).
    pub waiting: BTreeSet<String>,
    /// Candidates no run can use: no host annotation, or one naming a host the plan does not target
    /// (a `NodeAccessPolicy`-excluded Node is "not in the inventory" here, INV-3).
    pub unbound_secrets: BTreeSet<String>,
    /// Inventory hosts that two or more candidates name. Neither is bound: any tiebreak would
    /// silently pick data.
    pub conflicting_hosts: BTreeSet<String>,
    /// Inventory hosts whose name cannot be a directory name ([`host_is_path_segment`]).
    pub invalid_hosts: BTreeSet<String>,
}

impl EntryBindings {
    fn has_problem(&self) -> bool {
        !(self.waiting.is_empty()
            && self.unbound_secrets.is_empty()
            && self.conflicting_hosts.is_empty()
            && self.invalid_hosts.is_empty())
    }
}

/// Decides, for one `hostSecrets` entry, which Secret belongs to which host and which hosts have a
/// problem. The one place every per-host decision is made, as a pure function of the `List` result
/// and the hosts the (clamped) groups resolve to — which is what lets one bad Secret leave the rest
/// of a cluster untouched and the whole thing be tested as a table.
///
/// The result does not depend on the order of `candidates`.
pub fn bind_host_secrets(
    entry: &str,
    candidates: &[Secret],
    inventory_hosts: &BTreeSet<String>,
) -> EntryBindings {
    let mut result = EntryBindings {
        entry: entry.to_string(),
        ..Default::default()
    };
    result.invalid_hosts = inventory_hosts
        .iter()
        .filter(|host| !host_is_path_segment(host))
        .cloned()
        .collect();

    let mut by_host: BTreeMap<&str, Vec<&Secret>> = BTreeMap::new();
    for secret in candidates
        .iter()
        .filter(|secret| !is_operator_owned(secret))
    {
        let host = secret
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(labels::HOST_SECRET_ANNOTATION))
            .map(String::as_str)
            .filter(|host| {
                inventory_hosts.contains(*host) && !result.invalid_hosts.contains(*host)
            });
        match host {
            Some(host) => by_host.entry(host).or_default().push(secret),
            None => {
                result
                    .unbound_secrets
                    .insert(secret.metadata.name.clone().unwrap_or_default());
            }
        }
    }

    for (host, secrets) in by_host {
        match secrets.as_slice() {
            // A Secret with no keys is a Secret that has not been produced yet: the host waits for
            // it like for a missing one. Mounting it would put an empty `items` list in the
            // projection, which the kubelet reads as "every key", at the volume root and not under
            // `<host>/`.
            [only] => {
                let bound = BoundSecret::of(only);
                if !bound.keys.is_empty() {
                    result.bound.insert(host.to_string(), bound);
                }
            }
            _ => {
                result.conflicting_hosts.insert(host.to_string());
            }
        }
    }

    result.waiting = inventory_hosts
        .iter()
        .filter(|host| {
            !result.bound.contains_key(*host)
                && !result.conflicting_hosts.contains(*host)
                && !result.invalid_hosts.contains(*host)
        })
        .cloned()
        .collect();
    result
}

/// Every `hostSecrets` entry of a plan, resolved for this tick.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostSecretBindings {
    /// Sorted by entry name, which is what makes the digest and the volumes deterministic.
    entries: Vec<EntryBindings>,
}

impl HostSecretBindings {
    pub fn new(mut entries: Vec<EntryBindings>) -> Self {
        entries.sort_by(|left, right| left.entry.cmp(&right.entry));
        Self { entries }
    }

    pub fn entries(&self) -> &[EntryBindings] {
        &self.entries
    }

    /// The bindings of the entry called `name`.
    pub fn entry(&self, name: &str) -> Option<&EntryBindings> {
        self.entries.iter().find(|entry| entry.entry == name)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Hosts that must not run this tick: waiting, conflicting or invalid in **any** entry. A host
    /// runs only if it is bound, without conflict, in every entry.
    pub fn excluded_hosts(&self) -> BTreeSet<String> {
        self.entries
            .iter()
            .flat_map(|entry| {
                entry
                    .waiting
                    .iter()
                    .chain(&entry.conflicting_hosts)
                    .chain(&entry.invalid_hosts)
            })
            .cloned()
            .collect()
    }

    /// The host's digest over all entries, or `None` if it is not bound in every one.
    ///
    /// For each entry in name order: the entry's name (so the same bytes under another entry are
    /// different data) and the content hash of the host's Secret. A Secret's own name, and the order
    /// its keys were written in, do not take part.
    pub fn digest(&self, host: &str) -> Option<String> {
        if self.entries.is_empty() {
            return None;
        }
        let mut hasher = twox_hash::XxHash3_64::new();
        for entry in &self.entries {
            let bound = entry.bound.get(host)?;
            entry.entry.hash(&mut hasher);
            bound.content.hash(&mut hasher);
        }
        Some(format!("{:x}", hasher.finish()))
    }

    /// What the preparation fingerprint hashes about the bindings: for the run's own hosts only,
    /// `(host, entry, Secret name, sorted keys)`.
    ///
    /// Name *and* keys, because the Job's projected volume names the Secret and lists its keys, and
    /// `create_job_blueprint` is rebuilt from the fingerprinted inputs on resume. Contents are left
    /// out: a content-only change is not a different Job, and moves the host's digest instead.
    pub fn fingerprint_input(
        &self,
        hosts: &BTreeSet<String>,
    ) -> Vec<(String, String, String, Vec<String>)> {
        let mut input: Vec<_> = self
            .entries
            .iter()
            .flat_map(|entry| {
                entry
                    .bound
                    .iter()
                    .filter(|(host, _)| hosts.contains(*host))
                    .map(|(host, bound)| {
                        (
                            host.clone(),
                            entry.entry.clone(),
                            bound.name.clone(),
                            bound.keys.clone(),
                        )
                    })
            })
            .collect();
        input.sort();
        input
    }

    /// The problems, for `status.files`: only entries that have one, sorted by name, each list
    /// capped at [`MAX_LISTED`]. `None` when nothing is wrong, which serializes as `null` and so
    /// clears the field in a merge patch.
    pub fn status(&self) -> Option<Vec<FileEntryStatus>> {
        let cap = |names: &BTreeSet<String>| names.iter().take(MAX_LISTED).cloned().collect();
        let problems: Vec<FileEntryStatus> = self
            .entries
            .iter()
            .filter(|entry| entry.has_problem())
            .map(|entry| FileEntryStatus {
                name: entry.entry.clone(),
                waiting_hosts: cap(&entry.waiting),
                unbound_secrets: cap(&entry.unbound_secrets),
                conflicting_hosts: cap(&entry.conflicting_hosts),
                invalid_hosts: cap(&entry.invalid_hosts),
            })
            .collect();
        (!problems.is_empty()).then_some(problems)
    }
}

/// The projected volume one entry mounts for a run: one `secret` source per host in
/// `hosts ∩ bound`, each key at `<host>/<key>`.
///
/// **Built from `hosts`, not from `bindings`.** The caller passes the hosts of the groups the run
/// renders — the ones `ensure_infra_and_launch` has just re-authorized — so a Secret bound to a host
/// outside the run is never mounted however many the bindings hold (INV-3b, INV-10).
///
/// A host whose Secret has no keys gets no source at all: an empty `items` list means "every key" to
/// the kubelet, which would write them at the volume root instead of under `<host>/`.
///
/// Deterministic: sources by host, items by key, so a resumed run rebuilds a byte-identical Job.
/// Every source is `optional`, so a Secret deleted between Job creation and pod start does not block
/// the mount; the playbook then fails on that host instead of the whole run waiting at the kubelet.
pub fn projected_volume(
    entry: &str,
    bindings: &EntryBindings,
    hosts: &BTreeSet<String>,
    default_mode: i32,
) -> Volume {
    let sources = bindings
        .bound
        .iter()
        .filter(|(host, secret)| hosts.contains(*host) && !secret.keys.is_empty())
        .map(|(host, secret)| VolumeProjection {
            secret: Some(SecretProjection {
                name: secret.name.clone(),
                optional: Some(true),
                items: Some(
                    secret
                        .keys
                        .iter()
                        .map(|key| KeyToPath {
                            key: key.clone(),
                            path: format!("{host}/{key}"),
                            mode: None,
                        })
                        .collect(),
                ),
            }),
            ..Default::default()
        })
        .collect();

    Volume {
        name: job_builder::volume_name("files", entry),
        projected: Some(ProjectedVolumeSource {
            default_mode: Some(default_mode),
            sources: Some(sources),
        }),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use k8s_openapi::{
        ByteString,
        apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference},
    };

    use super::*;
    use crate::v1beta1::SelectorExpression;

    fn labels_of(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn match_labels(pairs: &[(&str, &str)]) -> LabelSelector {
        LabelSelector {
            match_labels: Some(labels_of(pairs)),
            match_expressions: None,
        }
    }

    fn expression(key: &str, operator: SelectorOperator, values: &[&str]) -> SelectorExpression {
        SelectorExpression {
            operator,
            key: key.into(),
            values: (!values.is_empty()).then(|| values.iter().map(|v| v.to_string()).collect()),
        }
    }

    fn expressions(list: Vec<SelectorExpression>) -> LabelSelector {
        LabelSelector {
            match_labels: None,
            match_expressions: Some(list),
        }
    }

    #[test]
    fn a_selector_without_a_positive_term_is_refused() {
        assert_eq!(
            to_label_selector(&LabelSelector::default()),
            Err(SelectorRefusal::Empty)
        );
        assert_eq!(
            to_label_selector(&match_labels(&[])),
            Err(SelectorRefusal::Empty)
        );
        assert_eq!(
            to_label_selector(&LabelSelector {
                match_labels: Some(BTreeMap::new()),
                match_expressions: Some(vec![]),
            }),
            Err(SelectorRefusal::Empty)
        );
        // Non-empty, and still selects nearly every Secret in the namespace.
        assert_eq!(
            to_label_selector(&expressions(vec![expression(
                "env",
                SelectorOperator::NotIn,
                &["prod"]
            )])),
            Err(SelectorRefusal::NoPositiveTerm)
        );
        assert_eq!(
            to_label_selector(&expressions(vec![expression(
                "env",
                SelectorOperator::DoesNotExist,
                &[]
            )])),
            Err(SelectorRefusal::NoPositiveTerm)
        );
    }

    #[test]
    fn the_rendering_of_every_accepted_operator_is_exact() {
        for (selector, expected) in [
            (match_labels(&[("a", "b")]), "a=b"),
            (match_labels(&[("a", "b"), ("c", "d")]), "a=b,c=d"),
            // An empty value is label syntax in `matchLabels`.
            (match_labels(&[("a", "")]), "a="),
            (
                match_labels(&[("app.kubernetes.io/part-of", "node-config")]),
                "app.kubernetes.io/part-of=node-config",
            ),
            (
                expressions(vec![expression("tier", SelectorOperator::In, &["a", "b"])]),
                "tier in (a,b)",
            ),
            (
                expressions(vec![expression("tier", SelectorOperator::Exists, &[])]),
                "tier",
            ),
            // Positive plus negative terms is fine.
            (
                LabelSelector {
                    match_labels: Some(labels_of(&[("a", "b")])),
                    match_expressions: Some(vec![
                        expression("env", SelectorOperator::NotIn, &["dev", "test"]),
                        expression("skip", SelectorOperator::DoesNotExist, &[]),
                    ]),
                },
                "a=b,env notin (dev,test),!skip",
            ),
        ] {
            assert_eq!(to_label_selector(&selector).as_deref(), Ok(expected));
        }
    }

    #[test]
    fn malformed_expressions_are_refused_as_the_apiserver_would() {
        for (expression_, refusal) in [
            (
                expression("a", SelectorOperator::In, &[]),
                SelectorRefusal::EmptyValues,
            ),
            (
                expression("a", SelectorOperator::NotIn, &[]),
                SelectorRefusal::EmptyValues,
            ),
            (
                expression("a", SelectorOperator::Exists, &["x"]),
                SelectorRefusal::ValuesNotAllowed,
            ),
            (
                expression("a", SelectorOperator::DoesNotExist, &["x"]),
                SelectorRefusal::ValuesNotAllowed,
            ),
            (
                expression("a", SelectorOperator::Gt, &["1"]),
                SelectorRefusal::VersionOperator,
            ),
            (
                expression("a", SelectorOperator::Ge, &["1"]),
                SelectorRefusal::VersionOperator,
            ),
            (
                expression("a", SelectorOperator::Lt, &["1"]),
                SelectorRefusal::VersionOperator,
            ),
            (
                expression("a", SelectorOperator::Le, &["1"]),
                SelectorRefusal::VersionOperator,
            ),
        ] {
            // A positive term beside it, so the refusal is about the expression and nothing else.
            let selector = LabelSelector {
                match_labels: Some(labels_of(&[("ok", "yes")])),
                match_expressions: Some(vec![expression_]),
            };
            assert_eq!(to_label_selector(&selector), Err(refusal));
        }
    }

    /// The operator's whole label domain is reserved, not only its exact prefix: Node labels of
    /// `provides` plans live in a subdomain of it.
    #[test]
    fn the_operator_domain_is_reserved_in_every_spelling_of_the_prefix() {
        for key in [
            "ansible.cloudbending.dev/run-id",
            "ansible.cloudbending.dev/anything",
            "team.plan.ansible.cloudbending.dev/web",
            "x.ansible.cloudbending.dev/y",
        ] {
            assert_eq!(
                to_label_selector(&match_labels(&[(key, "v")])),
                Err(SelectorRefusal::ReservedKey),
                "{key} as matchLabels"
            );
            assert_eq!(
                to_label_selector(&expressions(vec![expression(
                    key,
                    SelectorOperator::Exists,
                    &[]
                )])),
                Err(SelectorRefusal::ReservedKey),
                "{key} as an expression"
            );
            // Negative use is a mention too: the rule is about the key, not the sign.
            assert_eq!(
                to_label_selector(&LabelSelector {
                    match_labels: Some(labels_of(&[("ok", "yes")])),
                    match_expressions: Some(vec![expression(
                        key,
                        SelectorOperator::DoesNotExist,
                        &[]
                    )]),
                }),
                Err(SelectorRefusal::ReservedKey),
                "{key} as DoesNotExist"
            );
        }

        // Look-alikes that are not in the domain are fine.
        for key in [
            "ansible.cloudbending.dev.evil.example/x",
            "notansible.cloudbending.dev/x",
            "cloudbending.dev/x",
            "ansible.cloudbending.devx/x",
        ] {
            assert!(
                to_label_selector(&match_labels(&[(key, "v")])).is_ok(),
                "{key} is not in the operator's domain"
            );
        }
    }

    /// A value or key that is not label syntax must never reach the rendered string: concatenated,
    /// it would add a term of its own and step around the reserved-key rule.
    #[test]
    fn nothing_that_is_not_label_syntax_reaches_the_rendered_selector() {
        let injections = [
            "x,ansible.cloudbending.dev/run-id",
            "a,b",
            "a=b",
            "a!=b",
            "a b",
            "a(b",
            "a)",
            "!a",
            "-a",
            "a-",
            &"x".repeat(64),
        ];
        for value in injections {
            assert_eq!(
                to_label_selector(&match_labels(&[("app", value)])),
                Err(SelectorRefusal::InvalidValue),
                "matchLabels value {value:?}"
            );
            assert_eq!(
                to_label_selector(&expressions(vec![expression(
                    "app",
                    SelectorOperator::In,
                    &[value]
                )])),
                Err(SelectorRefusal::InvalidValue),
                "In value {value:?}"
            );
        }
        // An empty element in a set is refused, though an empty `matchLabels` value is accepted.
        assert_eq!(
            to_label_selector(&LabelSelector {
                match_labels: None,
                match_expressions: Some(vec![SelectorExpression {
                    operator: SelectorOperator::In,
                    key: "a".into(),
                    values: Some(vec!["".into()]),
                }]),
            }),
            Err(SelectorRefusal::InvalidValue)
        );

        let keys = [
            "a/b/c",
            "a,b",
            "a=b",
            "a b",
            "/a",
            "a/",
            "A.example/x",
            "-a.example/x",
            "a..example/x",
            "",
            &format!("{}.example/x", "p".repeat(254)),
            &format!("example/{}", "n".repeat(64)),
            "x,ansible.cloudbending.dev/run-id",
        ];
        for key in keys {
            assert_eq!(
                to_label_selector(&match_labels(&[(key, "v")])),
                Err(SelectorRefusal::InvalidKey),
                "key {key:?}"
            );
        }
        assert!(to_label_selector(&match_labels(&[("a.example.com/Name_1", "A-b_c.9")])).is_ok());
    }

    /// The Secret watch mapper evaluates a selector in Rust while the reconcile hands the rendered
    /// string to the apiserver. For the subset `to_label_selector` accepts they must select the same
    /// Secrets; the expected values here are what the apiserver's own selector semantics give.
    #[test]
    fn the_mapper_and_the_apiserver_agree_on_what_an_accepted_selector_selects() {
        use crate::v1beta1::controllers::nodeselector::selector_matches_fail_closed;

        let nothing: &[(&str, &str)] = &[];
        let part_of = &[("part-of", "node-config")];
        let both = &[("part-of", "node-config"), ("env", "prod")];
        let other = &[("part-of", "other")];
        let env_dev = &[("part-of", "node-config"), ("env", "dev")];

        type Labels<'a> = &'a [(&'a str, &'a str)];
        /// A selector, how it renders, and which label sets it must (not) select.
        type Row<'a> = (LabelSelector, &'a str, Vec<(Labels<'a>, bool)>);
        let table: Vec<Row> = vec![
            (
                match_labels(&[("part-of", "node-config")]),
                "part-of=node-config",
                vec![
                    (nothing, false),
                    (part_of, true),
                    (both, true),
                    (other, false),
                ],
            ),
            (
                expressions(vec![expression(
                    "env",
                    SelectorOperator::In,
                    &["prod", "stage"],
                )]),
                "env in (prod,stage)",
                vec![
                    (nothing, false),
                    (part_of, false),
                    (both, true),
                    (env_dev, false),
                ],
            ),
            (
                expressions(vec![expression("env", SelectorOperator::Exists, &[])]),
                "env",
                vec![(nothing, false), (part_of, false), (env_dev, true)],
            ),
            (
                LabelSelector {
                    match_labels: Some(labels_of(&[("part-of", "node-config")])),
                    match_expressions: Some(vec![expression(
                        "env",
                        SelectorOperator::NotIn,
                        &["dev"],
                    )]),
                },
                "part-of=node-config,env notin (dev)",
                vec![
                    (nothing, false),
                    // NotIn also selects an object without the key.
                    (part_of, true),
                    (both, true),
                    (env_dev, false),
                ],
            ),
            (
                LabelSelector {
                    match_labels: Some(labels_of(&[("part-of", "node-config")])),
                    match_expressions: Some(vec![expression(
                        "env",
                        SelectorOperator::DoesNotExist,
                        &[],
                    )]),
                },
                "part-of=node-config,!env",
                vec![(part_of, true), (both, false), (other, false)],
            ),
        ];

        for (selector, rendered, cases) in table {
            assert_eq!(to_label_selector(&selector).as_deref(), Ok(rendered));
            for (labels, expected) in cases {
                assert_eq!(
                    selector_matches_fail_closed(&labels_of(labels), &selector),
                    expected,
                    "{rendered} against {labels:?}"
                );
            }
        }
    }

    fn secret(name: &str, host: Option<&str>, data: &[(&str, &str)]) -> Secret {
        Secret {
            metadata: ObjectMeta {
                name: Some(name.into()),
                annotations: host.map(|host| {
                    BTreeMap::from([(labels::HOST_SECRET_ANNOTATION.to_string(), host.to_string())])
                }),
                ..Default::default()
            },
            data: Some(
                data.iter()
                    .map(|(k, v)| (k.to_string(), ByteString(v.as_bytes().to_vec())))
                    .collect(),
            ),
            ..Default::default()
        }
    }

    fn hosts(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    fn names(set: &BTreeSet<String>) -> Vec<&str> {
        set.iter().map(String::as_str).collect()
    }

    #[test]
    fn operator_owned_secrets_are_recognized_by_owner_and_by_label_domain() {
        let owner = |kind: &str, api_version: &str| OwnerReference {
            kind: kind.into(),
            api_version: api_version.into(),
            name: "web".into(),
            uid: "uid".into(),
            ..Default::default()
        };
        let with_owner = |kind: &str, api_version: &str| {
            let mut secret = secret("s", Some("a"), &[]);
            secret.metadata.owner_references = Some(vec![owner(kind, api_version)]);
            secret
        };
        let with_label = |key: &str| {
            let mut secret = secret("s", Some("a"), &[]);
            secret.metadata.labels = Some(labels_of(&[(key, "x")]));
            secret
        };

        assert!(!is_operator_owned(&secret("tenant", Some("a"), &[])));

        // Owned by a plan — any plan, which is how the workspace and A3 client-cert Secrets look.
        assert!(is_operator_owned(&with_owner(
            "PlaybookPlan",
            "ansible.cloudbending.dev/v1beta1"
        )));
        // A tenant's own ownerReference to something else does not make a Secret the operator's.
        assert!(!is_operator_owned(&with_owner("Deployment", "apps/v1")));
        assert!(!is_operator_owned(&with_owner(
            "PlaybookPlan",
            "example.com/v1"
        )));

        // The A3 client-cert Secret carries the run-id label; proxy Secrets carry run labels too.
        assert!(is_operator_owned(&with_label(labels::RUN_ID)));
        assert!(is_operator_owned(&with_label(labels::PLAYBOOKPLAN_HASH)));
        assert!(is_operator_owned(&with_label(labels::COMPONENT)));
        // A label the operator might add later is covered by the domain, not by this list.
        assert!(is_operator_owned(&with_label(
            "ansible.cloudbending.dev/something-new"
        )));
        assert!(is_operator_owned(&with_label(
            "team.plan.ansible.cloudbending.dev/web"
        )));
        assert!(!is_operator_owned(&with_label("app.kubernetes.io/part-of")));
    }

    #[test]
    fn path_segments_exclude_what_escapes_or_what_kubernetes_refuses() {
        // `.a` is a fine directory name; `..a` is not, see below.
        for ok in ["node-a", "a.b.c", "ccu.fritz.box", "a b", ".a"] {
            assert!(host_is_path_segment(ok), "{ok:?}");
        }
        assert!(host_is_path_segment(&"h".repeat(253)));
        for bad in [
            "",
            ".",
            "..",
            "..a",
            "a/b",
            "/a",
            "a/",
            "a\nb",
            "a\0b",
            &"h".repeat(254),
        ] {
            assert!(!host_is_path_segment(bad), "{bad:?}");
        }
    }

    /// One table; each row asserts that only the affected host is touched.
    #[test]
    fn binding_decides_per_host_and_never_for_the_whole_run() {
        let inventory = hosts(&["a", "b", "c"]);

        // Secret annotated with an inventory host → bound; a host without one → waiting.
        let result = bind_host_secrets(
            "nodeconf",
            &[secret("s-a", Some("a"), &[("k", "1")])],
            &inventory,
        );
        assert_eq!(result.bound.keys().collect::<Vec<_>>(), ["a"]);
        assert_eq!(result.bound["a"].name, "s-a");
        assert_eq!(names(&result.waiting), ["b", "c"]);
        assert!(result.unbound_secrets.is_empty());
        assert!(result.conflicting_hosts.is_empty());

        // No annotation → unbound; no host is affected.
        let result = bind_host_secrets(
            "nodeconf",
            &[
                secret("loose", None, &[("k", "v")]),
                secret("s-a", Some("a"), &[("k", "v")]),
            ],
            &inventory,
        );
        assert_eq!(names(&result.unbound_secrets), ["loose"]);
        assert_eq!(result.bound.keys().collect::<Vec<_>>(), ["a"]);
        assert_eq!(names(&result.waiting), ["b", "c"]);

        // An annotation naming a host the plan does not target → unbound, nothing mounted. A Node a
        // NodeAccessPolicy excluded is exactly this: it is not in the clamped groups (INV-3).
        let result = bind_host_secrets(
            "nodeconf",
            &[secret("excluded", Some("excluded-node"), &[("k", "v")])],
            &inventory,
        );
        assert_eq!(names(&result.unbound_secrets), ["excluded"]);
        assert!(result.bound.is_empty());
        assert_eq!(names(&result.waiting), ["a", "b", "c"]);

        // Two Secrets for one host → that host conflicts and is not bound; the others are.
        let result = bind_host_secrets(
            "nodeconf",
            &[
                secret("one", Some("b"), &[("k", "1")]),
                secret("two", Some("b"), &[("k", "2")]),
                secret("s-a", Some("a"), &[("k", "v")]),
            ],
            &inventory,
        );
        assert_eq!(names(&result.conflicting_hosts), ["b"]);
        assert_eq!(result.bound.keys().collect::<Vec<_>>(), ["a"]);
        assert_eq!(names(&result.waiting), ["c"]);
        assert!(
            result.unbound_secrets.is_empty(),
            "the duplicates are a host's problem, not unbound Secrets"
        );
    }

    #[test]
    fn a_host_name_that_cannot_be_a_directory_is_invalid_and_never_bound() {
        let inventory = hosts(&["ok", "a/b", ".", "..", "..x"]);
        let result = bind_host_secrets(
            "nodeconf",
            &[
                secret("good", Some("ok"), &[("k", "v")]),
                secret("slash", Some("a/b"), &[("k", "v")]),
                secret("dots", Some(".."), &[("k", "v")]),
            ],
            &inventory,
        );
        assert_eq!(names(&result.invalid_hosts), [".", "..", "..x", "a/b"]);
        assert_eq!(result.bound.keys().collect::<Vec<_>>(), ["ok"]);
        // A Secret naming an invalid host is one nothing can use.
        assert_eq!(names(&result.unbound_secrets), ["dots", "slash"]);
        assert!(result.waiting.is_empty());
    }

    #[test]
    fn operator_owned_secrets_are_not_candidates_whatever_they_say() {
        let mut client_cert = secret("managed-ssh-client-run1", Some("a"), &[("key", "PRIVATE")]);
        client_cert.metadata.labels = Some(labels_of(&[(labels::RUN_ID, "run1")]));
        let mut workspace = secret("workspace", Some("a"), &[("inventory.yml", "x")]);
        workspace.metadata.owner_references = Some(vec![OwnerReference {
            api_version: "ansible.cloudbending.dev/v1beta1".into(),
            kind: "PlaybookPlan".into(),
            name: "web".into(),
            uid: "u".into(),
            ..Default::default()
        }]);

        let result = bind_host_secrets("nodeconf", &[client_cert, workspace], &hosts(&["a"]));
        assert!(result.bound.is_empty());
        assert!(
            result.unbound_secrets.is_empty(),
            "an operator-owned Secret's name must not even reach the status"
        );
        assert_eq!(names(&result.waiting), ["a"]);
    }

    #[test]
    fn binding_does_not_depend_on_list_order() {
        let candidates = vec![
            secret("s-a", Some("a"), &[("k", "1")]),
            secret("dup-1", Some("b"), &[("k", "v")]),
            secret("dup-2", Some("b"), &[("k", "v")]),
            secret("loose", None, &[("k", "v")]),
            secret("s-c", Some("c"), &[("x", "y")]),
        ];
        let inventory = hosts(&["a", "b", "c", "d"]);
        let forward = bind_host_secrets("e", &candidates, &inventory);
        let mut reversed = candidates.clone();
        reversed.reverse();
        assert_eq!(forward, bind_host_secrets("e", &reversed, &inventory));
        reversed.rotate_left(2);
        assert_eq!(forward, bind_host_secrets("e", &reversed, &inventory));
    }

    /// INV-2 for this feature: binding only ever removes hosts from a set it is given. Every host it
    /// reports is one of the hosts it was handed.
    #[test]
    fn binding_never_yields_a_host_outside_the_clamped_inventory() {
        let inventory = hosts(&["a", "b"]);
        let result = bind_host_secrets(
            "e",
            &[
                secret("s-a", Some("a"), &[("k", "v")]),
                secret("s-z", Some("z"), &[("k", "v")]),
                secret("s-y", Some("y"), &[("k", "v")]),
            ],
            &inventory,
        );
        let mentioned: BTreeSet<&String> = result
            .bound
            .keys()
            .chain(&result.waiting)
            .chain(&result.conflicting_hosts)
            .chain(&result.invalid_hosts)
            .collect();
        assert!(mentioned.iter().all(|host| inventory.contains(*host)));
    }

    fn entry_with(entry: &str, secrets: &[Secret], inventory: &[&str]) -> EntryBindings {
        bind_host_secrets(entry, secrets, &hosts(inventory))
    }

    #[test]
    fn a_host_runs_only_if_it_is_bound_in_every_entry() {
        let bindings = HostSecretBindings::new(vec![
            entry_with(
                "one",
                &[
                    secret("a1", Some("a"), &[("k", "v")]),
                    secret("b1", Some("b"), &[("k", "v")]),
                ],
                &["a", "b"],
            ),
            entry_with(
                "two",
                &[secret("a2", Some("a"), &[("k", "v")])],
                &["a", "b"],
            ),
        ]);

        assert_eq!(names(&bindings.excluded_hosts()), ["b"]);
        assert!(bindings.digest("a").is_some());
        assert_eq!(
            bindings.digest("b"),
            None,
            "bound in `one` only, so it has no digest"
        );
        assert_eq!(bindings.digest("unknown"), None);
        assert_eq!(HostSecretBindings::default().digest("a"), None);
    }

    fn digest_of(entry: &str, secrets: &[Secret]) -> Option<String> {
        HostSecretBindings::new(vec![entry_with(entry, secrets, &["a"])]).digest("a")
    }

    #[test]
    fn the_digest_moves_with_the_data_and_the_entry_and_nothing_else() {
        let base = digest_of("conf", &[secret("s", Some("a"), &[("k", "v")])]).unwrap();

        // The same data under another Secret name is the same data: no re-run on a rename.
        assert_eq!(
            Some(base.clone()),
            digest_of("conf", &[secret("renamed", Some("a"), &[("k", "v")])])
        );
        // Key order is the BTreeMap's, never the producer's.
        assert_eq!(
            digest_of(
                "conf",
                &[secret("s", Some("a"), &[("k1", "1"), ("k2", "2")])]
            ),
            digest_of(
                "conf",
                &[secret("s", Some("a"), &[("k2", "2"), ("k1", "1")])]
            ),
        );

        for (what, other) in [
            (
                "a changed value",
                digest_of("conf", &[secret("s", Some("a"), &[("k", "w")])]),
            ),
            (
                "a renamed key",
                digest_of("conf", &[secret("s", Some("a"), &[("k2", "v")])]),
            ),
            (
                "an added key",
                digest_of("conf", &[secret("s", Some("a"), &[("k", "v"), ("k2", "")])]),
            ),
            (
                "every key removed (the Secret is emptied, so the host waits and has no digest)",
                digest_of("conf", &[secret("s", Some("a"), &[])]),
            ),
            (
                "the entry the data sits under",
                digest_of("other", &[secret("s", Some("a"), &[("k", "v")])]),
            ),
        ] {
            assert_ne!(Some(base.clone()), other, "{what} must move the digest");
        }

        // Moving a byte between key and value is not the same data.
        assert_ne!(
            digest_of("conf", &[secret("s", Some("a"), &[("ab", "c")])]),
            digest_of("conf", &[secret("s", Some("a"), &[("a", "bc")])]),
        );
    }

    #[test]
    fn the_digest_of_one_host_ignores_the_data_of_the_others() {
        let build = |b_value: &str| {
            HostSecretBindings::new(vec![entry_with(
                "conf",
                &[
                    secret("sa", Some("a"), &[("k", "v")]),
                    secret("sb", Some("b"), &[("k", b_value)]),
                ],
                &["a", "b"],
            )])
        };
        assert_eq!(build("1").digest("a"), build("2").digest("a"));
        assert_ne!(build("1").digest("b"), build("2").digest("b"));
    }

    #[test]
    fn the_fingerprint_sees_bindings_and_keys_of_the_runs_hosts_but_not_contents() {
        let build = |name: &str, value: &str, keys: &[(&str, &str)], b_name: &str| {
            let mut a_data = vec![("k", value)];
            a_data.extend_from_slice(keys);
            HostSecretBindings::new(vec![entry_with(
                "conf",
                &[
                    secret(name, Some("a"), &a_data),
                    secret(b_name, Some("b"), &[("k", "v")]),
                ],
                &["a", "b"],
            )])
        };
        let run = hosts(&["a"]);
        let base = build("sa", "v", &[], "sb").fingerprint_input(&run);

        assert_eq!(
            base,
            build("sa", "CHANGED", &[], "sb").fingerprint_input(&run)
        );
        assert_ne!(
            base,
            build("renamed", "v", &[], "sb").fingerprint_input(&run)
        );
        assert_ne!(
            base,
            build("sa", "v", &[("extra", "x")], "sb").fingerprint_input(&run)
        );
        assert_eq!(
            base,
            build("sa", "v", &[], "other-name-for-b").fingerprint_input(&run),
            "a host outside the run cannot change what the run applies"
        );
        assert_eq!(
            base,
            vec![(
                "a".into(),
                "conf".into(),
                "sa".into(),
                vec!["k".to_string()]
            )]
        );
    }

    #[test]
    fn the_projected_volume_is_deterministic_and_contains_only_the_runs_hosts() {
        let candidates = vec![
            secret("s-b", Some("b"), &[("z", "1"), ("a", "2")]),
            secret("s-a", Some("a"), &[("k", "v")]),
            secret("s-c", Some("c"), &[("k", "v")]),
        ];
        let bindings = entry_with("nodeconf", &candidates, &["a", "b", "c"]);
        let mut shuffled = candidates.clone();
        shuffled.reverse();
        let shuffled = entry_with("nodeconf", &shuffled, &["a", "b", "c"]);

        // The bindings hold three hosts; the run renders two of them.
        let run = hosts(&["a", "b"]);
        let volume = projected_volume("nodeconf", &bindings, &run, 0o400);
        assert_eq!(
            serde_json::to_value(&volume).unwrap(),
            serde_json::to_value(projected_volume("nodeconf", &shuffled, &run, 0o400)).unwrap(),
            "list order must not change the bytes of the Job"
        );

        let projected = volume.projected.as_ref().unwrap();
        assert_eq!(projected.default_mode, Some(0o400));
        let sources = projected.sources.as_ref().unwrap();
        let secrets: Vec<(&str, Vec<&str>, Option<bool>)> = sources
            .iter()
            .map(|source| {
                let secret = source.secret.as_ref().unwrap();
                (
                    secret.name.as_str(),
                    secret
                        .items
                        .iter()
                        .flatten()
                        .map(|item| item.path.as_str())
                        .collect(),
                    secret.optional,
                )
            })
            .collect();
        assert_eq!(
            secrets,
            vec![
                ("s-a", vec!["a/k"], Some(true)),
                ("s-b", vec!["b/a", "b/z"], Some(true)),
            ],
            "sources by host, items by key, paths `<host>/<key>`, every source optional, and \
             nothing for the host outside the run"
        );

        // Never built from a record: a host in the run that the bindings do not have contributes nothing.
        let unknown = projected_volume("nodeconf", &bindings, &hosts(&["zzz"]), 0o444);
        assert!(unknown.projected.unwrap().sources.unwrap().is_empty());
    }

    /// INV-9: what the operator builds from typed fields is a plain `projected` → `secret` volume,
    /// of a kind the allowlist permits.
    #[test]
    fn the_built_volume_passes_the_file_volume_allowlist() {
        let volume = projected_volume(
            "nodeconf",
            &entry_with("nodeconf", &[], &["a"]),
            &hosts(&["a"]),
            0o400,
        );
        assert!(job_builder::file_volume_type_allowed(&volume).unwrap());
        let rendered = serde_json::to_value(&volume).unwrap();
        let keys: Vec<&String> = rendered.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["name", "projected"]);
    }

    #[test]
    fn status_lists_only_problems_sorted_and_capped() {
        // Nothing wrong: no status at all, which a merge patch reads as "clear it".
        let clean = HostSecretBindings::new(vec![entry_with(
            "conf",
            &[secret("s", Some("a"), &[("k", "v")])],
            &["a"],
        )]);
        assert_eq!(clean.status(), None);
        assert_eq!(HostSecretBindings::default().status(), None);

        let many: Vec<String> = (0..30).map(|n| format!("n{n:02}")).collect();
        let many_refs: Vec<&str> = many.iter().map(String::as_str).collect();
        let bindings = HostSecretBindings::new(vec![
            entry_with("zz", &[secret("s", Some("n00"), &[("k", "v")])], &many_refs),
            entry_with("aa", &[secret("loose", None, &[("k", "v")])], &["a"]),
            entry_with("ok", &[secret("s", Some("a"), &[("k", "v")])], &["a"]),
        ]);
        let status = bindings.status().unwrap();
        assert_eq!(
            status
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            ["aa", "zz"],
            "problem entries only, sorted by name"
        );
        assert_eq!(status[0].unbound_secrets, ["loose"]);
        assert_eq!(status[0].waiting_hosts, ["a"]);
        assert_eq!(status[1].waiting_hosts.len(), MAX_LISTED);
        assert_eq!(
            status[1].waiting_hosts[0], "n01",
            "the first of the sorted names"
        );
        assert_eq!(
            bindings.status(),
            bindings.status(),
            "identical across calls"
        );
    }

    /// The producer that creates a Secret empty and fills it in afterwards. Mounted as it is, the
    /// kubelet would read an empty `items` list as "project every key" and write each key at the
    /// volume root once the data arrives — over the other hosts' files. The host waits instead.
    #[test]
    fn a_secret_with_no_keys_is_not_produced_yet_and_never_mounted() {
        let mut no_data = secret("a-conf", Some("a"), &[]);
        no_data.data = None;
        for empty in [no_data, secret("a-conf", Some("a"), &[])] {
            let bindings = bind_host_secrets(
                "nodeconf",
                &[empty, secret("b-conf", Some("b"), &[("k", "v")])],
                &hosts(&["a", "b"]),
            );
            assert_eq!(names(&bindings.waiting), vec!["a"]);
            assert_eq!(bindings.bound.keys().collect::<Vec<_>>(), vec!["b"]);
            assert!(
                bindings.unbound_secrets.is_empty(),
                "it is bound, just not filled"
            );
            assert!(bindings.conflicting_hosts.is_empty());
        }
    }

    /// The same rule one step later, for bindings that were not built by `bind_host_secrets`.
    #[test]
    fn the_volume_never_holds_a_source_with_empty_items() {
        let bindings = EntryBindings {
            entry: "nodeconf".into(),
            bound: BTreeMap::from([
                (
                    "a".to_string(),
                    BoundSecret {
                        name: "a-conf".into(),
                        keys: vec![],
                        content: 0,
                    },
                ),
                (
                    "b".to_string(),
                    BoundSecret {
                        name: "b-conf".into(),
                        keys: vec!["k".into()],
                        content: 1,
                    },
                ),
            ]),
            ..Default::default()
        };
        let volume = projected_volume("nodeconf", &bindings, &hosts(&["a", "b"]), 0o400);
        let sources = volume.projected.unwrap().sources.unwrap();

        assert_eq!(sources.len(), 1);
        for source in &sources {
            assert!(
                !source
                    .secret
                    .as_ref()
                    .unwrap()
                    .items
                    .as_ref()
                    .unwrap()
                    .is_empty()
            );
        }
    }
}
