// SPDX-License-Identifier: GPL-3.0-only
//! The canonical `backend.toml` manifest. This is the single source of truth
//! for the manifest contract (`docs/protocol/backend/config.md`): the daemon
//! parses it for discovery, the registry indexer parses it for release
//! validation, and the published JSON Schema is generated from these types.
//!
//! Parsing is deliberately lenient where the runtime allows it (unknown
//! fields ignored, `[assets]` optional); consumer-specific policy lives in
//! each consumer's `validate` step.
//!
//! Generic over the [`Product`] the backend serves: the contract generations,
//! the product's `[capabilities]` and `[[models]]` fields, and any rules those
//! fields carry are the product's, and everything else here is shared.

use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::product::{Generation, Product};

/// The option name that carries a backend's configurable endpoint.
///
/// It is the one option whose *value* changes what the daemon permits: the host
/// it names is authorized for egress with the SSRF guard relaxed. That is sound
/// only while the value is the user's, so consumers treat a manifest-supplied
/// one as no value — the indexer refuses such a release, the catalog synthesis
/// in [`IndexBackend::from_manifest`](crate::index::IndexBackend::from_manifest)
/// drops it, and the daemon drops it at discovery. Named here so those checks
/// cannot drift apart over a string literal.
pub const BASE_URL_OPTION: &str = "base_url";

/// A backend's `backend.toml`: identity, packaging, network policy,
/// secrets/options, and the models it provides.
#[derive(Debug, Clone, Deserialize)]
#[serde(bound(deserialize = ""))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(
        rename = "Manifest",
        bound = "P::Contract: schemars::JsonSchema, P::Capabilities: schemars::JsonSchema, \
                 P::Model: schemars::JsonSchema"
    )
)]
pub struct Manifest<P: Product> {
    /// Backend identity and packaging.
    pub backend: BackendMeta<P::Contract>,
    /// Outbound network the backend is permitted to reach.
    #[serde(default)]
    pub network: Network,
    /// Optional feature flags that unlock transport extensions.
    #[serde(default)]
    pub capabilities: Capabilities<P::Capabilities>,
    /// Binary artifacts a release publishes. Optional for locally installed
    /// backends; required (per `kind`) for registry publication.
    #[serde(default)]
    pub assets: Assets,
    /// Encrypted credentials the backend needs at runtime (e.g. API keys).
    #[serde(default)]
    pub secrets: Vec<Secret>,
    /// Non-secret configuration the user can set through the settings UI.
    #[serde(default)]
    pub options: Vec<Opt>,
    /// One entry per model the backend provides.
    #[serde(default)]
    pub models: Vec<ModelEntry<P::Model>>,
}

/// `[backend]` — identity and packaging.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "BackendMeta"))]
pub struct BackendMeta<C> {
    /// Globally unique reverse-DNS identifier, e.g. `com.example.backend`.
    /// Names the directory this backend installs into. Optional on disk so a
    /// backend installed before the field existed keeps loading; required for
    /// registry listing, which the indexer enforces.
    #[serde(default)]
    pub id: Option<String>,
    /// Canonical repository id, e.g. `github.com/<owner>/<repo>`. Becomes the
    /// `source` of every model this backend provides and must be unique
    /// across installed backends. For a monorepo, namespace it under the repo
    /// (e.g. `github.com/<owner>/<repo>/openai`).
    pub source: String,
    /// Human-readable display name.
    pub name: String,
    /// Backend version (semver). Must match the release tag's version when
    /// published through the registry.
    pub version: String,
    /// Selects the transport.
    pub kind: Kind,
    /// Path, relative to the backend directory, to the executable
    /// (`subprocess`) or the `.wasm` component (`wasm`). May be a nested
    /// relative path such as `bin/launcher` for multi-file bundles.
    /// Must not escape the backend directory: no absolute paths, no `..`
    /// components, no backslashes, no embedded NUL.
    pub entrypoint: String,
    /// The product this backend is built for, by its slug, e.g. `super-stt`.
    /// A manifest naming any product other than the one parsing it is
    /// refused. Optional on the type so manifests written before the field
    /// keep loading; a product's contract makes it required.
    #[serde(default)]
    pub product: Option<String>,
    /// The backend-protocol contract generation implemented, as
    /// [`product`](Self::product) numbers them. See [`Generation`].
    pub contract: C,
    /// License of the backend: a current SPDX identifier that is OSI-approved
    /// or FSF Free/Libre (e.g. `Apache-2.0`, `MIT`, `GPL-3.0-only`), or the
    /// literal `other` for a license outside that set. Optional for local
    /// installs; required for registry publication, where the indexer rejects
    /// a manifest that omits the field or declares an unrecognized value.
    #[serde(default)]
    pub license: Option<String>,
    /// One-line, human-readable summary shown in the registry/Browse listing.
    /// Required for every backend.
    pub description: String,
}

/// Transport a backend uses: a wasm32 component or a native executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A `wasm32` component loaded in the daemon's WASM host.
    Wasm,
    /// A native executable run in the daemon's subprocess sandbox.
    Subprocess,
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wasm => write!(f, "wasm"),
            Self::Subprocess => write!(f, "subprocess"),
        }
    }
}

/// What a generation does to a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldRule {
    /// The field does not exist below `since`. Declaring it under an older
    /// generation is an error, because that generation's schema has no such
    /// key — an author validating against it would be told the field is
    /// unknown while the daemon quietly honored it.
    Added,
    /// The field exists in every generation, but from `since` on a manifest
    /// must declare it. Used to close an optionality that only survived for
    /// backward compatibility: the new generation is a clean break, so it can
    /// demand what older ones could only recommend.
    RequiredFrom,
}

/// A manifest field and what a contract generation does to it.
///
/// Each product lists its rows in [`Product::CONTRACT_FIELDS`]: the one table
/// behind both enforcement points. [`Manifest::parse`] holds a manifest to the
/// rules of the contract it declares, and the generated schema encodes the
/// same rules, so an editor flags a violation before anything is published.
/// Adding a field to a new generation means adding a row there, and nothing
/// else has to be taught.
///
/// Field **names** only. A generation that widens an existing field's value
/// set instead — a new `Device`, say — cannot be expressed here, and a
/// manifest using such a value under an older `contract` is caught by that
/// field's own `FromStr` rather than by this table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractField<C> {
    /// The generation the rule takes effect in.
    pub since: C,
    /// Which rule this row expresses.
    pub rule: FieldRule,
    /// The top-level table the field lives in: `backend` for `[backend]`,
    /// `models` for each `[[models]]` entry, and so on.
    pub table: &'static str,
    /// The field's key within that table.
    pub key: &'static str,
}

impl<C> ContractField<C> {
    /// How the field is spelled in a manifest and in error messages, e.g.
    /// `[[models]].role`.
    #[must_use]
    pub fn path(&self) -> String {
        if self.is_array_table() {
            format!("[[{}]].{}", self.table, self.key)
        } else {
            format!("[{}].{}", self.table, self.key)
        }
    }

    /// Whether the field's table is an array of tables (`[[models]]`) rather
    /// than a plain one (`[backend]`).
    ///
    /// The single answer for every consumer: the manifest spelling above, the
    /// raw-document audit, and the schema rule (which must attach to `items`
    /// for an array). Adding a row for a table not listed here fails the
    /// schema's own test rather than silently generating a rule that matches
    /// nothing.
    #[must_use]
    pub fn is_array_table(&self) -> bool {
        matches!(self.table, "models" | "secrets" | "options")
    }

    /// The name of this table's type in the generated JSON schema, or `None`
    /// for a table the schema builder has no mapping for.
    #[must_use]
    pub fn schema_definition(&self) -> Option<&'static str> {
        match self.table {
            "backend" => Some("BackendMeta"),
            "models" => Some("ModelEntry"),
            "secrets" => Some("Secret"),
            "options" => Some("Opt"),
            _ => None,
        }
    }
}

/// `[network]` — outbound network policy.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Network {
    /// Host or `host:port` egress allowlist. Empty or absent means no
    /// network. Honored for `wasm` backends; must be empty for `subprocess`
    /// backends (the transport provides no network).
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
}

/// `[capabilities]` — transport extensions beyond the base `/v1` contract.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "Capabilities"))]
pub struct Capabilities<C> {
    /// Opt into realtime sessions. A WASM backend imports the realtime
    /// interfaces; a subprocess backend serves the realtime route, where its
    /// product's contract generation allows it, and is rejected at discovery
    /// otherwise.
    /// Required for any model with `realtime = true`. Default `false`.
    #[serde(default)]
    pub websocket: bool,
    /// The keys the product adds, read from the same table.
    #[serde(flatten)]
    pub product: C,
}

/// `[assets]` — binary artifacts a release publishes, so the registry indexer
/// and the daemon's installer can find them without guessing.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Assets {
    /// Filename of the wasm component on the GitHub release. Required for
    /// registry publication when `kind = "wasm"`.
    #[serde(default)]
    pub wasm: Option<String>,
    /// One entry per built subprocess variant. Required (non-empty) for
    /// registry publication when `kind = "subprocess"`.
    #[serde(default)]
    pub subprocess: Vec<SubprocessAsset>,
}

/// One `[[assets.subprocess]]` build variant.
///
/// The variant's `.tar.gz` is named by `file`, or — when it would exceed the
/// 2 GiB GitHub release-asset limit — by `parts`, whose byte-for-byte
/// concatenation in order is the archive. Exactly one of the two is set
/// (enforced by [`Manifest::parse`]).
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SubprocessAsset {
    /// Single-file archive: the filename on the GitHub release (`.tar.gz`).
    /// Mutually exclusive with `parts`. The archive must contain the
    /// entrypoint at its root or under `bin/`, named as
    /// [`SubprocessAsset::entrypoint_file_name`] says: `<entrypoint>.exe` in
    /// a build for Windows.
    #[serde(default)]
    pub file: Option<String>,
    /// Multi-part archive: ordered release filenames whose byte-for-byte
    /// concatenation is the `.tar.gz`. Mutually exclusive with `file`; use when
    /// the archive exceeds the 2 GiB release-asset limit. The indexer pins each
    /// part independently.
    #[serde(default)]
    pub parts: Vec<String>,
    /// Rust target triple, e.g. `x86_64-unknown-linux-gnu`. Tier-1/2 only;
    /// the indexer rejects unknown triples.
    pub target: String,
    /// Every framework this build runs on, and only those: the daemon offers a
    /// framework, and moves a model to it without another install, only when
    /// the installed build lists it. A GPU build that also runs on the CPU
    /// lists both, `accel = ["cuda", "cpu"]`; one that does not lists its GPU
    /// framework alone. A single string is read as a one-element list. The
    /// daemon tells the binary at load time which one to use. Must be
    /// non-empty.
    #[serde(deserialize_with = "one_or_many")]
    pub accel: Vec<Accel>,
    /// CUDA major version this build targets. Required when `accel` contains
    /// `cuda`, forbidden otherwise.
    #[serde(default)]
    pub cuda_major: Option<u32>,
    /// Compute capability (e.g. `75`, `86`, `90`, `120`). Omit to match any
    /// compute capability — use for multi-architecture framework builds
    /// (e.g. a `PyTorch` wheel). An exact-SM asset is preferred over a
    /// wildcard when both match. Forbidden when `accel` lacks `cuda`.
    #[serde(default)]
    pub cuda_sm: Option<u32>,
    /// Whether this build links cuDNN. Allowed only when `accel` contains
    /// `cuda`. Default `false`.
    #[serde(default)]
    pub cudnn: bool,
    /// AMD architecture targets this build carries, in `--offload-arch`
    /// spelling. Required when `accel` contains `rocm`, forbidden otherwise.
    ///
    /// There is no wildcard, deliberately breaking symmetry with `cuda_sm`:
    /// PTX gives CUDA a JIT path that makes "any compute capability" a true
    /// claim, while HIP code objects are architecture-specific AMDGCN ISA with
    /// no equivalent. A wildcard would install a binary that fails at model
    /// load instead of falling back to CPU. Fat builds list every target they
    /// were compiled for.
    #[serde(default)]
    pub gfx: Vec<crate::arch::GfxSpec>,
    /// Minimum Vulkan API version this build requires. Allowed only when
    /// `accel` contains `vulkan`. There is no architecture field: SPIR-V is
    /// portable and driver-compiled.
    #[serde(default)]
    pub vulkan_api: Option<crate::arch::VulkanApi>,
}

/// Accept a bare value as well as a list of them: `accel = "cuda"` alongside
/// `accel = ["cuda", "rocm"]`, `cuda_sm = 90` alongside `cuda_sm = [86, 90]`.
///
/// Every manifest published so far uses the scalar form for `accel`, and
/// `backend.toml` is a pinned release asset the daemon re-reads on every scan,
/// so the scalar has to keep parsing indefinitely. A field written this way can
/// also *become* a list after the fact without a new generation, which is what
/// makes the one-value spelling safe to offer at all.
fn one_or_many<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany<T> {
        One(T),
        Many(Vec<T>),
    }
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::One(a) => vec![a],
        OneOrMany::Many(v) => v,
    })
}

impl SubprocessAsset {
    /// The release filenames composing this variant's archive: the single
    /// `file`, or the ordered `parts`. Exactly one source is populated once the
    /// manifest has passed [`Manifest::parse`].
    #[must_use]
    pub fn release_files(&self) -> Vec<&str> {
        match &self.file {
            Some(f) => vec![f.as_str()],
            None => self.parts.iter().map(String::as_str).collect(),
        }
    }

    /// Whether the archive is delivered as multiple concatenated parts.
    #[must_use]
    pub fn is_multipart(&self) -> bool {
        self.file.is_none()
    }

    /// Whether this build is for Windows. See [`is_windows_target`].
    #[must_use]
    pub fn is_windows(&self) -> bool {
        is_windows_target(&self.target)
    }

    /// The file `entrypoint` names in this build's archive. See
    /// [`entrypoint_file_name`].
    #[must_use]
    pub fn entrypoint_file_name<'a>(&self, entrypoint: &'a str) -> std::borrow::Cow<'a, str> {
        entrypoint_file_name(entrypoint, self.is_windows())
    }

    /// A short label for diagnostics (the `file`, else the first part).
    #[must_use]
    pub fn label(&self) -> String {
        self.file
            .clone()
            .or_else(|| self.parts.first().cloned())
            .unwrap_or_else(|| "<unnamed subprocess asset>".into())
    }
}

/// Whether the Rust target triple `target` is a Windows one, such as
/// `x86_64-pc-windows-msvc`: its OS, the third part, is `windows`.
#[must_use]
pub fn is_windows_target(target: &str) -> bool {
    target.split('-').nth(2) == Some("windows")
}

/// The file a backend's `entrypoint` names in a build for Windows, when
/// `windows`, or for any other platform.
///
/// A manifest names its entrypoint once, for every platform, and a Windows
/// executable is `<name>.exe`. So on Windows an entrypoint with no extension
/// names that `.exe`. One with an extension (`backend.wasm`, `backend.exe`)
/// names itself everywhere.
///
/// The daemon finds an installed backend's entrypoint by this, and the
/// indexer requires it in a Windows build's archive by this, so the two agree
/// on what a Windows build holds.
#[must_use]
pub fn entrypoint_file_name(entrypoint: &str, windows: bool) -> std::borrow::Cow<'_, str> {
    if windows && Path::new(entrypoint).extension().is_none() {
        std::borrow::Cow::Owned(format!("{entrypoint}.exe"))
    } else {
        std::borrow::Cow::Borrowed(entrypoint)
    }
}

/// Acceleration backend of a subprocess build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Accel {
    Cpu,
    Cuda,
    Metal,
    Rocm,
    Vulkan,
}

impl std::str::FromStr for Accel {
    type Err = String;

    /// The id an accelerator goes by on the wire and in a manifest, the same
    /// one [`Display`](fmt::Display) writes.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "cpu" => Ok(Self::Cpu),
            "cuda" => Ok(Self::Cuda),
            "metal" => Ok(Self::Metal),
            "rocm" => Ok(Self::Rocm),
            "vulkan" => Ok(Self::Vulkan),
            other => Err(format!("unknown accelerator `{other}`")),
        }
    }
}

impl fmt::Display for Accel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cpu => write!(f, "cpu"),
            Self::Cuda => write!(f, "cuda"),
            Self::Metal => write!(f, "metal"),
            Self::Rocm => write!(f, "rocm"),
            Self::Vulkan => write!(f, "vulkan"),
        }
    }
}

/// One `[[secrets]]` declaration — an encrypted credential the backend reads
/// as the product's secret request header (`x-<short name>-secret-<name>`).
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Secret {
    /// `snake_case` identifier the backend reads the value by. Unique within
    /// the table.
    pub name: String,
    /// Human-readable label shown in the settings UI. Falls back to `name`
    /// when absent.
    #[serde(default)]
    pub label: Option<String>,
    /// Help text shown beside the input in the settings UI.
    pub description: String,
    /// Whether a value must be set before the backend can load. Default
    /// `false`.
    #[serde(default)]
    pub required: bool,
}

/// One `[[options]]` declaration — non-secret configuration the backend reads
/// as the product's option request header (`x-<short name>-option-<name>`).
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Opt {
    /// `snake_case` identifier the backend reads the value by. Unique within
    /// the table.
    pub name: String,
    /// Human-readable label shown in the settings UI. Falls back to `name`
    /// when absent.
    #[serde(default)]
    pub label: Option<String>,
    /// Help text shown beside the input in the settings UI.
    pub description: String,
    /// Drives the input the UI renders. Default `string`.
    #[serde(default)]
    pub r#type: Option<OptionType>,
    /// Value used when the user sets none. Should match `type`.
    #[serde(default)]
    pub default: Option<OptionDefault>,
    /// The values this option accepts, when it accepts a closed set. Empty
    /// means any value of the declared `type`.
    ///
    /// Declaring them is what turns a free-text field into a dropdown, and
    /// what lets the daemon refuse a value the backend would not understand.
    /// An option whose allowed values were only ever written into its
    /// `description` accepted anything the user typed, and shipped it.
    #[serde(default)]
    pub choices: Vec<OptionDefault>,
    /// Lowest value a numeric option accepts, inclusive.
    ///
    /// A bound the daemon keeps, not a hint: a write outside it is refused.
    /// Only for `integer` and `float` — a range over strings is not a thing
    /// the manifest can mean, and the indexer refuses one.
    #[serde(default)]
    pub min: Option<f64>,
    /// Highest value a numeric option accepts, inclusive. See [`Opt::min`].
    #[serde(default)]
    pub max: Option<f64>,
    /// The increment a numeric option moves in.
    ///
    /// Declaring it alongside `min` and `max` is what turns the option into a
    /// slider, the way declaring `choices` turns one into a dropdown: a
    /// control that can only be dragged needs both ends and a grid to land on,
    /// and an option that has all three has nothing a text box would add.
    ///
    /// The grid is the control's, not the contract's. The daemon enforces the
    /// bounds and leaves the step to the client, because a value between two
    /// notches is still a value the backend asked to be able to receive —
    /// refusing it would make the option narrower than its own range says, and
    /// would turn every float that is not exactly representable into a bug
    /// report.
    #[serde(default)]
    pub step: Option<f64>,
    /// Whether a value must be set before the backend can load. Default
    /// `false`.
    #[serde(default)]
    pub required: bool,
}

impl Opt {
    /// The type this option's values are, `string` when it declares none.
    #[must_use]
    pub fn declared_type(&self) -> OptionType {
        self.r#type.unwrap_or(OptionType::String)
    }

    /// Whether `value`, in the string form the daemon stores and injects, is
    /// one this option accepts: of the declared type, within its bounds, and —
    /// when the option names a closed set — one of those.
    ///
    /// All three, because they fail differently and an option can be wrong
    /// in any of them. A value off a dropdown is one the backend never offered;
    /// a value of the wrong type is one it cannot read at all, and until this
    /// checked it, an `integer` option would store `banana` and inject it.
    #[must_use]
    pub fn accepts(&self, value: &str) -> bool {
        self.accepts_the_type(value) && self.is_in_range(value) && self.is_a_choice(value)
    }

    /// Why this option will not take `value`, for a user to read: not of the
    /// declared type, outside the declared bounds, or off the closed set of
    /// `choices`. The checks of [`accepts`](Self::accepts), with a sentence
    /// for whichever failed first.
    ///
    /// The three are told apart because they are different mistakes. A value
    /// of the wrong type is one the backend cannot read, one off the dropdown
    /// is one it never offered, and one outside a range is neither. Saying
    /// "accepts one of:" to someone who typed `warm` into a numeric field would
    /// list the numbers and leave them to infer why, and an option with no
    /// `choices` has no list to offer at all.
    ///
    /// A `step` is not checked. It is the grid a slider lands on, not a bound:
    /// a value between two notches is still inside the range the option
    /// declared it could take.
    ///
    /// Whether the value can be delivered at all is
    /// [`permits_shape`](Self::permits_shape)'s question, not this one's.
    ///
    /// # Errors
    /// The sentence naming the option and what it takes.
    pub fn permits_value(&self, value: &str) -> Result<(), String> {
        let name = &self.name;
        if !self.accepts_the_type(value) {
            let wanted = match self.declared_type() {
                OptionType::Integer => "an integer",
                OptionType::Float => "a number",
                OptionType::Bool => "`true` or `false`",
                OptionType::String => "text",
            };
            return Err(format!("option `{name}` takes {wanted}, not {value:?}"));
        }
        if !self.is_in_range(value) {
            let bound = match (self.min, self.max) {
                (Some(low), Some(high)) => format!("between {low} and {high}"),
                (Some(low), None) => format!("{low} or more"),
                (None, Some(high)) => format!("{high} or less"),
                // `is_in_range` refuses nothing when neither bound is declared.
                (None, None) => String::new(),
            };
            return Err(format!(
                "option `{name}` takes a value {bound}, not {value:?}"
            ));
        }
        if self.is_a_choice(value) {
            return Ok(());
        }
        let offered = self
            .choices
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        Err(format!("option `{name}` accepts one of: {offered}"))
    }

    /// Whether `value` lies within the declared bounds, inclusive.
    ///
    /// An option declaring neither bound accepts every value of its type, so
    /// this is a whole answer on its own. A value that is not a number is one
    /// [`accepts_the_type`](Self::accepts_the_type) has already refused for
    /// every type that can carry a bound, so it is not refused twice here.
    #[must_use]
    pub fn is_in_range(&self, value: &str) -> bool {
        if self.min.is_none() && self.max.is_none() {
            return true;
        }
        let Ok(x) = value.trim().parse::<f64>() else {
            return true;
        };
        self.min.is_none_or(|low| x >= low) && self.max.is_none_or(|high| x <= high)
    }

    /// Whether a client should render this option as a slider: a numeric
    /// option bounded at both ends and moving in a declared increment.
    ///
    /// The same shape-implies-control rule as `choices`, which renders a
    /// dropdown. An option missing any of the three has something left to type
    /// and gets a field instead.
    #[must_use]
    pub fn is_slider(&self) -> bool {
        matches!(
            self.declared_type(),
            OptionType::Integer | OptionType::Float
        ) && self.min.is_some()
            && self.max.is_some()
            && self.step.is_some()
    }

    /// Whether `value` parses as the declared type. See
    /// [`OptionType::accepts`].
    #[must_use]
    pub fn accepts_the_type(&self, value: &str) -> bool {
        self.declared_type().accepts(value)
    }

    /// Whether `value` is one of the closed set, or the option names none.
    ///
    /// An option declaring no choices accepts every value of its type, so this
    /// is a whole answer on its own and not a precondition for one.
    #[must_use]
    pub fn is_a_choice(&self, value: &str) -> bool {
        self.choices.is_empty() || self.choices.iter().any(|c| c.to_string() == value)
    }

    /// Whether a value's *shape* is one the declared type can be delivered in —
    /// the check [`accepts`](Self::accepts) does not do, because a `string`
    /// option with no `choices` accepts any text at all.
    ///
    /// Two failures, both about delivery rather than meaning. An option value
    /// becomes a request header, and a header value can hold neither a
    /// control character nor an unbounded number of bytes. A value
    /// that fails either one is worse stored than refused: the write reports
    /// success, and then every request the backend makes dies inside the
    /// transport, naming nothing the user set.
    ///
    /// Every option type declared so far holds a single line, so any control
    /// character is refused. A type that can carry a line break would relax
    /// this for itself rather than for everything.
    ///
    /// # Errors
    /// The user-facing sentence naming what is wrong with `value`.
    pub fn permits_shape(&self, value: &str) -> Result<(), String> {
        let count = value.chars().count();
        if count > MAX_OPTION_CHARS {
            return Err(format!(
                "This value is {count} characters; the most that can be sent to a backend is \
                 {MAX_OPTION_CHARS}."
            ));
        }
        // `char::is_control` rather than a byte test: it also covers the C1
        // range (U+0080–U+009F), whose UTF-8 bytes are both above 0x7F and so
        // pass the header crate's own validity check.
        if let Some(bad) = value.chars().find(|c| c.is_control()) {
            return Err(format!(
                "This value contains {}. This setting holds a single line.",
                named(bad)
            ));
        }
        Ok(())
    }
}

/// Longest option value the daemon will store, in characters.
///
/// The ceiling is the request header the value is injected as. 4000 characters
/// is at most 16 000 bytes of UTF-8, which clears the smallest header limit a
/// backend is likely to have — Python's `http.server` allows 65 536, hyper's
/// default read buffer is 408 KiB — with room for a future type that escapes
/// its value, and is several times longer than any option anyone writes by
/// hand.
pub const MAX_OPTION_CHARS: usize = 4000;

/// A control character named the way a user would recognize it, for a message
/// that has to explain why text they cannot see was refused.
fn named(c: char) -> &'static str {
    match c {
        '\n' => "a line break",
        '\r' => "a carriage return",
        '\t' => "a tab",
        _ => "a control character",
    }
}

/// The input type of an option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum OptionType {
    String,
    Integer,
    Float,
    Bool,
}

impl OptionType {
    /// The canonical lowercase string form (e.g. for JSON responses).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Integer => "integer",
            Self::Float => "float",
            Self::Bool => "bool",
        }
    }

    /// Whether `value`, in the string form the daemon stores and injects, is
    /// one of this type.
    ///
    /// The daemon keeps every option as text — that is what an option request
    /// header is — so a declared type is a claim about what that text will
    /// parse back to, and this is where the claim is kept. A backend that
    /// declared `integer` and was handed `banana` would have to decide for
    /// itself what to do with it, at the point where the only way left to
    /// report the problem is to fail a request.
    ///
    /// `string` accepts anything, which is what makes it the default: an
    /// option that declares no type is free text and always was.
    ///
    /// Not-a-number and the infinities are refused rather than accepted as
    /// floats. They parse, and nothing downstream wants them: they are the
    /// values that turn an arithmetic bug into a silent one.
    #[must_use]
    pub fn accepts(self, value: &str) -> bool {
        let value = value.trim();
        match self {
            Self::String => true,
            Self::Integer => value.parse::<i64>().is_ok(),
            Self::Float => value.parse::<f64>().is_ok_and(f64::is_finite),
            Self::Bool => matches!(value, "true" | "false"),
        }
    }
}

impl fmt::Display for OptionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An option's default value; matches the option's declared `type`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum OptionDefault {
    String(String),
    // Before `Float` and after `String`: an untagged enum binds to the first
    // variant that accepts the value, and every TOML integer would otherwise
    // arrive as a float that prints its own decimal point back at the user.
    Integer(i64),
    Float(f64),
    Bool(bool),
}

impl fmt::Display for OptionDefault {
    /// The string form injected via the option request headers and shown in
    /// the settings catalog: strings pass through unquoted; integers and bools
    /// use their plain display form.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::String(s) => write!(f, "{s}"),
            Self::Integer(i) => write!(f, "{i}"),
            // `{:?}`, not `{}`: both give the shortest form that reads back
            // as the same double, but only this one keeps the decimal point,
            // so a whole-numbered float stays visibly a float. A dropdown
            // offering 0.9 and 1.1 must not show `1` between them.
            Self::Float(x) => write!(f, "{x:?}"),
            Self::Bool(b) => write!(f, "{b}"),
        }
    }
}

/// One `[[models]]` entry. Each model is identified on the wire by
/// `(name, source)`, where `source` is `[backend].source`.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "ModelEntry"))]
pub struct ModelEntry<M> {
    /// Wire model name.
    pub name: String,
    /// Whether the model accepts more than one language. Default `true`.
    /// When `false`, `supported_languages` must be exactly
    /// `[primary_language]`.
    #[serde(default = "default_true")]
    pub multilingual: bool,
    /// Default language code (e.g. `en`); used when `language` is omitted.
    /// Must appear in `supported_languages`.
    pub primary_language: String,
    /// Language codes the model accepts; must include `primary_language`.
    pub supported_languages: Vec<String>,
    /// Devices the model can be loaded onto. The sentinel `none` (remote /
    /// online model with no local compute) must be the only entry when
    /// present. Non-empty.
    pub supported_devices: Vec<Device>,
    /// Conservative GPU memory estimate in bytes. Default `0`; use `0` for
    /// cloud models.
    #[serde(default)]
    pub estimated_vram_bytes: u64,
    /// Suggested minimum interval between streaming passes, in milliseconds.
    #[serde(default)]
    pub processing_interval_ms: Option<u64>,
    /// When `true`, the model is driven over the realtime WebSocket transport
    /// rather than batch requests. Requires `[capabilities] websocket = true`.
    /// Default `false`.
    #[serde(default)]
    pub realtime: bool,
    /// Files the model needs, each provisioned to its own `destination`
    /// before `POST /v1/load`. Cloud models declare none.
    #[serde(default)]
    pub files: Vec<FileSpec>,
    /// The files the model's prepare reads, each a `destination` from
    /// [`files`](Self::files). Empty — the default — means the model has no
    /// prepare.
    ///
    /// A prepare does the one-off part of a first load before the weights
    /// arrive. A backend that builds its GPU kernels on its first load can
    /// build them from the model's configuration alone, because kernels depend
    /// on shapes and never on weight values. The product downloads these files
    /// first, starts the backend and sends `POST /v1/prepare`, then downloads
    /// the rest while the backend works. Declaring the field is the backend's
    /// promise that it serves that route for this model, and that the prepare
    /// reads only these files.
    ///
    /// Named by destination rather than by entry because a destination is
    /// what the backend reads. Of the variants writing to one, exactly one is
    /// downloaded, and the prepare finds it at the same path whichever it is.
    ///
    /// Which generation introduces the field is the product's to say, in
    /// [`Product::CONTRACT_FIELDS`].
    #[serde(default)]
    pub prepare_files: Vec<String>,
    /// Compatibility shim; not part of model identity, which is
    /// `(name, source)`.
    ///
    /// `provider` used to be the third component of that key, and backends
    /// released against the earlier contract compare it against their own
    /// fixed value on `POST /v1/load` — answering `400 invalid_model` when it
    /// does not match. Dropping the field from the parser would make every
    /// such backend unloadable, so the value is kept solely to be echoed back
    /// on load; the daemon reads no meaning from it (`is_online` comes from
    /// `supported_devices`).
    ///
    /// It also has to stay in the generated schema: every published manifest
    /// declares the key, and a closed `ModelEntry` without it flags all of
    /// them as invalid in an editor bound to the schema.
    ///
    /// Delete the field once no supported backend validates the key.
    #[serde(default)]
    pub provider: Option<String>,
    /// The keys the product adds, read from the same table.
    #[serde(flatten)]
    pub product: M,
}

impl<M> ModelEntry<M> {
    /// Whether the model is served by a remote API with no local compute —
    /// encoded by the `none` sentinel in `supported_devices` (which validation
    /// requires to be the sole entry when present). This is the single source
    /// of the online/local distinction; the `provider` string is free-form and
    /// carries no such meaning.
    #[must_use]
    pub fn is_online(&self) -> bool {
        self.supported_devices.contains(&Device::None)
    }
}

/// A device a model can be loaded onto.
///
/// Only two local answers exist, because `registry::compat` has already chosen
/// exactly one asset by the time this matters and that asset names its own
/// runtimes: run on the CPU, or run on the accelerator the installed build
/// targets. Which accelerator that is — CUDA, `ROCm`, Metal, Vulkan — is a
/// property of the asset, reported by `Accel`, not a choice made here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Device {
    Cpu,
    Gpu,
    /// Sentinel for remote/online models with no local compute; must be the
    /// only entry when present.
    None,
}

impl fmt::Display for Device {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cpu => write!(f, "cpu"),
            Self::Gpu => write!(f, "gpu"),
            Self::None => write!(f, "none"),
        }
    }
}

impl std::str::FromStr for Device {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "cpu" => Ok(Self::Cpu),
            // `cuda` and `metal` are deprecated input spellings. They are
            // accepted because `backend.toml` is a pinned release asset and
            // published `index.json` files carry them, so a manifest written
            // before this vocabulary must keep loading. `Display` never emits
            // them, so nothing new can come to depend on them.
            "gpu" | "cuda" | "metal" => Ok(Self::Gpu),
            "none" => Ok(Self::None),
            _ => Err(format!("Unknown device: {s}")),
        }
    }
}

/// Routed through `FromStr` so the deprecated spellings are accepted wherever
/// a device is deserialized — TOML manifests and JSON index entries alike.
impl<'de> Deserialize<'de> for Device {
    fn deserialize<D>(d: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let text = String::deserialize(d)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// One `[[models.files]]` entry: a single file to download and where to put it.
///
/// Source-agnostic — a file is just a URL, fetched the same way regardless of
/// host. Hugging Face is reached by writing its plain resolve URL, with no
/// special treatment.
///
/// An entry may also carry a **host selector** — `accel`, `cuda_major`,
/// `cuda_sm`, `gfx`, `vulkan_api` — written in the same vocabulary
/// [`SubprocessAsset`] uses for a build. Entries sharing a
/// `destination` are then variants of one file: the daemon scores each against
/// the host exactly as it scores build variants, downloads the best match, and
/// leaves the rest alone. That is what lets a model publish per-architecture
/// weights, or a kernel cache compiled for one GPU, without a separate build of
/// the backend to carry them.
///
/// An entry with no selector matches every host, which is what an entry
/// declaring only `url` and `destination` is. That is what lets the selector
/// sit in v1 rather than needing a generation to gate it: it changes nothing
/// about a manifest that does not use it.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FileSpec {
    /// Full download URL for this file, e.g.
    /// `https://huggingface.co/example/model/resolve/main/config.json`.
    pub url: String,
    /// Relative file path (including filename) under the backend directory to
    /// write the download to, e.g. `models/model/config.json`.
    /// Validated as a safe relative path so it cannot escape the backend dir.
    ///
    /// Also the variant key: every entry writing to one `destination` is a
    /// candidate for it, and exactly one of them is downloaded. The backend
    /// therefore reads a fixed path and never learns which variant it got.
    pub destination: String,
    /// Expected SHA-256 of the file, hex-encoded, for integrity verification.
    #[serde(default)]
    pub sha256: Option<String>,
    /// Acceleration families this variant is for. Empty — the default — is an
    /// unconditional file that matches every host.
    ///
    /// Every field of a file's selector is optional, which is the one place
    /// this vocabulary is looser than an asset's. An asset has to *run* on the
    /// host, so `[[assets.subprocess]]` requires `cuda_major` alongside `cuda`
    /// and `gfx` alongside `rocm`; a file is data whose meaning belongs to the
    /// backend, so `accel = "cuda"` on its own is a legitimate "for any CUDA
    /// host". Naming a narrower variant as well is how an author gets both: a
    /// variant that matches the host's compute capability exactly outranks one
    /// that only matches its family.
    #[serde(default, deserialize_with = "one_or_many")]
    pub accel: Vec<Accel>,
    /// Highest CUDA major version this variant needs — it matches a host whose
    /// installed CUDA runtime is at least this. Allowed only with `cuda` in
    /// `accel`; omit to match any CUDA runtime.
    #[serde(default)]
    pub cuda_major: Option<u32>,
    /// Compute capabilities this variant covers (e.g. `90`, or `[86, 90]`).
    /// Allowed only with `cuda` in `accel`; empty matches any. A variant that
    /// names the host's capability is preferred over one that does not.
    ///
    /// A list where an asset's `cuda_sm` is a single value, because the two are
    /// answering different questions. A build that omits it is a fat binary
    /// with PTX behind it, so "any capability" is a true claim and enumerating
    /// is rarely useful. A file has no JIT to fall back on — kernels compiled
    /// for `sm_90` are inert on `sm_86` — but one file may still carry entries
    /// for several devices, which is exactly what a pre-warmed kernel cache is.
    /// Saying so once beats declaring the same URL and hash under each.
    #[serde(default, deserialize_with = "one_or_many")]
    pub cuda_sm: Vec<u32>,
    /// AMD architecture targets this variant is built for, in `--offload-arch`
    /// spelling. Allowed only with `rocm` in `accel`; omit to match any AMD
    /// host.
    #[serde(default)]
    pub gfx: Vec<crate::arch::GfxSpec>,
    /// Minimum Vulkan API version a host needs to use this variant. Allowed
    /// only with `vulkan` in `accel`.
    #[serde(default)]
    pub vulkan_api: Option<crate::arch::VulkanApi>,
    /// Whether the model can load without this file. Default `false`.
    ///
    /// A destination none of whose variants match the host is a hole, and the
    /// two kinds of hole want opposite handling. Weights are load-bearing: the
    /// load fails, naming what the host offered and what the variants wanted,
    /// which beats a backend erroring on a file it was never given. A
    /// pre-warmed kernel cache is not: the backend compiles its own when the
    /// file is absent, so an unlisted GPU should still load, just slower.
    /// `optional = true` is that second case.
    ///
    /// It describes the destination rather than the entry, so the variants of
    /// one destination must agree on it.
    #[serde(default)]
    pub optional: bool,
}

impl FileSpec {
    /// Whether this entry names any host requirement at all. An entry that
    /// does not is the v1 shape: it matches every host, and is the fallback
    /// when it shares a destination with variants that do.
    #[must_use]
    pub fn is_conditional(&self) -> bool {
        !self.accel.is_empty()
    }
}

fn default_true() -> bool {
    true
}

/// Errors from reading/parsing a `backend.toml`.
#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    /// An I/O error reading the file.
    #[error("read {path}")]
    Io {
        /// Path that failed to read.
        path: String,
        /// Underlying I/O error.
        #[source]
        err: std::io::Error,
    },
    /// A parse error, annotated with the file path.
    #[error("parse {path}")]
    Parse {
        /// Path of the file that failed to parse.
        path: String,
        #[source]
        err: Box<ManifestError>,
    },
    /// A TOML parse error.
    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),
    /// The `entrypoint` field is not a safe relative path.
    #[error("backend.toml entrypoint {0:?} is not a safe relative path")]
    UnsafeEntrypoint(String),
    /// `[backend].id` is present but not a well-formed reverse-DNS id.
    #[error("`[backend].id` is not a valid reverse-DNS id: {0}")]
    InvalidId(String),
    /// `[backend].product` names a product other than the one parsing the
    /// manifest, or one it continues.
    #[error("this backend is built for {declared}, not {expected}")]
    OtherProduct {
        /// The product the manifest names.
        declared: String,
        /// The slug of the product parsing it.
        expected: &'static str,
    },
    /// A field was declared that the manifest's `contract` does not include.
    ///
    /// Both fixes are named because they are not equivalent: raising the
    /// contract is right for a manifest that means to use the field, but it
    /// also raises the release floor for every client. An author who wrote the
    /// field's default value by hand wants the other one.
    #[error(
        "`{field}` requires `contract = \"{since}\"`, but this manifest declares \
         `contract = \"{declared}\"` — raise the contract to use the field, or \
         remove the field to stay on `{declared}`"
    )]
    FieldRequiresContract {
        /// The field, spelled as in the manifest (e.g. `[[models]].role`).
        field: String,
        /// The generation that introduced it, as the manifest spells it.
        since: String,
        /// The generation the manifest declares, as the manifest spells it.
        declared: String,
    },
    /// A field the manifest's `contract` requires was not declared.
    #[error(
        "`contract = \"{declared}\"` requires `{field}`, which this manifest does not \
         declare — add it{}",
        or_drop_to(.previous.as_deref())
    )]
    FieldRequiredByContract {
        /// The field, spelled as in the manifest (e.g. `[backend].id`).
        field: String,
        /// The generation the manifest declares, as the manifest spells it.
        declared: String,
        /// The newest generation that does not require it. `None` when the
        /// product's first generation already does, so adding it is the only
        /// fix.
        previous: Option<String>,
    },
    /// A `[[models.files]]` `destination` is not a safe relative path.
    #[error("backend.toml file destination {0:?} is not a safe relative path")]
    UnsafeDestination(String),
    /// A `[[assets.subprocess]]` entry set neither or both of `file`/`parts`.
    #[error(
        "backend.toml subprocess asset for target {0:?} must set exactly one of \
         `file` or `parts`"
    )]
    AssetFileXorParts(String),
    /// A `[[assets.subprocess]]` entry declared an empty `accel` list.
    #[error("asset `{file}` declares an empty `accel` list")]
    AccelEmpty {
        /// The asset's label (its `file`, or its first `parts` entry).
        file: String,
    },
    /// A `[[assets.subprocess]]` entry declared `accel = "rocm"` with no `gfx`.
    #[error("asset `{file}` declares `accel = rocm` but no `gfx` targets")]
    RocmMissingGfx {
        /// The asset's label (its `file`, or its first `parts` entry).
        file: String,
    },
    /// A `[[assets.subprocess]]` entry declared `gfx` without `rocm` in `accel`.
    #[error("asset `{file}` declares `gfx` without `accel = rocm`")]
    GfxRequiresRocm {
        /// The asset's label (its `file`, or its first `parts` entry).
        file: String,
    },
    /// A `[[assets.subprocess]]` entry declared `vulkan_api` without `vulkan`
    /// in `accel`.
    #[error("asset `{file}` declares `vulkan_api` without `accel = vulkan`")]
    VulkanApiRequiresVulkan {
        /// The asset's label (its `file`, or its first `parts` entry).
        file: String,
    },
    /// A `[[assets.subprocess]]` entry declared `accel` containing `cuda` but
    /// no `cuda_major`.
    #[error("asset `{file}` declares `accel` containing `cuda` but no `cuda_major`")]
    CudaMissingMajor {
        /// The asset's label (its `file`, or its first `parts` entry).
        file: String,
    },
    /// A `[[assets.subprocess]]` entry declared `cuda_major`/`cuda_sm` without
    /// `cuda` in `accel`.
    #[error("asset `{file}` declares `cuda_major`/`cuda_sm` without `accel` containing `cuda`")]
    CudaForbiddenFields {
        /// The asset's label (its `file`, or its first `parts` entry).
        file: String,
    },
    /// A `[[assets.subprocess]]` entry declared `cudnn = true` without `cuda`
    /// in `accel`.
    #[error("asset `{file}` declares `cudnn = true` without `accel` containing `cuda`")]
    CudnnRequiresCuda {
        /// The asset's label (its `file`, or its first `parts` entry).
        file: String,
    },
    /// A `[[models.files]]` entry declared `cuda_major`/`cuda_sm` without
    /// `cuda` in `accel`.
    #[error(
        "model `{model}` file `{destination}` declares `cuda_major`/`cuda_sm` \
         without `accel` containing `cuda`"
    )]
    FileCudaForbiddenFields {
        /// The model declaring the file.
        model: String,
        /// The file's `destination`.
        destination: String,
    },
    /// A `[[models.files]]` entry declared `gfx` without `rocm` in `accel`.
    #[error("model `{model}` file `{destination}` declares `gfx` without `accel = rocm`")]
    FileGfxRequiresRocm {
        /// The model declaring the file.
        model: String,
        /// The file's `destination`.
        destination: String,
    },
    /// A `[[models.files]]` entry declared `vulkan_api` without `vulkan` in
    /// `accel`.
    #[error("model `{model}` file `{destination}` declares `vulkan_api` without `accel = vulkan`")]
    FileVulkanApiRequiresVulkan {
        /// The model declaring the file.
        model: String,
        /// The file's `destination`.
        destination: String,
    },
    /// Variants of one `destination` disagreed on `optional`.
    ///
    /// `optional` answers "may this destination end up empty?", which is a
    /// property of the destination and not of whichever variant happened to
    /// win. Two answers to one question would make the outcome depend on the
    /// host, so the manifest has to settle it.
    #[error("model `{model}` declares `{destination}` with variants that disagree on `optional`")]
    FileVariantsDisagreeOnOptional {
        /// The model declaring the file.
        model: String,
        /// The destination whose variants disagree.
        destination: String,
    },
    /// A `[[models]].prepare_files` entry is not one of the model's file
    /// destinations.
    #[error(
        "model `{model}` lists `{file}` in `prepare_files`, but none of its `files` \
         has that `destination`"
    )]
    PrepareFileNotListed {
        /// The model declaring it.
        model: String,
        /// The entry, as written.
        file: String,
    },
    /// A rule of the product's own, from [`Product::validate`].
    #[error(transparent)]
    Product(Box<dyn std::error::Error + Send + Sync>),
}

/// Whether any [`Product::CONTRACT_FIELDS`] rule can bite at `declared`. When
/// none can — which for a manifest declaring the latest generation with no
/// required fields is the common case — the raw document never has to be
/// parsed.
fn applies_to<P: Product>(declared: P::Contract) -> bool {
    P::CONTRACT_FIELDS.iter().any(|field| match field.rule {
        FieldRule::Added => field.since > declared,
        FieldRule::RequiredFrom => declared >= field.since,
    })
}

/// Whether the raw document declares a field, anywhere its table allows it.
///
/// Reads the raw document rather than the typed struct so an explicitly
/// written default still counts as declared, and an absent field is absent
/// rather than defaulted. A table that is an array (`[[models]]`) counts a
/// field declared if *any* entry declares it; a plain table (`[backend]`) is
/// checked once.
fn declares<C>(raw: &toml::Table, field: &ContractField<C>) -> bool {
    match raw.get(field.table) {
        Some(toml::Value::Array(entries)) if field.is_array_table() => entries
            .iter()
            .any(|entry| entry.as_table().is_some_and(|t| t.contains_key(field.key))),
        Some(toml::Value::Table(table)) if !field.is_array_table() => table.contains_key(field.key),
        _ => false,
    }
}

/// The first [`Product::CONTRACT_FIELDS`] rule the document breaks, in table
/// order, as the error it should be reported as. `None` when the manifest stays
/// within its contract.
fn contract_violation<P: Product>(
    raw: &toml::Table,
    declared: P::Contract,
) -> Option<ManifestError> {
    P::CONTRACT_FIELDS
        .iter()
        .find_map(|field| match field.rule {
            // A field from a later generation, spelled under an earlier one.
            FieldRule::Added if field.since > declared && declares(raw, field) => {
                Some(ManifestError::FieldRequiresContract {
                    field: field.path(),
                    since: field.since.to_string(),
                    declared: declared.to_string(),
                })
            }
            // A field this generation requires, left out.
            FieldRule::RequiredFrom if declared >= field.since && !declares(raw, field) => {
                Some(ManifestError::FieldRequiredByContract {
                    field: field.path(),
                    declared: declared.to_string(),
                    previous: field.since.previous().map(|c| c.to_string()),
                })
            }
            _ => None,
        })
}

/// The second half of [`ManifestError::FieldRequiredByContract`]'s message:
/// the generation that would let the field go, when there is one.
fn or_drop_to(previous: Option<&str>) -> String {
    previous.map_or_else(String::new, |previous| {
        format!(", or drop to `contract = \"{previous}\"` where it is optional")
    })
}

/// What a manifest names in `[backend].product`, read from the text on its own.
///
/// Separate from the typed parse so it can run first. A manifest written for
/// another product fails that parse in ways that say nothing about why: an
/// unknown contract, or a rule of a field this product does not have. And when
/// it does not fail, nothing else in it would refuse it. `None` when the field
/// is absent, or when the text does not get this far, so the typed parse
/// reports the error with its location.
fn declared_product(text: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Head {
        backend: HeadBackend,
    }
    #[derive(Deserialize)]
    struct HeadBackend {
        product: Option<String>,
    }
    toml::from_str::<Head>(text).ok()?.backend.product
}

impl<P: Product> Manifest<P> {
    /// Parse a `backend.toml` from its text.
    ///
    /// The entrypoint is joined onto the backend dir to spawn/load the
    /// backend; an absolute or traversing value would escape it. The guard
    /// lives in the single canonical parser so every consumer inherits it.
    ///
    /// # Errors
    /// Returns a [`ManifestError`] on TOML errors, a `[backend].product` that
    /// is not this product ([`OtherProduct`](ManifestError::OtherProduct)),
    /// an unsafe entrypoint or file destination, a `prepare_files` entry that
    /// is not one of its model's destinations, a malformed `[backend].id`,
    /// a malformed `[[assets.subprocess]]` entry, a field the declared
    /// [`contract`](Generation) does not include
    /// ([`FieldRequiresContract`](ManifestError::FieldRequiresContract)), or a
    /// rule of the product's own ([`Product::validate`]).
    pub fn parse(text: &str) -> Result<Self, ManifestError> {
        Self::parse_inner(text, ContractFields::Enforced)
    }

    /// Parse a manifest that is **already installed** on this machine.
    ///
    /// Identical to [`parse`](Self::parse) except that the contract-field rule
    /// does not apply. That rule's job is to stop a manifest getting in, and
    /// this one is already in: enforcing it at discovery would make a backend
    /// that installed cleanly under an earlier build disappear from the
    /// catalog — taking its downloaded models out of reach — over a manifest
    /// the user cannot edit and did not write.
    ///
    /// Only discovery of the installed backends directory uses this. Every
    /// path that admits a *new* manifest — registry install, custom repo,
    /// import-from-directory, and the indexer — goes through
    /// [`parse`](Self::parse).
    ///
    /// The product rule is not exempt. A backend built for another product
    /// cannot run here however it got onto disk, so it leaves the catalog.
    ///
    /// # Errors
    /// As [`parse`](Self::parse), less `FieldRequiresContract` and
    /// `FieldRequiredByContract`.
    pub fn parse_installed(text: &str) -> Result<Self, ManifestError> {
        Self::parse_inner(text, ContractFields::Ignored)
    }

    fn parse_inner(text: &str, fields: ContractFields) -> Result<Self, ManifestError> {
        if let Some(declared) = declared_product(text)
            && declared != P::SLUG
            && !P::FORMER_SLUGS.contains(&declared.as_str())
        {
            return Err(ManifestError::OtherProduct {
                declared,
                expected: P::SLUG,
            });
        }
        let mut m: Self = toml::from_str(text)?;
        // Every field defaults when absent, so the typed struct cannot tell
        // "declared the field" from "left it out". The raw document can, and
        // the rule is about what was written: an older manifest may not spell
        // a newer generation's field at all, not even with its default value,
        // because that generation's schema does not have it. Parsed from the text a second time rather
        // than converted from one `Table`, so the typed parse above keeps its
        // line/column spans in error messages — and only when some field could
        // actually be in breach, which for a manifest declaring the latest
        // generation is never.
        if fields == ContractFields::Enforced && applies_to::<P>(m.backend.contract) {
            let raw: toml::Table = toml::from_str(text)?;
            if let Some(violation) = contract_violation::<P>(&raw, m.backend.contract) {
                return Err(violation);
            }
        }
        if !crate::is_safe_relative_path(&m.backend.entrypoint) {
            return Err(ManifestError::UnsafeEntrypoint(m.backend.entrypoint));
        }
        // Validated in the canonical parser so the daemon (which joins it onto
        // the backends dir) and the indexer (which pins it against
        // registry.toml) inherit one definition.
        if let Some(id) = &m.backend.id
            && !crate::backend_id::is_valid(id)
        {
            return Err(ManifestError::InvalidId(id.clone()));
        }
        for model in &m.models {
            validate_files(model)?;
        }
        // A subprocess build variant names its archive with exactly one of
        // `file` (single) or `parts` (split across release assets, concatenated
        // in order). The guard lives in the canonical parser so the daemon and
        // the indexer agree on the contract.
        for a in &mut m.assets.subprocess {
            // Normalize an empty `file` to `None` so the XOR check and the
            // downstream `release_files()` / `is_multipart()` all agree that
            // `parts` is the source. Without this, `file = ""` plus valid `parts`
            // passed parse but `release_files()` then returned `[""]` and
            // `is_multipart()` was false (Tier 1 #25).
            if a.file.as_deref().is_some_and(str::is_empty) {
                a.file = None;
            }
            let has_file = a.file.is_some();
            let has_parts = !a.parts.is_empty() && a.parts.iter().all(|p| !p.is_empty());
            if has_file == has_parts {
                return Err(ManifestError::AssetFileXorParts(a.target.clone()));
            }
            if a.accel.is_empty() {
                return Err(ManifestError::AccelEmpty { file: a.label() });
            }
            let has = |k: Accel| a.accel.contains(&k);
            if has(Accel::Cuda) {
                // `cuda_sm` stays optional: omitted means the build matches any
                // compute capability (multi-architecture framework builds).
                if a.cuda_major.is_none() {
                    return Err(ManifestError::CudaMissingMajor { file: a.label() });
                }
            } else {
                if a.cuda_major.is_some() || a.cuda_sm.is_some() {
                    return Err(ManifestError::CudaForbiddenFields { file: a.label() });
                }
                if a.cudnn {
                    return Err(ManifestError::CudnnRequiresCuda { file: a.label() });
                }
            }
            if has(Accel::Rocm) {
                if a.gfx.is_empty() {
                    return Err(ManifestError::RocmMissingGfx { file: a.label() });
                }
            } else if !a.gfx.is_empty() {
                return Err(ManifestError::GfxRequiresRocm { file: a.label() });
            }
            if !has(Accel::Vulkan) && a.vulkan_api.is_some() {
                return Err(ManifestError::VulkanApiRequiresVulkan { file: a.label() });
            }
        }
        P::validate(&m)?;
        Ok(m)
    }

    /// Read and parse `<dir>/backend.toml`.
    ///
    /// # Errors
    /// Returns a [`ManifestError`] if the file is missing, unreadable, or
    /// fails [`Manifest::parse`].
    pub fn load(dir: &Path) -> Result<Self, ManifestError> {
        Self::load_with(dir, Self::parse)
    }

    /// [`load`](Self::load) for a backend already installed here — see
    /// [`parse_installed`](Self::parse_installed) for why the contract-field
    /// rule is not applied.
    ///
    /// # Errors
    /// As [`load`](Self::load), less `FieldRequiresContract`.
    pub fn load_installed(dir: &Path) -> Result<Self, ManifestError> {
        Self::load_with(dir, Self::parse_installed)
    }

    fn load_with(
        dir: &Path,
        parse: fn(&str) -> Result<Self, ManifestError>,
    ) -> Result<Self, ManifestError> {
        let path = dir.join("backend.toml");
        let text = std::fs::read_to_string(&path).map_err(|err| ManifestError::Io {
            path: path.display().to_string(),
            err,
        })?;
        parse(&text).map_err(|err| ManifestError::Parse {
            path: path.display().to_string(),
            err: Box::new(err),
        })
    }
}

/// Path safety and selector coherence for one model's `[[models.files]]`.
///
/// The cross-field rules mirror `[[assets.subprocess]]`, minus the two
/// requirements a data file has no basis for: a file may declare `cuda`
/// without a `cuda_major` and `rocm` without a `gfx`, because "any CUDA
/// host" and "any AMD host" are things a file can honestly mean and a
/// binary cannot. What is refused is the same in both places — a
/// discriminator naming a family the entry never declared, which is a typo
/// that would otherwise select nothing and say nothing.
///
/// Also that `prepare_files` names only the model's own destinations.
fn validate_files<M>(model: &ModelEntry<M>) -> Result<(), ManifestError> {
    let name = || model.name.clone();
    // Destination -> the `optional` its first variant declared.
    let mut optional_by_destination: std::collections::HashMap<&str, bool> =
        std::collections::HashMap::new();

    for file in &model.files {
        // Joined onto the backend dir before the daemon writes the
        // download; reject any value that would escape it. The guard lives
        // in the canonical parser so every consumer inherits it.
        if !crate::is_safe_relative_path(&file.destination) {
            return Err(ManifestError::UnsafeDestination(file.destination.clone()));
        }
        let destination = || file.destination.clone();
        let declares = |k: Accel| file.accel.contains(&k);
        if !declares(Accel::Cuda) && (file.cuda_major.is_some() || !file.cuda_sm.is_empty()) {
            return Err(ManifestError::FileCudaForbiddenFields {
                model: name(),
                destination: destination(),
            });
        }
        if !declares(Accel::Rocm) && !file.gfx.is_empty() {
            return Err(ManifestError::FileGfxRequiresRocm {
                model: name(),
                destination: destination(),
            });
        }
        if !declares(Accel::Vulkan) && file.vulkan_api.is_some() {
            return Err(ManifestError::FileVulkanApiRequiresVulkan {
                model: name(),
                destination: destination(),
            });
        }
        match optional_by_destination.insert(file.destination.as_str(), file.optional) {
            Some(first) if first != file.optional => {
                return Err(ManifestError::FileVariantsDisagreeOnOptional {
                    model: name(),
                    destination: destination(),
                });
            }
            _ => {}
        }
    }
    // The prepare runs while the rest of the files are still downloading, so
    // a file it names has to be one the daemon downloads ahead of it. A name
    // matching no destination is never downloaded at all, and the prepare
    // would look for a file that is not there.
    if let Some(file) = model
        .prepare_files
        .iter()
        .find(|file| !optional_by_destination.contains_key(file.as_str()))
    {
        return Err(ManifestError::PrepareFileNotListed {
            model: name(),
            file: file.clone(),
        });
    }
    Ok(())
}

/// Whether [`Manifest::parse_inner`] holds a manifest to the contract-field
/// rule. Installed manifests are exempt; everything admitting a new one is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContractFields {
    Enforced,
    Ignored,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Windows triple is told by its OS part, whatever its vendor or ABI.
    #[test]
    fn a_windows_target_is_told_by_its_os() {
        for windows in [
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
            "x86_64-pc-windows-gnu",
        ] {
            assert!(is_windows_target(windows), "{windows}");
        }
        for other in [
            "x86_64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "wasm32-wasip2",
            "windows",
        ] {
            assert!(!is_windows_target(other), "{other}");
        }
    }

    /// On Windows an entrypoint with no extension names its `.exe`; one with
    /// an extension names itself, and nothing changes anywhere else.
    #[test]
    fn an_entrypoint_names_its_exe_only_on_windows() {
        assert_eq!(entrypoint_file_name("backend", true), "backend.exe");
        assert_eq!(entrypoint_file_name("bin/backend", true), "bin/backend.exe");
        assert_eq!(entrypoint_file_name("backend.exe", true), "backend.exe");
        assert_eq!(entrypoint_file_name("backend.wasm", true), "backend.wasm");
        assert_eq!(entrypoint_file_name("backend", false), "backend");
        assert_eq!(entrypoint_file_name("backend.wasm", false), "backend.wasm");
    }
    use crate::test_product::{Contract, Role as ModelRole, TestProduct};

    type Manifest = super::Manifest<TestProduct>;
    const CONTRACT_FIELDS: &[ContractField<Contract>] = TestProduct::CONTRACT_FIELDS;

    /// A minimal manifest with no `[backend].id`, for tests that only care
    /// about behavior around the field.
    const VALID: &str = r#"
        [backend]
        source = "github.com/x/y"
        name = "Y"
        version = "1.0.0"
        kind = "wasm"
        entrypoint = "y.wasm"
        contract = "v1"
        description = "Test backend."
        "#;

    #[test]
    fn parses_a_manifest_declaring_a_backend_id() {
        let t = VALID.replace(
            "[backend]",
            "[backend]\n    id = \"app.super-test.voxtral\"",
        );
        let m = Manifest::parse(&t).expect("a manifest with a valid id parses");
        assert_eq!(m.backend.id.as_deref(), Some("app.super-test.voxtral"));
    }

    #[test]
    fn a_manifest_without_an_id_still_parses() {
        let m = Manifest::parse(VALID).expect("id is optional on disk");
        assert!(m.backend.id.is_none());
    }

    #[test]
    fn rejects_a_malformed_backend_id() {
        let t = VALID.replace("[backend]", "[backend]\n    id = \"voxtral\"");
        let err = Manifest::parse(&t).unwrap_err();
        assert!(matches!(err, ManifestError::InvalidId(_)));
    }

    #[test]
    fn parses_wasm_manifest_with_secrets_and_options() {
        let m = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "wasm"
            entrypoint = "y.wasm"
            contract = "v1"
            description = "Test backend."

            [assets]
            wasm = "y.wasm"

            [[secrets]]
            name = "y_api_key"
            description = "Key."

            [[options]]
            name = "region"
            description = "Override."
            type = "string"
            default = "https://api.y.com"

            [[options]]
            name = "timeout"
            description = "Seconds."
            type = "integer"
            default = 30
            "#,
        )
        .unwrap();
        assert_eq!(m.backend.kind, Kind::Wasm);
        assert_eq!(m.backend.contract, Contract::V1);
        assert!(m.secrets[0].label.is_none());
        assert!(!m.secrets[0].required);
        assert_eq!(m.options[0].r#type, Some(OptionType::String));
        assert_eq!(
            m.options[0].default,
            Some(OptionDefault::String("https://api.y.com".into()))
        );
        assert_eq!(m.options[1].default, Some(OptionDefault::Integer(30)));
        assert_eq!(m.options[1].default.as_ref().unwrap().to_string(), "30");
    }

    /// `base_url` names the endpoint whose host is authorized for egress with
    /// the SSRF guard relaxed, so a value for it must come from the user. The
    /// format stays lenient about that — the parser keeps whatever the manifest
    /// wrote, and the consumers enforce the rule: the indexer refuses to publish
    /// such a release, and the daemon drops the value and loads the backend
    /// anyway (the indexer's `manifest::validate`, and
    /// `super_engine_daemon::backends::discover`).
    #[test]
    fn parse_keeps_a_base_url_default_for_consumers_to_judge() {
        let m = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "wasm"
            entrypoint = "y.wasm"
            contract = "v1"
            description = "Test backend."

            [[options]]
            name = "base_url"
            description = "Endpoint."
            type = "string"
            default = "https://api.y.com"
            "#,
        )
        .expect("parse stays lenient; policy lives in each consumer");
        assert_eq!(m.options[0].name, "base_url");
        assert_eq!(
            m.options[0].default,
            Some(OptionDefault::String("https://api.y.com".into()))
        );
    }

    #[test]
    fn rejects_secret_without_description() {
        let err = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "wasm"
            entrypoint = "y.wasm"
            contract = "v1"
            description = "Test backend."

            [[secrets]]
            name = "y_api_key"
            "#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("description"), "got: {err}");
    }

    #[test]
    fn rejects_backend_without_description() {
        let err = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "wasm"
            entrypoint = "y.wasm"
            contract = "v1"
            "#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("description"), "got: {err}");
    }

    #[test]
    fn rejects_unknown_kind_at_parse() {
        let err = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "container"
            entrypoint = "y.wasm"
            contract = "v1"
            description = "Test backend."
            "#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("unknown variant"), "got: {err}");
    }

    #[test]
    fn rejects_unsafe_entrypoint() {
        // "a/b" is a *valid* relative path ("bin/launcher" style) — only
        // absolute and traversing values are rejected.
        for bad in ["../escape", "/usr/bin/python3", ".."] {
            let text = format!(
                r#"
                [backend]
                source = "github.com/x/y"
                name = "Y"
                version = "1.0.0"
                kind = "subprocess"
                entrypoint = "{bad}"
                contract = "v1"
                description = "Test backend."
                "#
            );
            let err = Manifest::parse(&text).unwrap_err();
            assert!(
                matches!(err, ManifestError::UnsafeEntrypoint(_)),
                "entrypoint {bad:?} should be rejected, got {err}"
            );
        }
    }

    /// A manifest declaring `contract` and one `[[models]]` entry carrying
    /// `extra`, for the contract-field tests.
    fn manifest_with(contract: &str, extra: &str) -> String {
        format!(
            r#"
            [backend]
            id = "app.test.y"
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "wasm"
            entrypoint = "y.wasm"
            product = "super-test"
            contract = "{contract}"
            description = "Test backend."

            [[models]]
            name = "m1"
            primary_language = "en"
            supported_languages = ["en"]
            supported_devices = ["cpu"]
            {extra}
            "#
        )
    }

    /// `role` is a v2 field. A v1 manifest that spells it is refused with an
    /// error naming the field and both contracts — the author's fix is one
    /// line either way.
    #[test]
    fn a_v1_manifest_may_not_declare_a_v2_field() {
        let err = Manifest::parse(&manifest_with("v1", r#"role = "post_processor""#))
            .expect_err("role under v1 must be refused");
        assert_eq!(
            err.to_string(),
            "`[[models]].role` requires `contract = \"v2\"`, but this manifest declares \
             `contract = \"v1\"` — raise the contract to use the field, or remove the \
             field to stay on `v1`"
        );
        match err {
            ManifestError::FieldRequiresContract {
                field,
                since,
                declared,
            } => {
                assert_eq!(field, "[[models]].role");
                assert_eq!(since, Contract::V2.to_string());
                assert_eq!(declared, Contract::V1.to_string());
            }
            other => panic!("expected FieldRequiresContract, got {other}"),
        }
    }

    /// v2 requires `[backend].id`. A published backend has always needed one
    /// — the indexer refuses a release without it — so the new generation
    /// says it where an author can see it, rather than leaving it to a
    /// rejected release.
    #[test]
    fn a_v2_manifest_must_declare_a_backend_id() {
        let without_id = manifest_with("v2", "").replace("            id = \"app.test.y\"\n", "");
        let err = Manifest::parse(&without_id).expect_err("v2 requires an id");
        assert_eq!(
            err.to_string(),
            "`contract = \"v2\"` requires `[backend].id`, which this manifest does not \
             declare — add it, or drop to `contract = \"v1\"` where it is optional"
        );
        assert!(matches!(err, ManifestError::FieldRequiredByContract { .. }));
    }

    /// v1 keeps `id` optional: a backend installed before the field existed
    /// still loads, which is the only reason the field is an `Option` at all.
    #[test]
    fn a_v1_manifest_may_still_omit_the_backend_id() {
        let without_id = manifest_with("v1", "").replace("            id = \"app.test.y\"\n", "");
        let m = Manifest::parse(&without_id).expect("v1 does not require an id");
        assert_eq!(m.backend.id, None);
    }

    /// The manifest's text with `[backend].product` removed.
    fn without_product(text: &str) -> String {
        text.replace("            product = \"super-test\"\n", "")
    }

    /// The product's own slug is the one value that parses.
    #[test]
    fn a_manifest_naming_this_product_parses() {
        let m = Manifest::parse(&manifest_with("v2", "")).expect("own product parses");
        assert_eq!(m.backend.product.as_deref(), Some("super-test"));
    }

    /// Any other value is refused, and the error names both products. Not just
    /// the other product we know of: a typo is refused the same way.
    #[test]
    fn a_manifest_naming_any_other_product_is_refused() {
        for other in ["super-other", "super-tset", ""] {
            let text = manifest_with("v2", "")
                .replace(r#"product = "super-test""#, &format!("product = {other:?}"));
            match Manifest::parse(&text) {
                Err(ManifestError::OtherProduct { declared, expected }) => {
                    assert_eq!(declared, other);
                    assert_eq!(expected, "super-test");
                }
                other => panic!("expected OtherProduct, got {other:?}"),
            }
        }
        let err = Manifest::parse(&manifest_with("v2", "").replace("super-test", "super-other"))
            .expect_err("refused");
        assert_eq!(
            err.to_string(),
            "this backend is built for super-other, not super-test"
        );
    }

    /// A product it continues is this product's own: a manifest naming one
    /// parses, and keeps the slug it declared.
    #[test]
    fn a_manifest_naming_a_former_slug_is_read_as_this_products() {
        let text = manifest_with("v2", "").replace(
            r#"product = "super-test""#,
            r#"product = "super-test-before""#,
        );
        let m = Manifest::parse(&text).expect("a former slug parses");
        assert_eq!(m.backend.product.as_deref(), Some("super-test-before"));
        Manifest::parse_installed(&text).expect("and an installed one is discovered");
    }

    /// The product is checked before anything else, because another product's
    /// manifest fails the rest in ways that do not say why. Its contract may be
    /// one this product never had, and its fields may break rules of a field
    /// with the same name here.
    #[test]
    fn another_products_manifest_is_refused_as_that_before_its_contract_is_read() {
        let text = manifest_with("v9", "")
            .replace(r#"product = "super-test""#, r#"product = "super-other""#);
        assert!(matches!(
            Manifest::parse(&text),
            Err(ManifestError::OtherProduct { .. })
        ));
    }

    /// Unlike the contract-field rule, the product rule holds at discovery
    /// too: a backend built for another product cannot run here, however it
    /// got onto disk.
    #[test]
    fn an_installed_manifest_for_another_product_is_refused() {
        let text = manifest_with("v1", "").replace("super-test", "super-other");
        assert!(matches!(
            Manifest::parse_installed(&text),
            Err(ManifestError::OtherProduct { .. })
        ));
    }

    /// The test product's v2 requires the field, the way a product's newer
    /// generation does once its older ones were published without it.
    #[test]
    fn a_v2_manifest_must_declare_its_product() {
        let err = Manifest::parse(&without_product(&manifest_with("v2", "")))
            .expect_err("v2 requires a product");
        assert_eq!(
            err.to_string(),
            "`contract = \"v2\"` requires `[backend].product`, which this manifest does \
             not declare — add it, or drop to `contract = \"v1\"` where it is optional"
        );
    }

    /// v1 predates the field, so a manifest without it is still read as this
    /// product's: that is what every manifest published before it was.
    #[test]
    fn a_v1_manifest_may_omit_its_product() {
        let m = Manifest::parse(&without_product(&manifest_with("v1", "")))
            .expect("v1 does not require a product");
        assert_eq!(m.backend.product, None);
    }

    /// A product can require a field from its first generation, and then there
    /// is no older contract to drop to. The message offers only the fix that
    /// exists.
    #[test]
    fn a_field_required_from_the_first_generation_names_one_fix() {
        let err = ManifestError::FieldRequiredByContract {
            field: "[backend].product".into(),
            declared: "v1".into(),
            previous: None,
        };
        assert_eq!(
            err.to_string(),
            "`contract = \"v1\"` requires `[backend].product`, which this manifest does \
             not declare — add it"
        );
    }

    /// A value of the wrong type is not a product name to compare. It is left
    /// to the typed parse, which says where it is.
    #[test]
    fn a_product_that_is_not_a_string_is_a_located_parse_error() {
        let text = manifest_with("v2", "").replace(r#"product = "super-test""#, "product = 1");
        let err = Manifest::parse(&text).expect_err("not a string");
        let text = err.to_string();
        assert!(matches!(err, ManifestError::Toml(_)), "got {text}");
        assert!(
            text.contains("line"),
            "error should carry a location: {text}"
        );
    }

    /// The requirement is on *declaring* the field, and the value is still
    /// held to the id format — the two rules compose rather than shadow.
    #[test]
    fn a_v2_manifest_with_a_malformed_id_is_still_rejected_as_malformed() {
        let bad = manifest_with("v2", "").replace("app.test.y", "not-reverse-dns");
        assert!(matches!(
            Manifest::parse(&bad),
            Err(ManifestError::InvalidId(_))
        ));
    }

    /// A manifest already installed here is exempt. Enforcing the rule at
    /// discovery would delete a working backend from the catalog — models and
    /// all — because a build that installed it did not yet have the rule. The
    /// rule stops a manifest getting in; this one is in.
    #[test]
    fn an_installed_manifest_is_not_held_to_the_contract_field_rule() {
        let text = manifest_with("v1", r#"role = "post_processor""#);
        assert!(
            Manifest::parse(&text).is_err(),
            "the strict parser still refuses it"
        );
        let m = Manifest::parse_installed(&text).expect("an installed manifest still loads");
        assert!(
            m.models[0].product.role.is_post_processor(),
            "and keeps the role it was installed with"
        );
    }

    /// The exemption is only the contract-field rule. Everything else a
    /// manifest can get wrong is still refused, however it got onto disk.
    #[test]
    fn an_installed_manifest_is_still_held_to_every_other_rule() {
        let unsafe_entrypoint = manifest_with("v1", "").replace(
            r#"entrypoint = "y.wasm""#,
            r#"entrypoint = "../escape.wasm""#,
        );
        assert!(matches!(
            Manifest::parse_installed(&unsafe_entrypoint),
            Err(ManifestError::UnsafeEntrypoint(_))
        ));
    }

    /// The rule is about what was written, not what it means: spelling the
    /// default under v1 is still a v1 manifest using a v2 field, and the v1
    /// schema an editor validates against does not have it.
    #[test]
    fn spelling_the_default_role_under_v1_is_still_refused() {
        let err = Manifest::parse(&manifest_with("v1", r#"role = "transcription""#))
            .expect_err("an explicit default is still a declared field");
        assert!(matches!(err, ManifestError::FieldRequiresContract { .. }));
    }

    /// Only the fields a manifest actually spells count against its contract.
    #[test]
    fn a_v1_manifest_without_v2_fields_parses_and_defaults_the_role() {
        let m = Manifest::parse(&manifest_with("v1", "")).expect("plain v1 parses");
        assert_eq!(m.backend.contract, Contract::V1);
        assert_eq!(m.models[0].product.role, ModelRole::Transcription);
    }

    /// v2 is v1 plus the new fields: it accepts both a manifest that uses them
    /// and one that does not.
    #[test]
    fn a_v2_manifest_may_declare_role_or_omit_it() {
        let with = Manifest::parse(&manifest_with("v2", r#"role = "post_processor""#))
            .expect("role under v2 parses");
        assert!(with.models[0].product.role.is_post_processor());
        let without = Manifest::parse(&manifest_with("v2", "")).expect("plain v2 parses");
        assert_eq!(without.models[0].product.role, ModelRole::Transcription);
    }

    /// `force_preview_support` is a v2 field too, and it is refused under v1 by the same
    /// table row mechanism as `role` — this pins that the row exists.
    #[test]
    fn a_v1_manifest_may_not_declare_force_preview_support() {
        let err = Manifest::parse(&manifest_with("v1", "force_preview_support = false"))
            .expect_err("force_preview_support under v1 must be refused");
        match err {
            ManifestError::FieldRequiresContract { field, since, .. } => {
                assert_eq!(field, "[[models]].force_preview_support");
                assert_eq!(since, Contract::V2.to_string());
            }
            other => panic!("expected FieldRequiresContract, got {other}"),
        }
    }

    /// With the manifest silent, no model gets simulated previews — local or
    /// online. Every pass is work the final pass repeats, and for an online
    /// model a billed one, so the cost is the author's to turn on.
    #[test]
    fn preview_support_is_not_forced_unless_declared() {
        let local = Manifest::parse(&manifest_with("v2", "")).expect("parses");
        assert!(!local.models[0].product.force_preview_support);

        let online = Manifest::parse(&manifest_with("v2", "").replace(
            r#"supported_devices = ["cpu"]"#,
            r#"supported_devices = ["none"]"#,
        ))
        .expect("parses");
        assert!(online.models[0].is_online());
        assert!(!online.models[0].product.force_preview_support);
    }

    /// Declaring it is what turns it on, for any model.
    #[test]
    fn a_declared_force_preview_support_turns_previews_on() {
        let local =
            Manifest::parse(&manifest_with("v2", "force_preview_support = true")).expect("parses");
        assert!(local.models[0].product.force_preview_support);

        let online = Manifest::parse(
            &manifest_with("v2", "force_preview_support = true").replace(
                r#"supported_devices = ["cpu"]"#,
                r#"supported_devices = ["none"]"#,
            ),
        )
        .expect("parses");
        assert!(online.models[0].product.force_preview_support);
    }

    /// The closed enum is the gate: a generation this crate does not know is a
    /// parse error, which is what keeps a daemon from installing a backend it
    /// cannot drive. The error keeps its location, so an author sees where.
    #[test]
    fn an_unknown_contract_is_a_located_parse_error() {
        let err = Manifest::parse(&manifest_with("v3", "")).expect_err("v3 is unknown");
        let text = err.to_string();
        assert!(matches!(err, ManifestError::Toml(_)), "got {text}");
        assert!(
            text.contains("line"),
            "error should carry a location: {text}"
        );
    }

    /// Generation order is what `since > declared` relies on, and every
    /// generation names the release that introduced it.
    #[test]
    fn contracts_order_by_generation_and_each_names_its_floor() {
        assert!(Contract::V1 < Contract::V2);
        assert_eq!(Contract::LATEST, *Contract::ALL.last().unwrap());
        for pair in Contract::ALL.windows(2) {
            assert!(pair[0] < pair[1], "ALL must be oldest first");
        }
        for c in Contract::ALL {
            assert_eq!(c.to_string().parse::<Contract>(), Ok(*c));
            assert!(
                semver::Version::parse(c.min_client()).is_ok(),
                "{c}: min_client must be semver"
            );
        }
        // A newer generation never lowers the floor.
        for pair in Contract::ALL.windows(2) {
            let (a, b) = (
                semver::Version::parse(pair[0].min_client()).unwrap(),
                semver::Version::parse(pair[1].min_client()).unwrap(),
            );
            assert!(a <= b, "{}: floor must not go down", pair[1]);
        }
    }

    /// `previous` walks generations backwards, and the first has none.
    #[test]
    fn a_generation_knows_the_one_before_it() {
        assert_eq!(Contract::V1.previous(), None);
        assert_eq!(Contract::V2.previous(), Some(Contract::V1));
    }

    /// Every row in the field table points at a real table, so the audit can
    /// find it in a document.
    #[test]
    fn every_contract_field_is_spelled_the_way_a_manifest_spells_it() {
        for field in CONTRACT_FIELDS {
            assert!(
                field.since > Contract::V1,
                "v1 is the base; it introduces nothing"
            );
            assert!(
                field.schema_definition().is_some(),
                "{}: no schema definition mapped for its table",
                field.path()
            );
        }
        assert_eq!(CONTRACT_FIELDS[0].path(), "[[models]].role");
    }

    /// A `[[models]]` table may carry keys this crate does not read, and
    /// `provider` is the one published backends actually ship. The parser must
    /// keep ignoring it: a manifest is fetched from a backend's release at
    /// index time, so rejecting an unread key would drop every already-released
    /// backend out of the index rather than fail some local build.
    ///
    /// Concretely, this is the test that fails if `deny_unknown_fields` is ever
    /// added to `ModelEntry`.
    #[test]
    fn a_model_carrying_an_unread_provider_key_still_parses() {
        let m = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "subprocess"
            entrypoint = "y"
            contract = "v1"
            description = "Test backend."

            [[models]]
            name = "m1"
            provider = "local_whisper"
            primary_language = "en"
            supported_languages = ["en"]
            supported_devices = ["cpu"]
            "#,
        )
        .expect("a manifest declaring `provider` must still parse");
        assert_eq!(m.models.len(), 1);
        assert_eq!(m.models[0].name, "m1");
        assert_eq!(m.models[0].supported_devices, vec![Device::Cpu]);
    }

    #[test]
    fn file_spec_parses_inline_and_block_forms() {
        // The inline-table array and the `[[models.files]]` block form are the
        // same TOML structure; exercise both (on separate models — TOML forbids
        // mixing the two for one key).
        let m = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "subprocess"
            entrypoint = "y"
            contract = "v1"
            description = "Test backend."

            [[models]]
            name = "m1"
            primary_language = "en"
            supported_languages = ["en"]
            supported_devices = ["cpu"]
            files = [
                { url = "https://example.com/config.json", destination = "models/m1/config.json" },
            ]

            [[models]]
            name = "m2"
            primary_language = "en"
            supported_languages = ["en"]
            supported_devices = ["cpu"]

            [[models.files]]
            url = "https://huggingface.co/openai/whisper-tiny/resolve/main/model.safetensors"
            destination = "models/m2/model.safetensors"
            sha256 = "abc123"
            "#,
        )
        .unwrap();
        let inline = &m.models[0].files[0];
        assert_eq!(inline.url, "https://example.com/config.json");
        assert_eq!(inline.destination, "models/m1/config.json");
        assert!(inline.sha256.is_none());
        let block = &m.models[1].files[0];
        assert_eq!(block.destination, "models/m2/model.safetensors");
        assert_eq!(block.sha256.as_deref(), Some("abc123"));
    }

    #[test]
    fn rejects_unsafe_destination() {
        let manifest = |dest: &str| {
            format!(
                r#"
                [backend]
                source = "github.com/x/y"
                name = "Y"
                version = "1.0.0"
                kind = "subprocess"
                entrypoint = "y"
                contract = "v1"
                description = "Test backend."

                [[models]]
                name = "m"
                primary_language = "en"
                supported_languages = ["en"]
                supported_devices = ["cpu"]
                files = [{{ url = "https://example.com/x", destination = "{dest}" }}]
                "#
            )
        };
        for bad in ["../escape", "/abs/path", "a/../b", "models/"] {
            let err = Manifest::parse(&manifest(bad)).unwrap_err();
            assert!(
                matches!(err, ManifestError::UnsafeDestination(_)),
                "destination {bad:?} should be rejected, got {err}"
            );
        }
        // A nested relative path is accepted.
        Manifest::parse(&manifest("models/m/model.safetensors")).expect("safe nested path");
    }

    #[test]
    fn load_errors_carry_the_file_path() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        std::fs::write(dir.join("backend.toml"), "not [ valid toml").unwrap();
        let err = Manifest::load(dir).unwrap_err();
        let chain = format!(
            "{err}: {}",
            std::error::Error::source(&err)
                .map(ToString::to_string)
                .unwrap_or_default()
        );
        assert!(chain.contains("backend.toml"), "got: {chain}");
    }

    /// Untagged `OptionDefault` must bind TOML primitives by their actual type —
    /// these pins guard against serde/toml upgrades changing untagged behavior.
    #[test]
    fn option_default_binds_by_toml_type() {
        let m = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "wasm"
            entrypoint = "y.wasm"
            contract = "v1"
            description = "Test backend."

            [[options]]
            name = "a"
            description = "A."
            default = true

            [[options]]
            name = "b"
            description = "B."
            default = "30"
            "#,
        )
        .unwrap();
        assert_eq!(m.options[0].default, Some(OptionDefault::Bool(true)));
        assert_eq!(
            m.options[1].default,
            Some(OptionDefault::String("30".into()))
        );
    }

    /// A `choices` list parses by TOML type the way `default` does, and an
    /// option that declares none accepts anything — which is what keeps every
    /// manifest written before the field a valid one.
    #[test]
    fn choices_parse_and_gate_the_values_an_option_takes() {
        let m = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "wasm"
            entrypoint = "y.wasm"
            contract = "v1"
            description = "Test backend."

            [[options]]
            name = "styling"
            description = "The register."
            default = "formal"
            choices = ["casual", "formal"]

            [[options]]
            name = "beam"
            description = "Beam width."
            type = "integer"
            choices = [1, 4]

            [[options]]
            name = "base_url"
            description = "Anything goes."
            "#,
        )
        .unwrap();
        assert_eq!(
            m.options[0].choices,
            vec![
                OptionDefault::String("casual".into()),
                OptionDefault::String("formal".into())
            ]
        );
        assert!(m.options[0].accepts("casual"));
        assert!(!m.options[0].accepts("formalish"));

        // Integers are compared in the string form the daemon stores and
        // injects, so a numeric choice gates the same way a string one does.
        assert_eq!(
            m.options[1].choices,
            vec![OptionDefault::Integer(1), OptionDefault::Integer(4)]
        );
        assert!(m.options[1].accepts("4"));
        assert!(!m.options[1].accepts("3"));

        // No list, no gate: every option written before this field existed.
        assert!(m.options[2].choices.is_empty());
        assert!(m.options[2].accepts("https://gateway.example.com/v1"));
    }

    /// An option value becomes a request header, and a header
    /// holds neither a control character nor an unbounded number of bytes.
    /// Refusing the write is the only way the user learns: a stored value that
    /// cannot be delivered reports success and then fails every request the
    /// backend makes, naming nothing they set.
    #[test]
    fn a_value_a_header_cannot_carry_is_refused() {
        let opt = Opt {
            name: "base_url".into(),
            label: None,
            description: "Anything goes.".into(),
            r#type: None,
            default: None,
            choices: Vec::new(),
            min: None,
            max: None,
            step: None,
            required: false,
        };

        assert!(opt.permits_shape("https://gateway.example.com/v1").is_ok());
        assert!(opt.permits_shape("").is_ok());
        // Non-ASCII is fine: it is control characters, not width, that a header
        // refuses.
        assert!(opt.permits_shape("señor").is_ok());

        for bad in ["two\nlines", "carriage\rreturn", "a\tb", "nul\u{0}byte"] {
            assert!(
                opt.permits_shape(bad).is_err(),
                "{bad:?} should not be storable"
            );
        }
        // U+0085 NEXT LINE: a C1 control whose UTF-8 bytes are both above 0x7F,
        // so a byte-level "is this ASCII control" test would wave it through
        // and the header crate's own validity check does too.
        assert!(opt.permits_shape("next\u{85}line").is_err());

        let at_cap = "x".repeat(MAX_OPTION_CHARS);
        assert!(opt.permits_shape(&at_cap).is_ok(), "the cap is inclusive");
        assert!(opt.permits_shape(&format!("{at_cap}x")).is_err());
        // Counted in characters, not bytes, so the message matches what the
        // user typed rather than how it encodes.
        assert!(opt.permits_shape(&"é".repeat(MAX_OPTION_CHARS)).is_ok());
    }

    /// A TOML float binds to `Float` and not to the `String` or `Integer`
    /// ahead of it, and prints back as the number that was written rather than
    /// the binary fraction nearest to it.
    #[test]
    fn option_default_binds_a_toml_float() {
        let m = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "wasm"
            entrypoint = "y.wasm"
            contract = "v1"
            description = "Test backend."

            [[options]]
            name = "temperature"
            description = "How freely the model samples."
            type = "float"
            default = 0.9
            choices = [0.7, 0.8, 0.9]
            "#,
        )
        .unwrap();
        let opt = &m.options[0];
        assert_eq!(opt.r#type, Some(OptionType::Float));
        assert_eq!(opt.default, Some(OptionDefault::Float(0.9)));
        assert_eq!(opt.default.as_ref().unwrap().to_string(), "0.9");
        // A whole-numbered float keeps its point, so a ladder reads
        // 0.9, 1.0, 1.1 rather than 0.9, 1, 1.1.
        assert_eq!(OptionDefault::Float(1.0).to_string(), "1.0");
        assert_eq!(OptionDefault::Float(-0.5).to_string(), "-0.5");
        // And it still reads back as the same double.
        assert!(OptionType::Float.accepts(&OptionDefault::Float(1.0).to_string()));
        assert_eq!(
            opt.choices
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["0.7", "0.8", "0.9"]
        );
    }

    /// What each type takes, in the string form the daemon stores and injects.
    #[test]
    fn a_type_accepts_its_own_values() {
        assert!(OptionType::String.accepts("anything at all"));
        assert!(OptionType::Integer.accepts("30"));
        assert!(OptionType::Integer.accepts(" -4 "));
        assert!(!OptionType::Integer.accepts("2.5"));
        assert!(!OptionType::Integer.accepts("banana"));
        assert!(OptionType::Float.accepts("0.9"));
        assert!(OptionType::Float.accepts("1"));
        assert!(OptionType::Float.accepts("-1e3"));
        assert!(!OptionType::Float.accepts("warm"));
        assert!(OptionType::Bool.accepts("true"));
        assert!(!OptionType::Bool.accepts("True"));
        assert!(!OptionType::Bool.accepts("1"));
    }

    /// The infinities and not-a-number parse as doubles. They are refused
    /// anyway: nothing downstream wants them, and they are what turns an
    /// arithmetic bug into a silent one.
    #[test]
    fn a_float_refuses_the_values_that_are_not_finite() {
        for value in ["inf", "-inf", "infinity", "NaN", "nan"] {
            assert!(!OptionType::Float.accepts(value), "{value} was accepted");
        }
    }

    fn numeric(name: &str, r#type: OptionType) -> Opt {
        Opt {
            name: name.to_owned(),
            label: None,
            description: "an option".to_owned(),
            r#type: Some(r#type),
            default: None,
            choices: Vec::new(),
            min: None,
            max: None,
            step: None,
            required: false,
        }
    }

    /// A refusal names the type in words a user reads, not the manifest's type
    /// token.
    #[test]
    fn a_wrong_type_is_refused_in_words() {
        let refusal = |t, v| numeric("speed", t).permits_value(v).unwrap_err();
        assert_eq!(
            refusal(OptionType::Integer, "fast"),
            "option `speed` takes an integer, not \"fast\""
        );
        assert_eq!(
            refusal(OptionType::Float, "fast"),
            "option `speed` takes a number, not \"fast\""
        );
        assert_eq!(
            refusal(OptionType::Bool, "yes"),
            "option `speed` takes `true` or `false`, not \"yes\""
        );
    }

    /// A value out of range is told the range, however much of it is declared.
    #[test]
    fn a_value_out_of_range_is_told_the_range() {
        let mut o = numeric("speed", OptionType::Float);
        o.min = Some(0.5);
        o.max = Some(2.0);
        assert_eq!(
            o.permits_value("3").unwrap_err(),
            "option `speed` takes a value between 0.5 and 2, not \"3\""
        );
        assert_eq!(o.permits_value("1.5"), Ok(()));

        o.max = None;
        assert_eq!(
            o.permits_value("0.1").unwrap_err(),
            "option `speed` takes a value 0.5 or more, not \"0.1\""
        );
        o.min = None;
        o.max = Some(2.0);
        assert_eq!(
            o.permits_value("9").unwrap_err(),
            "option `speed` takes a value 2 or less, not \"9\""
        );
    }

    /// A value off a closed set is offered the set.
    #[test]
    fn a_value_off_the_list_is_offered_the_list() {
        let mut o = numeric("style", OptionType::String);
        o.choices = vec![
            OptionDefault::String("terse".to_owned()),
            OptionDefault::String("chatty".to_owned()),
        ];
        assert_eq!(
            o.permits_value("warm").unwrap_err(),
            "option `style` accepts one of: terse, chatty"
        );
        assert_eq!(o.permits_value("terse"), Ok(()));
    }

    /// A step is the grid a slider lands on, not a bound.
    #[test]
    fn a_value_between_steps_is_taken() {
        let mut o = numeric("speed", OptionType::Float);
        o.min = Some(0.0);
        o.max = Some(1.0);
        o.step = Some(0.25);
        assert_eq!(o.permits_value("0.3"), Ok(()));
    }

    /// Both halves of what an option accepts, and the reason they are separate:
    /// an `integer` with no `choices` still must not store `banana`.
    #[test]
    fn an_option_accepts_its_type_and_its_choices() {
        let m = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "wasm"
            entrypoint = "y.wasm"
            contract = "v1"
            description = "Test backend."

            [[options]]
            name = "retries"
            description = "How many times to try again."
            type = "integer"

            [[options]]
            name = "temperature"
            description = "How freely the model samples."
            type = "float"
            choices = [0.7, 0.9]

            [[options]]
            name = "base_url"
            description = "Where to send it."
            "#,
        )
        .unwrap();
        let (retries, temperature, base_url) = (&m.options[0], &m.options[1], &m.options[2]);

        assert!(retries.accepts("3"));
        assert!(
            !retries.accepts("banana"),
            "an open option still has a type"
        );
        assert!(retries.is_a_choice("banana"), "it names no closed set");

        assert!(temperature.accepts("0.9"));
        assert!(!temperature.accepts("0.85"), "off the list");
        assert!(
            temperature.accepts_the_type("0.85"),
            "but a float all the same"
        );
        assert!(!temperature.accepts("warm"));

        // No declared type is `string`, which is what makes it the default.
        assert_eq!(base_url.declared_type(), OptionType::String);
        assert!(base_url.accepts("anything at all"));
    }

    /// A bounded numeric option: the bounds are kept, the step is not, and
    /// all three together are what a client renders as a slider.
    #[test]
    fn a_bounded_option_keeps_its_bounds_and_not_its_step() {
        let m = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "wasm"
            entrypoint = "y.wasm"
            contract = "v1"
            description = "Test backend."

            [[options]]
            name = "temperature"
            description = "How freely the model samples."
            type = "float"
            min = 0.6
            max = 1.2
            step = 0.1

            [[options]]
            name = "retries"
            description = "How many times to try again."
            type = "integer"
            min = 0
            max = 10

            [[options]]
            name = "base_url"
            description = "Where to send it."
            "#,
        )
        .unwrap();
        let (temperature, retries, base_url) = (&m.options[0], &m.options[1], &m.options[2]);

        assert_eq!(temperature.min, Some(0.6));
        assert_eq!(temperature.max, Some(1.2));
        assert_eq!(temperature.step, Some(0.1));
        assert!(temperature.accepts("0.6"), "the low end is inclusive");
        assert!(temperature.accepts("1.2"), "and so is the high end");
        assert!(!temperature.accepts("0.5"));
        assert!(!temperature.accepts("1.3"));
        // The grid belongs to the control. A value between two notches is
        // still inside the range the option said it could take.
        assert!(
            temperature.accepts("0.85"),
            "`step` bounds the slider, not the contract"
        );

        // Both ends and a grid: a slider. Missing any of them: a field.
        assert!(temperature.is_slider());
        assert!(!retries.is_slider(), "no step, so nothing to slide along");
        assert!(!base_url.is_slider(), "a string has no range to slide over");

        // A bound on one side alone still bounds that side.
        assert!(retries.accepts("0"));
        assert!(!retries.accepts("11"));
        assert!(!retries.accepts("-1"));

        // No bounds declared is every value of the type, as it always was.
        assert!(base_url.is_in_range("anything at all"));
    }

    /// Unknown fields and tables are ignored — older daemons must tolerate
    /// manifests written for newer contract revisions.
    #[test]
    fn unknown_fields_and_tables_are_ignored() {
        let m = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "wasm"
            entrypoint = "y.wasm"
            contract = "v1"
            description = "Test backend."
            future_field = "ignored"

            [future_table]
            x = 1
            "#,
        )
        .unwrap();
        assert_eq!(m.backend.name, "Y");
    }

    /// A minimal manifest with one model carrying `body`.
    fn with_model(body: &str) -> String {
        format!(
            "{VALID}
            [[models]]
            name = \"m\"
            primary_language = \"en\"
            supported_languages = [\"en\", \"es\"]
            supported_devices = [\"cpu\"]
            {body}
            "
        )
    }

    /// Variants of one destination parse, keep manifest order, and may leave
    /// every discriminator off — the looseness a data file is allowed and a
    /// build is not.
    #[test]
    fn parses_per_architecture_file_variants() {
        let text = with_model(
            r#"
            files = [
                { url = "https://h/k-sm90.bin", destination = "c/k.bin", accel = "cuda",
                  cuda_sm = 90, optional = true },
                { url = "https://h/k-ada.bin", destination = "c/k.bin", accel = "cuda",
                  cuda_sm = [86, 89], optional = true },
                { url = "https://h/k-cuda.bin", destination = "c/k.bin", accel = "cuda",
                  optional = true },
                { url = "https://h/k-rocm.bin", destination = "c/k.bin", accel = ["rocm"],
                  gfx = ["gfx1100"], optional = true },
                { url = "https://h/w.bin", destination = "m/w.bin" },
            ]"#,
        );
        let m = Manifest::parse(&text).expect("a selector parses under v1");
        let files = &m.models[0].files;
        assert_eq!(files.len(), 5);
        // The bare number and the list are the same field, one spelling apart.
        assert_eq!(files[0].cuda_sm, vec![90]);
        assert_eq!(files[0].accel, vec![Accel::Cuda]);
        assert_eq!(files[1].cuda_sm, vec![86, 89]);
        // A CUDA variant naming no runtime major is "any CUDA host"; an asset
        // may not say that, a file may.
        assert_eq!(files[2].cuda_major, None);
        assert!(files[2].cuda_sm.is_empty());
        assert!(files[2].is_conditional());
        assert_eq!(files[3].gfx, vec![crate::arch::GfxSpec::new(11, 0, 0)]);
        // The unconditional entry is the plain shape and stays that way.
        assert!(!files[4].is_conditional());
        assert!(!files[4].optional);
    }

    /// A discriminator naming a family the entry never declared is a typo that
    /// would otherwise select nothing and say nothing, so it is refused — the
    /// same rule `[[assets.subprocess]]` gets.
    #[test]
    fn a_file_discriminator_requires_its_family() {
        let cases = [
            ("cuda_sm = 90", "cuda"),
            (r#"gfx = ["gfx1100"]"#, "gfx"),
            (r#"vulkan_api = "1.3""#, "vulkan"),
        ];
        for (field, expected) in cases {
            let text = with_model(&format!(
                r#"
            files = [
                {{ url = "https://h/x.bin", destination = "m/x.bin", accel = "cpu", {field} }},
            ]"#
            ));
            let message = Manifest::parse(&text)
                .expect_err("a discriminator without its family must not parse")
                .to_string();
            assert!(
                message.contains("m/x.bin") && message.contains(expected),
                "the refusal must name the destination and the missing family: {message}"
            );
        }
    }

    /// `optional` answers "may this destination end up empty?", which is a
    /// property of the destination. Two answers would make the outcome depend
    /// on which variant the host happened to pick.
    #[test]
    fn variants_of_one_destination_must_agree_on_optional() {
        let text = with_model(
            r#"
            files = [
                { url = "https://h/a.bin", destination = "c/k.bin", accel = "cuda",
                  optional = true },
                { url = "https://h/b.bin", destination = "c/k.bin", accel = "rocm" },
            ]"#,
        );
        let message = Manifest::parse(&text)
            .expect_err("variants may not disagree on `optional`")
            .to_string();
        assert!(
            message.contains("c/k.bin") && message.contains("optional"),
            "the refusal must name the destination: {message}"
        );
    }

    /// `prepare_files` names destinations, so a destination with several
    /// variants is listed once and covers whichever variant the host gets.
    #[test]
    fn prepare_files_name_the_models_destinations() {
        let text = with_model(
            r#"
            files = [
                { url = "https://h/config.json", destination = "m/config.json" },
                { url = "https://h/k-cuda.bin", destination = "c/k.bin", accel = "cuda",
                  optional = true },
                { url = "https://h/k-rocm.bin", destination = "c/k.bin", accel = "rocm",
                  optional = true },
                { url = "https://h/w.bin", destination = "m/w.bin" },
            ]
            prepare_files = ["m/config.json", "c/k.bin"]"#,
        );
        let m = Manifest::parse(&text).expect("prepare_files naming destinations parses");
        assert_eq!(m.models[0].prepare_files, ["m/config.json", "c/k.bin"]);
    }

    /// Absent is the default, and means the model has no prepare.
    #[test]
    fn prepare_files_default_to_none() {
        let text = with_model(r#"files = [{ url = "https://h/w.bin", destination = "m/w.bin" }]"#);
        let m = Manifest::parse(&text).expect("a model without prepare_files parses");
        assert!(m.models[0].prepare_files.is_empty());
    }

    /// A name matching no destination is a file the daemon never downloads,
    /// so a prepare reading it would find nothing there. Matching is exact:
    /// the backend reads the path as written, so a spelling that would only
    /// normalize to a destination is refused as well.
    #[test]
    fn a_prepare_file_must_be_one_of_the_models_destinations() {
        for listed in [
            "m/missing.json",
            "./m/config.json",
            "m/w.bin/",
            "https://h/config.json",
        ] {
            let text = with_model(&format!(
                r#"
            files = [
                {{ url = "https://h/config.json", destination = "m/config.json" }},
                {{ url = "https://h/w.bin", destination = "m/w.bin" }},
            ]
            prepare_files = ["m/config.json", "{listed}"]"#
            ));
            let err = Manifest::parse(&text).expect_err("an unlisted prepare file must not parse");
            assert!(
                matches!(
                    &err,
                    ManifestError::PrepareFileNotListed { model, file }
                        if model == "m" && file == listed
                ),
                "the refusal must name the model and the entry: {err}"
            );
        }
    }

    /// A destination of another model does not count. The daemon downloads
    /// only the files of the model it loads, so another model's file may never
    /// be on disk.
    #[test]
    fn a_prepare_file_from_another_model_is_refused() {
        let text = format!(
            r#"{VALID}
            [[models]]
            name = "a"
            primary_language = "en"
            supported_languages = ["en"]
            supported_devices = ["cpu"]
            files = [{{ url = "https://h/a.json", destination = "a/config.json" }}]

            [[models]]
            name = "b"
            primary_language = "en"
            supported_languages = ["en"]
            supported_devices = ["cpu"]
            files = [{{ url = "https://h/b.json", destination = "b/config.json" }}]
            prepare_files = ["a/config.json"]
            "#
        );
        let message = Manifest::parse(&text)
            .expect_err("another model's file must not parse")
            .to_string();
        assert!(
            message.contains("`b`") && message.contains("a/config.json"),
            "the refusal must name the model and the entry: {message}"
        );
    }

    #[test]
    fn cuda_sm_is_optional_wildcard() {
        let m = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "subprocess"
            entrypoint = "y"
            contract = "v1"
            description = "Test backend."

            [[assets.subprocess]]
            file = "y-cuda13.tar.gz"
            target = "x86_64-unknown-linux-gnu"
            accel = "cuda"
            cuda_major = 13
            "#,
        )
        .unwrap();
        let a = &m.assets.subprocess[0];
        assert_eq!(a.accel, vec![Accel::Cuda]);
        assert_eq!(a.cuda_major, Some(13));
        assert_eq!(a.cuda_sm, None);
        assert!(!a.cudnn);
    }

    #[test]
    fn parses_multipart_subprocess_asset() {
        let m = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "subprocess"
            entrypoint = "y"
            contract = "v1"
            description = "Test backend."

            [[assets.subprocess]]
            parts = ["y-cuda13.tar.gz.part00", "y-cuda13.tar.gz.part01"]
            target = "x86_64-unknown-linux-gnu"
            accel = "cuda"
            cuda_major = 13
            "#,
        )
        .unwrap();
        let a = &m.assets.subprocess[0];
        assert!(a.is_multipart());
        assert_eq!(a.file, None);
        assert_eq!(
            a.release_files(),
            vec!["y-cuda13.tar.gz.part00", "y-cuda13.tar.gz.part01"]
        );
    }

    #[test]
    fn empty_file_string_normalizes_to_parts() {
        // Regression (Tier 1 #25): `file = ""` plus valid `parts` used to pass
        // parse but leave `file = Some("")`, so `release_files()` returned `[""]`
        // and `is_multipart()` was false. Parse must normalize empty -> None.
        let m = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "subprocess"
            entrypoint = "y"
            contract = "v1"
            description = "Test backend."

            [[assets.subprocess]]
            file = ""
            parts = ["y.tar.gz.part00", "y.tar.gz.part01"]
            target = "x86_64-unknown-linux-gnu"
            accel = "cpu"
            "#,
        )
        .unwrap();
        let a = &m.assets.subprocess[0];
        assert_eq!(a.file, None);
        assert!(a.is_multipart());
        assert_eq!(
            a.release_files(),
            vec!["y.tar.gz.part00", "y.tar.gz.part01"]
        );
    }

    #[test]
    fn rejects_subprocess_asset_with_both_file_and_parts() {
        let err = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "subprocess"
            entrypoint = "y"
            contract = "v1"
            description = "Test backend."

            [[assets.subprocess]]
            file = "y.tar.gz"
            parts = ["y.tar.gz.part00"]
            target = "x86_64-unknown-linux-gnu"
            accel = "cpu"
            "#,
        )
        .unwrap_err();
        assert!(matches!(err, ManifestError::AssetFileXorParts(_)));
    }

    #[test]
    fn rejects_subprocess_asset_with_neither_file_nor_parts() {
        let err = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "subprocess"
            entrypoint = "y"
            contract = "v1"
            description = "Test backend."

            [[assets.subprocess]]
            target = "x86_64-unknown-linux-gnu"
            accel = "cpu"
            "#,
        )
        .unwrap_err();
        assert!(matches!(err, ManifestError::AssetFileXorParts(_)));
    }

    #[test]
    fn device_from_str_round_trips_canonical_forms() {
        for device in [Device::Cpu, Device::Gpu, Device::None] {
            let s = device.to_string();
            let parsed: Device = s.parse().unwrap();
            assert_eq!(device, parsed, "round-trip failed for {s}");
        }
    }

    /// `cuda` and `metal` are the spelling every shipped manifest and published
    /// index uses. They are accepted as input and mapped onto the one device that
    /// means "an accelerator"; nothing ever writes them back.
    #[test]
    fn deprecated_device_spellings_parse_as_gpu() {
        assert_eq!("cuda".parse(), Ok(Device::Gpu));
        assert_eq!("metal".parse(), Ok(Device::Gpu));
        assert_eq!("gpu".parse(), Ok(Device::Gpu));
        assert_eq!("cpu".parse(), Ok(Device::Cpu));
        assert_eq!("none".parse(), Ok(Device::None));
        assert!(
            "rocm".parse::<Device>().is_err(),
            "rocm is an accel, not a device"
        );
        assert!("nonsense".parse::<Device>().is_err());
    }

    #[test]
    fn device_never_emits_a_deprecated_spelling() {
        for device in [Device::Cpu, Device::Gpu, Device::None] {
            let text = device.to_string();
            assert!(
                !matches!(text.as_str(), "cuda" | "metal"),
                "Display emitted a deprecated spelling: {text}"
            );
            assert_eq!(text.parse(), Ok(device), "round trip for {text}");
        }
        assert_eq!(Device::Gpu.to_string(), "gpu");
    }

    #[test]
    fn a_manifest_declaring_cuda_yields_gpu() {
        let m = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "subprocess"
            contract = "v1"
            entrypoint = "y"
            license = "Apache-2.0"
            description = "Test backend."

            [[assets.subprocess]]
            file = "y.tar.gz"
            target = "x86_64-unknown-linux-gnu"
            accel = "cuda"
            cuda_major = 12

            [[models]]
            name = "m"
            supported_devices = ["cpu", "cuda"]
            primary_language = "en"
            supported_languages = ["en"]
        "#,
        )
        .expect("shipped manifests must keep parsing");
        assert_eq!(
            m.models[0].supported_devices,
            vec![Device::Cpu, Device::Gpu]
        );
    }

    #[test]
    fn device_from_str_rejects_non_canonical_strings() {
        // `rocm` is an `Accel` build axis, never a model `Device`; non-snake_case
        // and unknown strings must error so callers don't accept stale forms.
        for bad in ["rocm", "Cpu", "CUDA", "metal_gpu", ""] {
            assert!(
                bad.parse::<Device>().is_err(),
                "{bad:?} should fail to parse as a Device"
            );
        }
    }

    /// Build a minimal valid manifest around one `[[assets.subprocess]]` body, so
    /// asset-level validation tests carry only the lines under test.
    fn manifest_with_asset(asset_body: &str) -> Result<Manifest, ManifestError> {
        Manifest::parse(&format!(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "subprocess"
            contract = "v1"
            entrypoint = "y"
            license = "Apache-2.0"
            description = "Test backend."

            [[assets.subprocess]]
            {asset_body}

            [[models]]
            name = "m"
            supported_devices = ["cpu"]
            primary_language = "en"
            supported_languages = ["en"]
        "#
        ))
    }

    /// A scalar `accel` is the spelling every shipped manifest uses, and
    /// `backend.toml` is a pinned release asset — rejecting it would break
    /// already-installed backends on users' machines.
    #[test]
    fn a_scalar_accel_parses_as_a_one_element_list() {
        let m = Manifest::parse(
            r#"
            [backend]
            source = "github.com/x/y"
            name = "Y"
            version = "1.0.0"
            kind = "subprocess"
            contract = "v1"
            entrypoint = "y"
            license = "Apache-2.0"
            description = "Test backend."

            [[assets.subprocess]]
            file = "y.tar.gz"
            target = "x86_64-unknown-linux-gnu"
            accel = "cuda"
            cuda_major = 12

            [[models]]
            name = "m"
            supported_devices = ["cpu"]
            primary_language = "en"
            supported_languages = ["en"]
        "#,
        )
        .expect("a scalar accel must parse");
        assert_eq!(m.assets.subprocess[0].accel, vec![Accel::Cuda]);
    }

    #[test]
    fn a_list_accel_parses() {
        let m = manifest_with_asset(
            r#"
            file = "y.tar.gz"
            target = "x86_64-unknown-linux-gnu"
            accel = ["cuda", "rocm"]
            cuda_major = 12
            gfx = ["gfx1030"]
        "#,
        )
        .expect("a dual-runtime asset must parse");
        assert_eq!(m.assets.subprocess[0].accel, vec![Accel::Cuda, Accel::Rocm]);
        assert_eq!(
            m.assets.subprocess[0].gfx,
            vec![crate::arch::GfxSpec::new(10, 3, 0)]
        );
    }

    #[test]
    fn an_empty_accel_list_is_rejected() {
        let err = manifest_with_asset(
            r#"
            file = "y.tar.gz"
            target = "x86_64-unknown-linux-gnu"
            accel = []
        "#,
        )
        .expect_err("an asset must declare at least one accel");
        assert!(format!("{err}").contains("accel"), "{err}");
    }

    #[test]
    fn rocm_requires_gfx_and_forbids_it_elsewhere() {
        let err = manifest_with_asset(
            r#"
            file = "y.tar.gz"
            target = "x86_64-unknown-linux-gnu"
            accel = ["rocm"]
        "#,
        )
        .expect_err("a rocm asset must list its gfx targets");
        assert!(format!("{err}").contains("gfx"), "{err}");

        let err = manifest_with_asset(
            r#"
            file = "y.tar.gz"
            target = "x86_64-unknown-linux-gnu"
            accel = ["cpu"]
            gfx = ["gfx1030"]
        "#,
        )
        .expect_err("gfx is meaningless without rocm");
        assert!(format!("{err}").contains("gfx"), "{err}");
    }

    #[test]
    fn vulkan_api_is_allowed_only_with_vulkan() {
        manifest_with_asset(
            r#"
            file = "y.tar.gz"
            target = "x86_64-unknown-linux-gnu"
            accel = ["vulkan"]
            vulkan_api = "1.2"
        "#,
        )
        .expect("a vulkan asset may declare an api floor");

        let err = manifest_with_asset(
            r#"
            file = "y.tar.gz"
            target = "x86_64-unknown-linux-gnu"
            accel = ["cpu"]
            vulkan_api = "1.2"
        "#,
        )
        .expect_err("vulkan_api without vulkan is a contradiction");
        assert!(format!("{err}").contains("vulkan"), "{err}");
    }

    #[test]
    fn cuda_fields_are_gated_on_accel_containing_cuda() {
        manifest_with_asset(
            r#"
            file = "y.tar.gz"
            target = "x86_64-unknown-linux-gnu"
            accel = ["cuda", "rocm"]
            cuda_major = 12
            cuda_sm = 86
            gfx = ["gfx1030"]
        "#,
        )
        .expect("a dual asset may carry both vendors' discriminators");

        let err = manifest_with_asset(
            r#"
            file = "y.tar.gz"
            target = "x86_64-unknown-linux-gnu"
            accel = ["rocm"]
            gfx = ["gfx1030"]
            cuda_sm = 86
        "#,
        )
        .expect_err("cuda_sm without cuda is a contradiction");
        assert!(format!("{err}").contains("cuda"), "{err}");
    }
}
