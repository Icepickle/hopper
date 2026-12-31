//! Framework-agnostic UI state, workspace lifecycle, tree filtering, explicit dirty drafts,
//! and secret-masking orchestration for Hopper.
//!
//! This module deliberately avoids any `egui` dependency (MVVM-style separation) so all
//! workspace UX rules remain unit-testable and portable across UI renderers.

pub mod assertions;
pub mod controller;
pub mod drafts;
pub mod filter;
pub mod preview;
pub mod recovery;

pub use assertions::{AssertionKindDraft, AssertionOpDraft, AssertionRowDraft};

pub use controller::{
    CurlExportPreview, EnvScope, ExecutionInputs, PreparedTestRun, SecretFieldKey, SelectedItem,
    SharedVault, TreeMutationMode, UiError, VaultStatus, WorkspaceController,
};
pub use drafts::{
    AuthDraft, AuthValueDraft, BodyKind, CollectionDraft, EnvEntryDraft, EnvValueDraft,
    FolderDraft, NamedEnvDraft, OptionsDraft, ProxyDraft, RequestDraft,
};
pub use filter::{FilteredCollection, FilteredFolder, FilteredRequest, filter_collections};
pub use preview::{
    ExecutionOutcome, InspectedVariable, RequestAttemptSummary, TraceExportFormat, UrlPreview,
    VariableSourceLayer, format_outcome_trace, format_outcome_trace_with_limit,
};
pub use recovery::SecretResetSummary;
