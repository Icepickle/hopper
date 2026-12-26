//! Case-insensitive collection tree filtering by title, description, or URL.

use hopper_core::{ApiRequest, Collection, CollectionId, Folder, FolderId, HttpMethod, RequestId};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilteredCollection {
    pub id: CollectionId,
    pub name: String,
    pub folders: Vec<FilteredFolder>,
    pub requests: Vec<FilteredRequest>,
}

/// Filtered folder projection for the left collection pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilteredFolder {
    pub id: FolderId,
    pub name: String,
    pub folders: Vec<FilteredFolder>,
    pub requests: Vec<FilteredRequest>,
}

/// Filtered request projection for the left collection pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilteredRequest {
    pub id: RequestId,
    pub name: String,
    pub method: HttpMethod,
}

/// Filters collections, folders, and requests by case-insensitive substring match against
/// title (name), description, or URL. Returns an empty vector when no items match.
#[must_use]
pub fn filter_collections(collections: &[Collection], query: &str) -> Vec<FilteredCollection> {
    let needle = query.trim().to_ascii_lowercase();
    collections
        .iter()
        .filter_map(|col| filter_collection(col, &needle))
        .collect()
}

fn matches_needle(needle: &str, text: Option<&str>) -> bool {
    if needle.is_empty() {
        return true;
    }
    text.is_some_and(|value| value.to_ascii_lowercase().contains(needle))
}

fn filter_collection(collection: &Collection, needle: &str) -> Option<FilteredCollection> {
    let self_matches = matches_needle(needle, Some(collection.name()))
        || matches_needle(needle, collection.description());

    if needle.is_empty() || self_matches {
        return Some(FilteredCollection {
            id: collection.id(),
            name: collection.name().to_owned(),
            folders: collection
                .folders()
                .iter()
                .map(project_folder_unfiltered)
                .collect(),
            requests: collection.requests().iter().map(project_request).collect(),
        });
    }

    let folders: Vec<FilteredFolder> = collection
        .folders()
        .iter()
        .filter_map(|f| filter_folder(f, needle))
        .collect();
    let requests: Vec<FilteredRequest> = collection
        .requests()
        .iter()
        .filter(|r| request_matches(r, needle))
        .map(project_request)
        .collect();

    if folders.is_empty() && requests.is_empty() {
        None
    } else {
        Some(FilteredCollection {
            id: collection.id(),
            name: collection.name().to_owned(),
            folders,
            requests,
        })
    }
}

fn filter_folder(folder: &Folder, needle: &str) -> Option<FilteredFolder> {
    if matches_needle(needle, Some(folder.name())) {
        return Some(project_folder_unfiltered(folder));
    }

    let folders: Vec<FilteredFolder> = folder
        .folders()
        .iter()
        .filter_map(|child| filter_folder(child, needle))
        .collect();
    let requests: Vec<FilteredRequest> = folder
        .requests()
        .iter()
        .filter(|r| request_matches(r, needle))
        .map(project_request)
        .collect();

    if folders.is_empty() && requests.is_empty() {
        None
    } else {
        Some(FilteredFolder {
            id: folder.id(),
            name: folder.name().to_owned(),
            folders,
            requests,
        })
    }
}

fn project_folder_unfiltered(folder: &Folder) -> FilteredFolder {
    FilteredFolder {
        id: folder.id(),
        name: folder.name().to_owned(),
        folders: folder
            .folders()
            .iter()
            .map(project_folder_unfiltered)
            .collect(),
        requests: folder.requests().iter().map(project_request).collect(),
    }
}

fn project_request(request: &ApiRequest) -> FilteredRequest {
    FilteredRequest {
        id: request.id(),
        name: request.name().to_owned(),
        method: request.method().clone(),
    }
}

fn request_matches(request: &ApiRequest, needle: &str) -> bool {
    matches_needle(needle, Some(request.name()))
        || matches_needle(needle, request.description())
        || matches_needle(needle, Some(request.url()))
}
