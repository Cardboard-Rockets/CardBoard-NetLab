//! Explicit separate profile for a preview bundle. Invalid configuration disables
//! persistence instead of accidentally falling back to the live user's data.
use std::{ffi::OsString, path::PathBuf};

pub(crate) enum PreviewProfile {
    Standard,
    Isolated(PathBuf),
    Disabled,
}

impl PreviewProfile {
    pub(crate) fn resolve() -> Self {
        Self::from_value(std::env::var_os("NETLAB_PREVIEW_PROFILE_DIR"))
    }

    fn from_value(value: Option<OsString>) -> Self {
        match value.map(PathBuf::from) {
            None => Self::Standard,
            Some(path) if path.is_absolute() && path.parent().is_some() => Self::Isolated(path),
            Some(_) => Self::Disabled,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn override_is_explicit_absolute_and_fails_closed() {
        assert!(matches!(
            PreviewProfile::from_value(None),
            PreviewProfile::Standard
        ));
        assert!(matches!(
            PreviewProfile::from_value(Some("relative".into())),
            PreviewProfile::Disabled
        ));
        let root = std::env::temp_dir().join("netlab-preview-test");
        assert!(
            matches!(PreviewProfile::from_value(Some(root.clone().into_os_string())), PreviewProfile::Isolated(path) if path == root)
        );
    }
}
