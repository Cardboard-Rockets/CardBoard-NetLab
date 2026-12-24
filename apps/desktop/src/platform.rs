//! OS-specific user data location. Never write under a relative environment path.
use std::path::PathBuf;

pub(crate) fn data_directory() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute());
    #[cfg(target_os = "linux")]
    {
        linux_state_directory(std::env::var_os("XDG_STATE_HOME").map(PathBuf::from), home)
    }
    #[cfg(not(target_os = "linux"))]
    home.map(|path| path.join("Library/Application Support/CardBoard NetLab"))
}

#[cfg(any(target_os = "linux", test))]
fn linux_state_directory(state: Option<PathBuf>, home: Option<PathBuf>) -> Option<PathBuf> {
    let root = state.filter(|path| path.is_absolute()).or_else(|| {
        home.filter(|path| path.is_absolute())
            .map(|path| path.join(".local/state"))
    })?;
    Some(root.join("cardboard-netlab"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_state_is_absolute_xdg_or_home_fallback() {
        let home = || Some(PathBuf::from("/home/student"));
        assert_eq!(
            linux_state_directory(Some("/tmp/state".into()), home()),
            Some("/tmp/state/cardboard-netlab".into())
        );
        assert_eq!(
            linux_state_directory(Some("relative".into()), home()),
            Some("/home/student/.local/state/cardboard-netlab".into())
        );
        assert_eq!(linux_state_directory(None, None), None);
        assert_eq!(
            linux_state_directory(Some("relative".into()), Some("relative-home".into())),
            None
        );
    }
}
