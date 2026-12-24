//! OS-specific per-user data location, separate from every saved project.
use std::path::PathBuf;

pub(super) fn data_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let absolute = |name| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        };
        absolute("LOCALAPPDATA")
            .or_else(|| absolute("USERPROFILE").map(|p| p.join("AppData").join("Local")))
            .map(|p| p.join("CardBoard NetLab"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .map(|home| home.join("Library/Application Support/CardBoard NetLab"))
    }
}
