//! Persistent offline mail service settings, not live message storage.
use serde::{Deserialize, Deserializer, Serialize, de};

pub const DOMAIN: &str = "mail.example";
pub const MAX_MAILBOXES: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Alias<'a>(&'a str);

impl<'a> Alias<'a> {
    pub fn parse(addr: &'a str) -> Option<Self> {
        let (local, domain) = addr.split_once('@')?;
        if domain != DOMAIN {
            return None;
        }
        (!local.is_empty()
            && local.len() <= 24
            && local.starts_with(|c: char| c.is_ascii_lowercase())
            && local
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
        .then_some(Self(local))
    }

    pub const fn local(self) -> &'a str {
        self.0
    }

    pub fn address(self) -> String {
        format!("{}@{DOMAIN}", self.0)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Config {
    smtp_enabled: bool,
    pop3_enabled: bool,
    aliases: Vec<String>,
}

impl Config {
    pub fn new<S: AsRef<str>>(
        smtp_enabled: bool,
        pop3_enabled: bool,
        addresses: impl IntoIterator<Item = S>,
    ) -> Option<Self> {
        let mut aliases = Vec::new();
        for address in addresses {
            let alias = Alias::parse(address.as_ref())?;
            if aliases.len() >= MAX_MAILBOXES {
                return None;
            }
            aliases.push(alias.address());
        }
        aliases.sort_unstable();
        if (aliases.is_empty() && (smtp_enabled || pop3_enabled))
            || aliases.windows(2).any(|p| p[0] == p[1])
        {
            return None;
        }
        Some(Self {
            smtp_enabled,
            pop3_enabled,
            aliases,
        })
    }

    pub const fn smtp_enabled(&self) -> bool {
        self.smtp_enabled
    }

    pub const fn pop3_enabled(&self) -> bool {
        self.pop3_enabled
    }

    pub fn aliases(&self) -> impl ExactSizeIterator<Item = Alias<'_>> {
        self.aliases.iter().map(|address| {
            Alias::parse(address).expect("configuration only holds validated lab aliases")
        })
    }
}

impl<'de> Deserialize<'de> for Config {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            smtp_enabled: bool,
            pop3_enabled: bool,
            aliases: Vec<String>,
        }
        let raw = Raw::deserialize(deserializer)?;
        Self::new(raw.smtp_enabled, raw.pop3_enabled, raw.aliases)
            .ok_or_else(|| de::Error::custom("invalid offline mail aliases"))
    }
}
