//! L4 SNI routing table.

use crate::config::{FluxgateConfig, L4Config, L4DefaultAction, L4NonTlsAction};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealityTarget {
    pub name: String,
    pub local: String,
    pub connect_timeout_secs: u64,
    pub idle_timeout_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L4Decision {
    Reality(RealityTarget),
    Https,
    Close,
}

#[derive(Debug, Clone)]
pub struct L4Router {
    pub listen: String,
    pub hello_timeout_secs: u64,
    pub max_client_hello: usize,
    pub https_loopback: String,
    pub default_action: L4DefaultAction,
    pub non_tls: L4NonTlsAction,
    pub max_connections: u32,
    /// Exact SNI -> REALITY target
    passthrough: HashMap<String, RealityTarget>,
    /// HTTPS site hosts (exact) and single-level wildcards ("*.example.com")
    https_exact: Vec<String>,
    https_wildcards: Vec<String>,
    rules_by_name: HashMap<String, RealityTarget>,
}

impl L4Router {
    pub fn compile(cfg: &FluxgateConfig) -> Option<Self> {
        let l4 = cfg.global.l4.as_ref()?;
        Some(Self::from_l4(l4, cfg))
    }

    pub fn from_l4(l4: &L4Config, cfg: &FluxgateConfig) -> Self {
        let mut passthrough = HashMap::new();
        let mut rules_by_name = HashMap::new();
        for rule in &l4.rules {
            let target = RealityTarget {
                name: rule.name.clone(),
                local: rule.local.clone(),
                connect_timeout_secs: rule.connect_timeout_secs,
                idle_timeout_secs: rule.idle_timeout_secs,
            };
            rules_by_name.insert(rule.name.clone(), target.clone());
            for sni in &rule.server_names {
                passthrough.insert(normalize(sni), target.clone());
            }
        }

        let mut https_exact = Vec::new();
        let mut https_wildcards = Vec::new();
        for site in &cfg.sites {
            if site.tls.is_none() {
                continue;
            }
            for h in &site.hosts {
                let n = normalize(h);
                if n.starts_with("*.") {
                    https_wildcards.push(n);
                } else {
                    https_exact.push(n);
                }
            }
        }

        Self {
            listen: l4.listen.clone(),
            hello_timeout_secs: l4.hello_timeout_secs,
            max_client_hello: l4.max_client_hello,
            https_loopback: l4.https_loopback.clone(),
            default_action: l4.default_action.clone(),
            non_tls: l4.non_tls.clone(),
            max_connections: l4.max_connections,
            passthrough,
            https_exact,
            https_wildcards,
            rules_by_name,
        }
    }

    pub fn decide_sni(&self, sni: Option<&str>) -> L4Decision {
        if let Some(raw) = sni {
            let n = normalize(raw);
            if let Some(t) = self.passthrough.get(&n) {
                return L4Decision::Reality(t.clone());
            }
            if self.matches_https(&n) {
                return L4Decision::Https;
            }
        }
        self.resolve_default()
    }

    pub fn decide_non_tls(&self) -> L4Decision {
        match self.non_tls {
            L4NonTlsAction::Close => L4Decision::Close,
            L4NonTlsAction::Https => L4Decision::Https,
        }
    }

    pub fn decide_unknown(&self) -> L4Decision {
        self.resolve_default()
    }

    fn resolve_default(&self) -> L4Decision {
        match &self.default_action {
            L4DefaultAction::Https => L4Decision::Https,
            L4DefaultAction::Close => L4Decision::Close,
            L4DefaultAction::Reality(name) => {
                if let Some(t) = self.rules_by_name.get(name) {
                    L4Decision::Reality(t.clone())
                } else {
                    L4Decision::Close
                }
            }
        }
    }

    fn matches_https(&self, sni: &str) -> bool {
        if self.https_exact.iter().any(|h| h == sni) {
            return true;
        }
        for pat in &self.https_wildcards {
            if matches_single_level_wildcard(pat, sni) {
                return true;
            }
        }
        false
    }
}

fn normalize(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn matches_single_level_wildcard(pattern: &str, host: &str) -> bool {
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return false;
    };
    let dotted = format!(".{}", suffix);
    let Some(prefix) = host.strip_suffix(&dotted) else {
        return false;
    };
    !prefix.is_empty() && !prefix.contains('.')
}

/// Shared hot-reloadable router handle.
pub type SharedL4Router = Arc<arc_swap::ArcSwap<L4Router>>;

pub fn shared_router(router: L4Router) -> SharedL4Router {
    Arc::new(arc_swap::ArcSwap::from_pointee(router))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::*;

    fn sample_cfg() -> FluxgateConfig {
        let global = GlobalConfig {
            l4: Some(L4Config {
                listen: ":9443".into(),
                hello_timeout_secs: 3,
                max_client_hello: 16 * 1024,
                https_handoff: L4HttpsHandoff::Loopback,
                https_loopback: "127.0.0.1:8444".into(),
                default_action: L4DefaultAction::Https,
                non_tls: L4NonTlsAction::Close,
                max_connections: 100,
                rules: vec![L4SniPassthroughRule {
                    name: "reality_main".into(),
                    server_names: vec!["www.cloudflare.com".into()],
                    local: "127.0.0.1:8443".into(),
                    connect_timeout_secs: 2,
                    idle_timeout_secs: 3600,
                    health: None,
                    swarm_ingress: None,
                    swarm_spillover: None,
                }],
            }),
            ..Default::default()
        };
        FluxgateConfig {
            global,
            sites: vec![SiteConfig {
                hosts: vec!["download.example.com".into(), "*.cdn.example.com".into()],
                tls: Some(TlsConfig::Static {
                    cert_path: "/tmp/c.pem".into(),
                    key_path: "/tmp/k.pem".into(),
                }),
                matchers: vec![],
                directives: vec![],
            }],
        }
    }

    #[test]
    fn routes_reality_and_https() {
        let cfg = sample_cfg();
        let r = L4Router::compile(&cfg).unwrap();
        match r.decide_sni(Some("www.cloudflare.com")) {
            L4Decision::Reality(t) => assert_eq!(t.local, "127.0.0.1:8443"),
            other => panic!("{:?}", other),
        }
        assert_eq!(
            r.decide_sni(Some("download.example.com")),
            L4Decision::Https
        );
        assert_eq!(r.decide_sni(Some("a.cdn.example.com")), L4Decision::Https);
        assert_eq!(r.decide_sni(Some("unknown.example")), L4Decision::Https);
        assert_eq!(r.decide_non_tls(), L4Decision::Close);
    }
}
