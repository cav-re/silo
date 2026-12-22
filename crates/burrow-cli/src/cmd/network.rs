use burrow_proto::common::v1 as common;
use clap::Args as ClapArgs;

use crate::format::{rfc3339_from_unix_ms, unix_ms_now};
use crate::parse::parse_duration_secs;

/// Egress policy, shared by `create`, `run` and `config network-policy` so they
/// cannot drift apart on what a flag means.
#[derive(ClapArgs)]
pub struct NetworkFlags {
    /// Egress policy: none (default), allowlist, or open.
    #[arg(long, default_value = "none", value_parser = ["none", "allowlist", "open"])]
    pub net: String,
    /// Domain the sandbox may reach in allowlist mode, e.g. pypi.org or
    /// *.pythonhosted.org. Repeatable.
    #[arg(long = "allow-domain")]
    pub allow_domains: Vec<String>,
    /// Extra destinations permitted at L3, e.g. 10.0.0.0/8. Bypasses the
    /// egress proxy entirely. Repeatable.
    #[arg(long = "allow-cidr")]
    pub allow_cidrs: Vec<String>,
    /// Ports the --allow-cidr allowance is limited to. Without this it
    /// covers every port and protocol on those addresses. Repeatable.
    #[arg(long = "allow-port")]
    pub allow_ports: Vec<u16>,
    /// Range the sandbox may never reach, e.g. 169.254.169.254/32. Beats every
    /// allowance, in every mode. Repeatable.
    #[arg(long = "deny-cidr")]
    pub deny_cidrs: Vec<String>,
    /// Domain the sandbox may never reach, e.g. *.internal.example. Beats
    /// every allowance, in every mode: not resolved, not connected to.
    /// Repeatable.
    #[arg(long = "deny-domain")]
    pub deny_domains: Vec<String>,
    /// Destination port the sandbox may never connect to, in every mode, as
    /// [tcp/|udp/]PORT[-END][@CIDR,...]: tcp/25, tcp/465-587, 5432@10.0.0.0/8.
    /// Without a protocol it covers both; without CIDRs every destination,
    /// over IPv4 and IPv6. Beats every allowance. Repeatable.
    #[arg(long = "deny-port")]
    pub deny_ports: Vec<String>,
    /// Refuse every IPv6 destination, in every mode. Without it each mode
    /// keeps its own IPv6 behaviour.
    #[arg(long = "deny-ipv6")]
    pub is_ipv6_denied: bool,
    /// What may reach the sandbox's public addresses, IPv4 and IPv6, as
    /// PROTO[/PORTS][@SOURCES]: tcp/22, tcp/25,587, udp/27000-27015,
    /// tcp/22@203.0.113.0/24, icmp. Nothing is admitted without one.
    /// Repeatable.
    #[arg(long = "ingress")]
    pub ingress: Vec<String>,
    /// Terminate this sandbox's TLS so the host named inside the session
    /// is checked, not just the SNI. Closes domain fronting, at the cost
    /// of the proxy being able to read the payload. With --net open, only the
    /// hosts named by --rule and --inject-header are inspected; the rest of
    /// the sandbox's traffic is untouched. Only settable at creation, since
    /// it is what gives the guest the fleet inspection root; rules can change
    /// later.
    #[arg(long = "inspect-tls")]
    pub is_tls_inspected: bool,
    /// Credential the host adds to requests for a domain, as
    /// 'domain:Name=Value'. Requires --inspect-tls; the value never enters the
    /// guest. Repeatable.
    #[arg(long = "inject-header")]
    pub inject_headers: Vec<String>,
    /// Rule for inspected requests, as a JSON object: a domain, an optional
    /// match, and either setHeaders or forward, plus optionally expiresIn
    /// (seconds, or a number with s, m, h or d) or expiresAtUnixMs. Evaluated
    /// in order, and before every --inject-header. Requires --inspect-tls.
    /// Repeatable.
    ///
    /// {"domain":"api.example.com","match":{"path":{"startsWith":"/v1/"},
    /// "method":["GET"]},"setHeaders":{"Authorization":"Bearer t"},
    /// "expiresIn":"1h"}
    #[arg(long = "rule")]
    pub rules: Vec<String>,
}

impl NetworkFlags {
    /// Whether the caller named any egress flag at all.
    ///
    /// `--net` defaults to `none`, which is a real instruction on `create` and
    /// would be a silent lockdown on `fork`: a child given nothing should
    /// inherit its source's policy, not lose it.
    pub fn is_stated(&self) -> bool {
        self.net != "none"
            || self.is_tls_inspected
            || !self.allow_domains.is_empty()
            || !self.allow_cidrs.is_empty()
            || !self.allow_ports.is_empty()
            || !self.deny_cidrs.is_empty()
            || !self.deny_domains.is_empty()
            || !self.deny_ports.is_empty()
            || self.is_ipv6_denied
            || !self.ingress.is_empty()
            || !self.inject_headers.is_empty()
            || !self.rules.is_empty()
    }
}

/// Parses one `--deny-port`: `[tcp/|udp/]PORT[-END][@CIDR,...]`.
///
/// Only the shape is checked here. Ranges and CIDRs are validated by the node,
/// which is the one place every client's policy passes through.
fn parse_port_rule(spec: &str) -> anyhow::Result<common::PortRule> {
    let usage = || {
        anyhow::anyhow!(
            "--deny-port {spec:?}: expected [tcp/|udp/]PORT[-END][@CIDR,...], e.g. tcp/25 or tcp/465-587"
        )
    };
    let (ports, cidrs) = match spec.split_once('@') {
        Some((ports, cidrs)) => (
            ports,
            cidrs
                .split(',')
                .map(|cidr| cidr.trim().to_string())
                .collect::<Vec<_>>(),
        ),
        None => (spec, Vec::new()),
    };
    if cidrs.iter().any(String::is_empty) {
        return Err(usage());
    }
    let (protocol, ports) = if let Some(rest) = ports.strip_prefix("tcp/") {
        (common::PortProtocol::Tcp, rest)
    } else if let Some(rest) = ports.strip_prefix("udp/") {
        (common::PortProtocol::Udp, rest)
    } else {
        (common::PortProtocol::Unspecified, ports)
    };
    let number = |text: &str| -> anyhow::Result<u32> {
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(usage());
        }
        text.parse::<u32>().map_err(|_| usage())
    };
    let (port, port_end) = match ports.split_once('-') {
        Some((first, last)) => (number(first)?, number(last)?),
        None => (number(ports)?, 0),
    };
    Ok(common::PortRule {
        protocol: protocol as i32,
        port,
        port_end,
        cidrs,
    })
}

/// Parses one `--ingress`: `PROTO[/PORTS][@SOURCES]`, where PROTO is tcp,
/// udp, icmp or any, and PORTS a comma list of ports and ranges.
fn parse_ingress_rule(spec: &str) -> anyhow::Result<common::IngressRule> {
    let usage = || {
        anyhow::anyhow!(
            "--ingress {spec:?}: expected PROTO[/PORTS][@SOURCES], e.g. tcp/22, tcp/25,587, \
             udp/27000-27015, tcp/22@203.0.113.0/24 or icmp"
        )
    };
    let (head, sources) = match spec.split_once('@') {
        Some((head, sources)) => (
            head,
            sources
                .split(',')
                .map(|source| source.trim().to_string())
                .collect::<Vec<_>>(),
        ),
        None => (spec, Vec::new()),
    };
    if sources.iter().any(String::is_empty) {
        return Err(usage());
    }
    let (protocol, ports) = match head.split_once('/') {
        Some((protocol, ports)) => (protocol, Some(ports)),
        None => (head, None),
    };
    let protocol = match protocol {
        "tcp" => common::IngressProtocol::Tcp,
        "udp" => common::IngressProtocol::Udp,
        "icmp" => common::IngressProtocol::Icmp,
        "any" => common::IngressProtocol::Unspecified,
        _ => return Err(usage()),
    };
    let number = |text: &str| -> anyhow::Result<u32> {
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(usage());
        }
        text.parse::<u32>().map_err(|_| usage())
    };
    let ports = match ports {
        None => Vec::new(),
        Some(ports) => ports
            .split(',')
            .map(|range| match range.split_once('-') {
                Some((first, last)) => Ok(common::PortRange {
                    port: number(first)?,
                    port_end: number(last)?,
                }),
                None => Ok(common::PortRange {
                    port: number(range)?,
                    port_end: 0,
                }),
            })
            .collect::<anyhow::Result<Vec<_>>>()?,
    };
    if protocol == common::IngressProtocol::Icmp && !ports.is_empty() {
        anyhow::bail!("--ingress {spec:?}: icmp takes no ports");
    }
    Ok(common::IngressRule {
        protocol: protocol as i32,
        ports,
        sources,
    })
}

/// The `--ingress` spelling of a rule.
pub fn describe_ingress_rule(rule: &common::IngressRule) -> String {
    let mut text = match common::IngressProtocol::try_from(rule.protocol) {
        Ok(common::IngressProtocol::Tcp) => "tcp",
        Ok(common::IngressProtocol::Udp) => "udp",
        Ok(common::IngressProtocol::Icmp) => "icmp",
        _ => "any",
    }
    .to_string();
    if !rule.ports.is_empty() {
        let ports: Vec<String> = rule
            .ports
            .iter()
            .map(|range| match range.port_end {
                0 => range.port.to_string(),
                end => format!("{}-{end}", range.port),
            })
            .collect();
        text.push('/');
        text.push_str(&ports.join(","));
    }
    if !rule.sources.is_empty() {
        text.push('@');
        text.push_str(&rule.sources.join(","));
    }
    text
}

/// The `--deny-port` spelling of a port rule, for reading a policy back.
pub fn describe_port_rule(rule: &common::PortRule) -> String {
    let protocol = match common::PortProtocol::try_from(rule.protocol) {
        Ok(common::PortProtocol::Tcp) => "tcp/",
        Ok(common::PortProtocol::Udp) => "udp/",
        _ => "",
    };
    let mut text = format!("{protocol}{}", rule.port);
    if rule.port_end != 0 && rule.port_end != rule.port {
        text.push_str(&format!("-{}", rule.port_end));
    }
    if !rule.cidrs.is_empty() {
        text.push('@');
        text.push_str(&rule.cidrs.join(","));
    }
    text
}

/// `--network` values: NAME[:OPTION,...] with alias=, port=, ingress= and
/// egress= options. `alias` names networks that set none.
pub fn parse_memberships(
    specs: &[String],
    alias: Option<&str>,
) -> anyhow::Result<Vec<common::NetworkMembership>> {
    specs
        .iter()
        .map(|spec| {
            let (network, options) = spec.split_once(':').unwrap_or((spec, ""));
            if network.is_empty() {
                anyhow::bail!("--network {spec:?} needs a network name");
            }
            let mut membership = common::NetworkMembership {
                network: network.to_string(),
                is_egress_allowed: true,
                is_ingress_allowed: true,
                alias: alias.unwrap_or_default().to_string(),
                ..Default::default()
            };
            for option in options.split(',').filter(|option| !option.is_empty()) {
                let is_allowed = |value: &str| match value {
                    "true" => Ok(true),
                    "false" => Ok(false),
                    _ => anyhow::bail!("--network {spec:?}: {option:?} takes true or false"),
                };
                match option.split_once('=') {
                    Some(("alias", value)) => membership.alias = value.to_string(),
                    Some(("port", value)) => {
                        membership.ingress_ports.push(value.parse().map_err(|_| {
                            anyhow::anyhow!("--network {spec:?}: bad port {value:?}")
                        })?)
                    }
                    Some(("ingress", value)) => membership.is_ingress_allowed = is_allowed(value)?,
                    Some(("egress", value)) => membership.is_egress_allowed = is_allowed(value)?,
                    _ => anyhow::bail!(
                        "--network {spec:?}: {option:?} is not alias=, port=, ingress= or egress="
                    ),
                }
            }
            Ok(membership)
        })
        .collect()
}

/// Turns the network flags into the policy the server enforces.
///
/// Shared by `create` and `config network-policy`, so a flag cannot come to
/// mean one thing on a create and another on a replace.
pub fn network_policy(flags: NetworkFlags) -> anyhow::Result<common::NetworkPolicy> {
    let mode = match flags.net.as_str() {
        "open" => common::NetworkMode::Open,
        "allowlist" => common::NetworkMode::Allowlist,
        _ => common::NetworkMode::None,
    };
    // Inspection happens in the egress proxy: everything in allowlist mode,
    // the hosts rules name in open mode. Asking for it with no egress gets a
    // sandbox that believes it is inspected and is not.
    if flags.is_tls_inspected && mode == common::NetworkMode::None {
        anyhow::bail!("--inspect-tls requires --net allowlist or --net open");
    }
    if !flags.inject_headers.is_empty() && !flags.is_tls_inspected {
        anyhow::bail!("--inject-header requires --inspect-tls");
    }
    if !flags.rules.is_empty() && !flags.is_tls_inspected {
        anyhow::bail!("--rule requires --inspect-tls");
    }
    // --allow-cidr is an L3 allowance: those destinations are reached
    // directly, never through the proxy, so nothing inspects them.
    if flags.is_tls_inspected && !flags.allow_cidrs.is_empty() {
        eprintln!(
            "warning: --allow-cidr destinations bypass the egress proxy, so \
             --inspect-tls does not apply to them"
        );
    }
    Ok(common::NetworkPolicy {
        mode: mode as i32,
        allow_domains: flags.allow_domains,
        allow_cidrs: flags.allow_cidrs,
        allow_ports: flags.allow_ports.into_iter().map(|p| p as u32).collect(),
        deny_cidrs: flags.deny_cidrs,
        deny_domains: flags.deny_domains,
        deny_ports: flags
            .deny_ports
            .iter()
            .map(|spec| parse_port_rule(spec))
            .collect::<anyhow::Result<Vec<_>>>()?,
        is_ipv6_denied: flags.is_ipv6_denied,
        ingress: flags
            .ingress
            .iter()
            .map(|spec| parse_ingress_rule(spec))
            .collect::<anyhow::Result<Vec<_>>>()?,
        is_tls_inspected: flags.is_tls_inspected,
        // `--rule` first: an `--inject-header` rule carries no matcher, so it
        // claims every request to its domain and would shadow any narrower
        // rule written after it.
        rules: flags
            .rules
            .iter()
            .map(|spec| parse_rule(spec))
            .chain(
                flags
                    .inject_headers
                    .iter()
                    .map(|spec| parse_injection(spec)),
            )
            .collect::<anyhow::Result<Vec<_>>>()?,
        ..Default::default()
    })
}

/// Parses `domain:Name=Value` into a rule with no matcher.
///
/// Split on the first `:` and then the first `=`, so a value may contain both.
/// Nothing is trimmed or repaired: a rule the caller did not quite write is a
/// credential going somewhere they did not quite mean.
fn parse_injection(spec: &str) -> anyhow::Result<common::RequestRule> {
    let (domain, rest) = spec
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("--inject-header {spec:?} is not domain:Name=Value"))?;
    let (name, value) = rest
        .split_once('=')
        .ok_or_else(|| anyhow::anyhow!("--inject-header {spec:?} is not domain:Name=Value"))?;
    if domain.is_empty() || name.is_empty() {
        anyhow::bail!("--inject-header {spec:?} needs both a domain and a header name");
    }
    Ok(common::RequestRule {
        domain: domain.to_string(),
        r#match: None,
        action: Some(common::request_rule::Action::SetHeaders(
            common::SetHeaders {
                headers: vec![common::HeaderValue {
                    name: name.to_string(),
                    value: value.to_string(),
                }],
            },
        )),
        ..Default::default()
    })
}

/// Parses one `--rule`.
///
/// JSON rather than a flag grammar of its own: a rule has four optional match
/// dimensions and two possible actions, and it is the same object the SDK
/// sends, so a rule can be moved between the two by copying it.
fn parse_rule(spec: &str) -> anyhow::Result<common::RequestRule> {
    let value: serde_json::Value = serde_json::from_str(spec)
        .map_err(|err| anyhow::anyhow!("--rule {spec:?} is not a JSON object: {err}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("--rule {spec:?} is not a JSON object"))?;
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "domain" | "match" | "setHeaders" | "forward" | "expiresIn" | "expiresAtUnixMs"
        ) {
            anyhow::bail!("--rule: unknown key {key:?}");
        }
    }
    let expires_at_unix_ms = match (object.get("expiresIn"), object.get("expiresAtUnixMs")) {
        (Some(_), Some(_)) => {
            anyhow::bail!("--rule: give expiresIn or expiresAtUnixMs, not both")
        }
        (Some(within), None) => {
            let secs = match within {
                serde_json::Value::Number(n) => n.as_u64(),
                serde_json::Value::String(text) => parse_duration_secs(text),
                _ => None,
            }
            .filter(|secs| *secs > 0)
            .ok_or_else(|| {
                anyhow::anyhow!("--rule: expiresIn is seconds, or a number with s, m, h or d")
            })?;
            unix_ms_now().saturating_add(secs.saturating_mul(1000))
        }
        (None, Some(at)) => at
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("--rule: expiresAtUnixMs is unix milliseconds"))?,
        (None, None) => 0,
    };

    let domain = object
        .get("domain")
        .and_then(|d| d.as_str())
        .ok_or_else(|| anyhow::anyhow!("--rule needs a \"domain\""))?;
    let matcher = object.get("match").map(parse_match).transpose()?;

    let action = match (object.get("setHeaders"), object.get("forward")) {
        (Some(_), Some(_)) => {
            anyhow::bail!("--rule: a rule does one thing, so not both setHeaders and forward")
        }
        (Some(headers), None) => {
            let headers = headers
                .as_object()
                .ok_or_else(|| anyhow::anyhow!("--rule: setHeaders is a name-to-value object"))?;
            common::request_rule::Action::SetHeaders(common::SetHeaders {
                headers: headers
                    .iter()
                    .map(|(name, value)| {
                        Ok(common::HeaderValue {
                            name: name.clone(),
                            value: value
                                .as_str()
                                .ok_or_else(|| {
                                    anyhow::anyhow!(
                                        "--rule: the value for {name:?} is not a string"
                                    )
                                })?
                                .to_string(),
                        })
                    })
                    .collect::<anyhow::Result<Vec<_>>>()?,
            })
        }
        (None, Some(forward)) => {
            let forward = forward
                .as_object()
                .ok_or_else(|| anyhow::anyhow!("--rule: forward is an object with a url"))?;
            common::request_rule::Action::Forward(common::ForwardRequest {
                url: forward
                    .get("url")
                    .and_then(|u| u.as_str())
                    .ok_or_else(|| anyhow::anyhow!("--rule: forward needs a \"url\""))?
                    .to_string(),
                secret: forward
                    .get("secret")
                    .and_then(|s| s.as_str())
                    .unwrap_or_default()
                    .to_string(),
            })
        }
        (None, None) => anyhow::bail!("--rule needs either setHeaders or forward"),
    };

    Ok(common::RequestRule {
        domain: domain.to_string(),
        r#match: matcher,
        action: Some(action),
        expires_at_unix_ms,
        ..Default::default()
    })
}

fn parse_match(value: &serde_json::Value) -> anyhow::Result<common::RequestMatch> {
    let object = value
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("--rule: match is an object"))?;
    for key in object.keys() {
        if !matches!(key.as_str(), "path" | "method" | "query" | "headers") {
            anyhow::bail!("--rule: unknown match key {key:?}");
        }
    }
    let methods = match object.get("method") {
        None => Vec::new(),
        Some(serde_json::Value::String(one)) => vec![one.clone()],
        Some(serde_json::Value::Array(many)) => many
            .iter()
            .map(|entry| {
                entry
                    .as_str()
                    .map(str::to_string)
                    .ok_or_else(|| anyhow::anyhow!("--rule: a method is a string"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?,
        Some(_) => anyhow::bail!("--rule: method is a string or a list of them"),
    };
    Ok(common::RequestMatch {
        path: object.get("path").map(parse_string_match).transpose()?,
        methods,
        query: parse_fields(object.get("query"))?,
        headers: parse_fields(object.get("headers"))?,
    })
}

fn parse_fields(value: Option<&serde_json::Value>) -> anyhow::Result<Vec<common::FieldMatch>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let object = value
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("--rule: query and headers are key-to-match objects"))?;
    object
        .iter()
        .map(|(key, value)| {
            Ok(common::FieldMatch {
                key: key.clone(),
                value: Some(parse_string_match(value)?),
            })
        })
        .collect()
}

/// Reads one comparison: `{"exact"|"startsWith"|"regex": "..."}`, or a bare
/// string, which is the exact match people mean when they write one.
fn parse_string_match(value: &serde_json::Value) -> anyhow::Result<common::StringMatch> {
    if let Some(text) = value.as_str() {
        return Ok(common::StringMatch {
            op: common::StringMatchOp::Exact as i32,
            value: text.to_string(),
        });
    }
    let object = value
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("--rule: a match is a string or one comparator object"))?;
    if object.len() != 1 {
        anyhow::bail!("--rule: a match names exactly one of exact, startsWith or regex");
    }
    let (name, text) = object.iter().next().expect("one entry");
    let op = match name.as_str() {
        "exact" => common::StringMatchOp::Exact,
        "startsWith" => common::StringMatchOp::StartsWith,
        "regex" => common::StringMatchOp::Regex,
        other => anyhow::bail!("--rule: {other:?} is not exact, startsWith or regex"),
    };
    Ok(common::StringMatch {
        op: op as i32,
        value: text
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("--rule: a match pattern is a string"))?
            .to_string(),
    })
}

/// Renders one rule for `show`.
///
/// The plain case (one domain, one header, no matcher) keeps the spelling it
/// was written with, so a policy set with `--inject-header` reads back the way
/// it was typed. Anything a flag could not have expressed is rendered as the
/// rule it is.
pub fn describe_rule(rule: &common::RequestRule) -> (&'static str, String) {
    use common::request_rule::Action;

    if rule.r#match.is_none()
        && let Some(Action::SetHeaders(set)) = &rule.action
        && let [header] = set.headers.as_slice()
    {
        let mut text = format!("{}:{}={}", rule.domain, header.name, header.value);
        describe_rule_lifetime(rule, &mut text);
        return ("inject-header", text);
    }

    let mut text = rule.domain.clone();
    if let Some(matcher) = &rule.r#match {
        if let Some(path) = &matcher.path {
            text.push_str(&format!(" path{}", describe_match(path)));
        }
        if !matcher.methods.is_empty() {
            text.push_str(&format!(" method={}", matcher.methods.join(",")));
        }
        for entry in &matcher.query {
            text.push_str(&format!(" query[{}]{}", entry.key, describe_field(entry)));
        }
        for entry in &matcher.headers {
            text.push_str(&format!(" header[{}]{}", entry.key, describe_field(entry)));
        }
    }
    match &rule.action {
        Some(Action::SetHeaders(set)) => {
            let headers: Vec<String> = set
                .headers
                .iter()
                .map(|header| format!("{}={}", header.name, header.value))
                .collect();
            text.push_str(&format!(" -> set {}", headers.join(", ")));
        }
        Some(Action::Forward(forward)) => {
            text.push_str(&format!(" -> forward {}", forward.url));
            if !forward.secret.is_empty() {
                text.push_str(&format!(" (secret {})", forward.secret));
            }
        }
        None => text.push_str(" -> nothing"),
    }
    describe_rule_lifetime(rule, &mut text);
    ("rule", text)
}

/// The expiry and binding a rule carries, appended to its description.
fn describe_rule_lifetime(rule: &common::RequestRule, text: &mut String) {
    if rule.expires_at_unix_ms != 0 {
        text.push_str(&format!(
            " (expires at {})",
            rfc3339_from_unix_ms(rule.expires_at_unix_ms as i64)
        ));
    }
    if !rule.bound_sandbox_id.is_empty() {
        text.push_str(&format!(" (bound to {})", rule.bound_sandbox_id));
    }
}

fn describe_field(entry: &common::FieldMatch) -> String {
    match &entry.value {
        Some(value) => describe_match(value),
        None => "=?".to_string(),
    }
}

fn describe_match(value: &common::StringMatch) -> String {
    let op = match common::StringMatchOp::try_from(value.op) {
        Ok(common::StringMatchOp::Exact) => "=",
        Ok(common::StringMatchOp::StartsWith) => "^=",
        Ok(common::StringMatchOp::Regex) => "~=",
        _ => "?=",
    };
    format!("{op}{:?}", value.value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::unix_ms_now;
    use crate::parse::parse_duration_secs;

    #[test]
    fn a_network_flag_carries_its_membership_rules() {
        let specs = [
            "team".to_string(),
            "ops:alias=db,port=5432,port=8080,ingress=false,egress=false".to_string(),
        ];
        let memberships = super::parse_memberships(&specs, Some("web")).unwrap();
        assert_eq!(
            (
                memberships[0].network.as_str(),
                memberships[0].alias.as_str()
            ),
            ("team", "web")
        );
        assert!(memberships[0].is_ingress_allowed && memberships[0].is_egress_allowed);
        assert!(memberships[0].ingress_ports.is_empty());
        assert_eq!(memberships[1].alias, "db");
        assert_eq!(memberships[1].ingress_ports, vec![5432, 8080]);
        assert!(!memberships[1].is_ingress_allowed && !memberships[1].is_egress_allowed);
        for bad in [
            ":alias=x",
            "team:port=http",
            "team:ingress=no",
            "team:mtu=9000",
        ] {
            assert!(super::parse_memberships(&[bad.to_string()], None).is_err());
        }
    }

    #[test]
    fn ingress_flags_become_rules_and_read_back() {
        for spec in [
            "tcp/22",
            "tcp/25,587",
            "udp/27000-27015",
            "tcp/22@203.0.113.0/24",
            "icmp",
            "any/53",
        ] {
            let rule = parse_ingress_rule(spec).unwrap();
            assert_eq!(describe_ingress_rule(&rule), spec);
        }
        let rule = parse_ingress_rule("tcp/22,8000-8010@10.0.0.0/8,2001:db8::/32").unwrap();
        assert_eq!(rule.protocol, common::IngressProtocol::Tcp as i32);
        assert_eq!(rule.ports.len(), 2);
        assert_eq!(rule.ports[1].port_end, 8010);
        assert_eq!(rule.sources, vec!["10.0.0.0/8", "2001:db8::/32"]);
        for bad in ["", "sctp/1", "tcp/", "tcp/x", "icmp/1", "tcp/22@", "tcp/+1"] {
            assert!(
                parse_ingress_rule(bad).is_err(),
                "{bad:?} should be refused"
            );
        }
    }

    #[test]
    fn an_injection_splits_on_the_first_colon_and_equals() {
        let rule = parse_injection("api.example.com:Authorization=Bearer a=b:c").unwrap();
        assert_eq!(rule.domain, "api.example.com");
        // A flag that predates rules becomes the rule it always meant: this
        // domain, every request to it, this header.
        assert!(rule.r#match.is_none());
        let [header] = set_headers(&rule) else {
            panic!("expected one header");
        };
        assert_eq!(header.name, "Authorization");
        // The value keeps every separator after the first of each.
        assert_eq!(header.value, "Bearer a=b:c");
    }

    #[test]
    fn a_malformed_injection_is_refused_rather_than_guessed_at() {
        for bad in [
            "api.example.com",
            "api.example.com:Authorization",
            "Authorization=Bearer t",
            ":Name=v",
            "api.example.com:=v",
        ] {
            assert!(parse_injection(bad).is_err(), "{bad:?} should be refused");
        }
        // An empty value is a real instruction: send the header empty.
        assert_eq!(
            set_headers(&parse_injection("a.example:X-K=").unwrap())[0].value,
            ""
        );
    }

    fn flags(net: &str, inspect_tls: bool, inject: &[&str]) -> NetworkFlags {
        NetworkFlags {
            net: net.into(),
            allow_domains: vec![],
            allow_cidrs: vec![],
            allow_ports: vec![],
            deny_cidrs: vec!["10.0.0.0/8".into()],
            deny_domains: vec![],
            deny_ports: vec![],
            is_ipv6_denied: false,
            ingress: vec![],
            is_tls_inspected: inspect_tls,
            inject_headers: inject.iter().map(|s| (*s).to_string()).collect(),
            rules: vec![],
        }
    }

    #[test]
    fn deny_port_flags_become_port_rules() {
        let mut open = flags("open", false, &[]);
        open.deny_ports = vec![
            "tcp/25".into(),
            "tcp/465-587".into(),
            "5432@10.0.0.0/8,2001:db8::/32".into(),
            "udp/53@10.0.0.0/8".into(),
        ];
        open.is_ipv6_denied = true;
        let policy = network_policy(open).unwrap();
        assert!(policy.is_ipv6_denied);
        let rule =
            |protocol: common::PortProtocol, port, port_end, cidrs: &[&str]| common::PortRule {
                protocol: protocol as i32,
                port,
                port_end,
                cidrs: cidrs.iter().map(|c| (*c).to_string()).collect(),
            };
        assert_eq!(
            policy.deny_ports,
            vec![
                rule(common::PortProtocol::Tcp, 25, 0, &[]),
                rule(common::PortProtocol::Tcp, 465, 587, &[]),
                rule(
                    common::PortProtocol::Unspecified,
                    5432,
                    0,
                    &["10.0.0.0/8", "2001:db8::/32"]
                ),
                rule(common::PortProtocol::Udp, 53, 0, &["10.0.0.0/8"]),
            ]
        );
        // Read back in the spelling it was written in.
        let spelled: Vec<String> = policy.deny_ports.iter().map(describe_port_rule).collect();
        assert_eq!(
            spelled,
            [
                "tcp/25",
                "tcp/465-587",
                "5432@10.0.0.0/8,2001:db8::/32",
                "udp/53@10.0.0.0/8"
            ]
        );

        for bad in [
            "",
            "tcp/",
            "sctp/25",
            "tcp/25-",
            "-25",
            "+25",
            "25@",
            "25@10.0.0.0/8,",
            "tcp/a",
        ] {
            assert!(parse_port_rule(bad).is_err(), "{bad:?} should be refused");
        }
    }

    #[test]
    fn a_rule_carries_a_matcher_and_an_action() {
        let rule = parse_rule(
            r#"{"domain":"api.example.com",
                "match":{"path":{"startsWith":"/v1/"},"method":["GET","HEAD"],
                         "query":{"tenant":"acme"},
                         "headers":{"x-client":{"regex":"^cli/"}}},
                "setHeaders":{"Authorization":"Bearer t"}}"#,
        )
        .unwrap();
        assert_eq!(rule.domain, "api.example.com");
        let matcher = rule.r#match.as_ref().unwrap();
        assert_eq!(
            matcher.path.as_ref().unwrap().op,
            common::StringMatchOp::StartsWith as i32
        );
        assert_eq!(matcher.methods, vec!["GET", "HEAD"]);
        // A bare string is the exact match people mean when they write one.
        assert_eq!(matcher.query[0].key, "tenant");
        assert_eq!(
            matcher.query[0].value.as_ref().unwrap().op,
            common::StringMatchOp::Exact as i32
        );
        assert_eq!(
            matcher.headers[0].value.as_ref().unwrap().op,
            common::StringMatchOp::Regex as i32
        );
        assert_eq!(set_headers(&rule)[0].value, "Bearer t");

        let forwarding = parse_rule(
            r#"{"domain":"api.example.com","forward":{"url":"http://gate.internal:8080/","secret":"s"}}"#,
        )
        .unwrap();
        let Some(common::request_rule::Action::Forward(forward)) = &forwarding.action else {
            panic!("expected a forward rule");
        };
        assert_eq!(forward.url, "http://gate.internal:8080/");
        assert_eq!(forward.secret, "s");
    }

    /// A rule the caller did not quite write is a credential going somewhere
    /// they did not quite mean, so nothing here is guessed at.
    #[test]
    fn a_malformed_rule_is_refused_by_name() {
        for bad in [
            "not json",
            r#"["api.example.com"]"#,
            r#"{"setHeaders":{"A":"b"}}"#,
            r#"{"domain":"a.example"}"#,
            r#"{"domain":"a.example","setHeaders":{"A":"b"},"forward":{"url":"http://x/"}}"#,
            r#"{"domain":"a.example","forward":{"secret":"s"}}"#,
            r#"{"domain":"a.example","tranfsorm":{"A":"b"}}"#,
            r#"{"domain":"a.example","match":{"paht":"/v1"},"setHeaders":{"A":"b"}}"#,
            r#"{"domain":"a.example","match":{"path":{"beginsWith":"/v1"}},"setHeaders":{"A":"b"}}"#,
            r#"{"domain":"a.example","match":{"path":{"exact":"/a","regex":"b"}},"setHeaders":{"A":"b"}}"#,
            r#"{"domain":"a.example","setHeaders":{"A":1}}"#,
        ] {
            assert!(parse_rule(bad).is_err(), "{bad:?} should be refused");
        }
    }

    /// `--rule` is evaluated before `--inject-header`, because an injection
    /// carries no matcher and would otherwise shadow every rule after it.
    #[test]
    fn rules_come_before_injections() {
        let mut flags = flags("allowlist", true, &["api.example.com:X-Wide=w"]);
        flags.rules = vec![
            r#"{"domain":"api.example.com","match":{"path":"/v1"},"setHeaders":{"X-Narrow":"n"}}"#
                .to_string(),
        ];
        let policy = network_policy(flags).unwrap();
        assert_eq!(set_headers(&policy.rules[0])[0].name, "X-Narrow");
        assert_eq!(set_headers(&policy.rules[1])[0].name, "X-Wide");
    }

    #[test]
    fn a_rule_needs_inspection_like_an_injection_does() {
        let mut flags = flags("allowlist", false, &[]);
        flags.rules = vec![r#"{"domain":"a.example","forward":{"url":"http://g/"}}"#.to_string()];
        assert!(network_policy(flags).is_err());
    }

    /// The headers a set-headers rule sets, or a panic if it is not one.
    fn set_headers(rule: &common::RequestRule) -> &[common::HeaderValue] {
        match &rule.action {
            Some(common::request_rule::Action::SetHeaders(set)) => &set.headers,
            other => panic!("expected a set-headers rule, got {other:?}"),
        }
    }

    #[test]
    fn brokering_needs_inspection_and_some_egress() {
        let policy = network_policy(flags(
            "allowlist",
            true,
            &["api.example.com:Authorization=Bearer t"],
        ))
        .unwrap();
        assert_eq!(policy.rules.len(), 1);
        assert_eq!(policy.deny_cidrs, vec!["10.0.0.0/8".to_string()]);

        assert!(network_policy(flags("allowlist", false, &["a.example:X=1"])).is_err());
        assert!(network_policy(flags("none", true, &[])).is_err());
        // Open mode inspects the hosts its rules name.
        let open = network_policy(flags(
            "open",
            true,
            &["api.example.com:Authorization=Bearer t"],
        ))
        .unwrap();
        assert!(open.is_tls_inspected);
        assert_eq!(open.rules.len(), 1);
    }

    #[test]
    fn a_rule_can_expire() {
        let before = unix_ms_now();
        let rule = parse_rule(
            r#"{"domain":"api.example.com","setHeaders":{"Authorization":"Bearer t"},"expiresIn":"1h"}"#,
        )
        .unwrap();
        assert!(rule.expires_at_unix_ms >= before + 3_600_000);
        assert!(rule.expires_at_unix_ms <= unix_ms_now() + 3_600_000);

        let at = parse_rule(
            r#"{"domain":"api.example.com","setHeaders":{"A":"b"},"expiresAtUnixMs":1800000000000}"#,
        )
        .unwrap();
        assert_eq!(at.expires_at_unix_ms, 1_800_000_000_000);
        assert_eq!(
            parse_rule(r#"{"domain":"a.example","setHeaders":{"A":"b"}}"#)
                .unwrap()
                .expires_at_unix_ms,
            0
        );

        for bad in [
            r#"{"domain":"a.example","setHeaders":{"A":"b"},"expiresIn":"1w"}"#,
            r#"{"domain":"a.example","setHeaders":{"A":"b"},"expiresIn":0}"#,
            r#"{"domain":"a.example","setHeaders":{"A":"b"},"expiresIn":"1h","expiresAtUnixMs":1}"#,
        ] {
            assert!(parse_rule(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_duration_secs("90"), Some(90));
        assert_eq!(parse_duration_secs("15m"), Some(900));
        assert_eq!(parse_duration_secs("2d"), Some(172_800));
        assert_eq!(parse_duration_secs("h"), None);
    }

    /// `--net` defaults to `none`, so "no flags" and "deny everything" look
    /// identical unless something distinguishes them. On `fork` the difference
    /// is between inheriting the source's egress and silently removing it.
    #[test]
    fn an_untouched_flag_group_is_not_an_override() {
        let mut untouched = flags("none", false, &[]);
        untouched.deny_cidrs.clear();
        assert!(!untouched.is_stated());

        assert!(flags("open", false, &[]).is_stated());
        assert!(
            flags("none", false, &[]).is_stated(),
            "a deny_cidr was named"
        );

        let mut domains = flags("none", false, &[]);
        domains.deny_cidrs.clear();
        domains.allow_domains.push("pypi.org".into());
        assert!(domains.is_stated());

        let mut ports = flags("none", false, &[]);
        ports.deny_cidrs.clear();
        ports.deny_ports.push("tcp/25".into());
        assert!(ports.is_stated());

        let mut ipv6 = flags("none", false, &[]);
        ipv6.deny_cidrs.clear();
        ipv6.is_ipv6_denied = true;
        assert!(ipv6.is_stated());
    }
}
