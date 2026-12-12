//! Every public v3 route that asks a signer for a PQ signature first checks the coins the
//! request claims against the funding transactions (zips#45 "Signer checks" item 3,
//! wallet-testing-38).
//!
//! The check reads this crate's own source, so a new public signing route, such as one
//! that skips the funding check, fails here at run time rather than in a build.

const SOURCES: [&str; 2] = [
    include_str!("../src/v3/mod.rs"),
    include_str!("../src/v3/roles.rs"),
];

/// A function of the source: its name, whether it is `pub`, and its body without
/// whitespace.
struct Function {
    name: String,
    public: bool,
    body: String,
}

/// Every function with a body in `source`. Braces inside the body balance, which holds
/// for this crate's code, comments and format strings.
fn functions(source: &str) -> Vec<Function> {
    let mut found = vec![];
    let mut at = 0;
    while let Some(offset) = source[at..].find("fn ") {
        let start = at + offset;
        at = start + 3;
        if start > 0 && !source[..start].ends_with(char::is_whitespace) {
            continue;
        }
        let before = source[..start].trim_end();
        let name: String = source[at..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() {
            continue;
        }
        let Some(open) = source[at..].find(['{', ';']).map(|i| at + i) else {
            break;
        };
        if source.as_bytes()[open] == b';' {
            continue;
        }
        let mut depth = 0;
        let mut close = open;
        for (i, c) in source[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = open + i;
                        break;
                    }
                }
                _ => {}
            }
        }
        found.push(Function {
            name,
            public: before.ends_with("pub"),
            body: source[open..=close]
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect(),
        });
        at = close;
    }
    found
}

/// Whether `body` calls a signing method of the PQ section: `sign`, `sign_*` or `*signer`.
fn calls_pq_signer(body: &str) -> bool {
    body.match_indices("self.pq.").any(|(at, prefix)| {
        let method: String = body[at + prefix.len()..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        method == "sign" || method.starts_with("sign_") || method.ends_with("signer")
    })
}

#[test]
fn every_public_pq_signing_route_checks_the_funding_first() {
    let functions: Vec<_> = SOURCES.iter().flat_map(|s| functions(s)).collect();
    // A route signs if it calls a Signer of the PQ section, or another route that does.
    let mut signing: Vec<&str> = functions
        .iter()
        .filter(|f| calls_pq_signer(&f.body))
        .map(|f| f.name.as_str())
        .collect();
    loop {
        let more: Vec<&str> = functions
            .iter()
            .filter(|f| !signing.contains(&f.name.as_str()))
            .filter(|f| {
                signing
                    .iter()
                    .any(|name| f.body.contains(&format!("self.{name}(")))
            })
            .map(|f| f.name.as_str())
            .collect();
        if more.is_empty() {
            break;
        }
        signing.extend(more);
    }
    assert!(
        functions
            .iter()
            .any(|f| f.public && signing.contains(&f.name.as_str())),
        "the scan finds no public PQ signing route"
    );
    for function in functions.iter().filter(|f| f.public) {
        if signing.contains(&function.name.as_str()) {
            assert!(
                function.body.contains("self.verify_spent_coins("),
                "the public route `{}` requests PQ signatures without checking the \
                 claimed coins against the funding transactions",
                function.name
            );
        }
    }
}
