use std::net::IpAddr;

use proptest::prelude::*;
use rustynail_common::{ACTION_ALLOW, ACTION_DENY, ACTION_REJECT, ZONE_NODE, ZONE_UNKNOWN};

use crate::{
    model::{Action, Policy, Rule, Zone},
    *,
};

fn pkt(src: &str, dst: &str, proto: u8, sport: u16, dport: u16, zin: u8, zout: u8) -> PacketMeta {
    PacketMeta {
        src: addr16(src.parse::<IpAddr>().unwrap()),
        dst: addr16(dst.parse::<IpAddr>().unwrap()),
        proto,
        has_ports: proto == 6 || proto == 17,
        sport,
        dport,
        in_zone: zin,
        out_zone: zout,
    }
}

const SAMPLE: &str = r#"
[settings]
admin_sources = ["10.10.0.0/24"]

[[zone]]
name = "lan"
subnets = ["10.10.0.0/24"]

[[zone]]
name = "wan"
interfaces = ["eth1"]

[[masquerade]]
out_zone = "wan"

[[port_forward]]
in_zone = "wan"
proto = "tcp"
port = 8080
to = "10.10.0.10"
to_port = 80

[[rule]]
name = "no telnet"
action = "reject"
proto = "tcp"
dport = ["23"]

[[rule]]
id = 20
name = "web out"
action = "allow"
in_zone = ["lan"]
out_zone = ["wan"]
proto = "tcp"
dport = ["80", "443", "8000-8100"]

[[rule]]
name = "ping"
action = "allow"
proto = "icmp"

[[rule]]
name = "block bad net"
action = "deny"
src = ["10.10.0.128/25"]
"#;

#[test]
fn sample_policy_compiles_and_matches() {
    let p = Policy::from_toml(SAMPLE).unwrap();
    let c = compile(&p).unwrap();
    let lan = c.zone_ids["lan"];
    let wan = c.zone_ids["wan"];
    // port forward rule comes first
    assert_eq!(c.rules[0].id, crate::model::IMPLICIT_ID_BASE);
    let cases = [
        (
            pkt("10.10.0.5", "1.1.1.1", 6, 4000, 443, lan, wan),
            Some((ACTION_ALLOW, 20)),
        ),
        (
            pkt("10.10.0.5", "1.1.1.1", 6, 4000, 8050, lan, wan),
            Some((ACTION_ALLOW, 20)),
        ),
        (pkt("10.10.0.5", "1.1.1.1", 6, 4000, 8101, lan, wan), None),
        (
            pkt("10.10.0.5", "1.1.1.1", 6, 4000, 23, lan, wan),
            Some((ACTION_REJECT, p.rules[0].effective_id())),
        ),
        (
            pkt("10.10.0.5", "1.1.1.1", 1, 0, 0, lan, wan),
            Some((ACTION_ALLOW, p.rules[2].effective_id())),
        ),
        (
            pkt("10.10.0.200", "1.1.1.1", 17, 1, 53, lan, wan),
            Some((ACTION_DENY, p.rules[3].effective_id())),
        ),
        (
            pkt("1.2.3.4", "10.20.0.2", 6, 1, 8080, wan, ZONE_NODE),
            Some((ACTION_ALLOW, crate::model::IMPLICIT_ID_BASE)),
        ),
        (
            pkt("1.2.3.4", "10.20.0.2", 6, 1, 8080, ZONE_UNKNOWN, ZONE_NODE),
            None,
        ),
        // web rule needs both zones
        (pkt("10.10.0.5", "1.1.1.1", 6, 4000, 443, wan, lan), None),
    ];
    for (p_, want) in cases {
        assert_eq!(reference_eval(&c.rules, &p_), want, "reference {p_:?}");
        assert_eq!(c.lookup(&p_), want, "compiled {p_:?}");
    }
}

#[test]
fn canonical_form_round_trips() {
    let p = Policy::from_toml(SAMPLE).unwrap();
    let json = p.canonical_json();
    let back = Policy::from_canonical(&json, &p.hash()).unwrap();
    assert_eq!(back, p);
    // TOML round trip keeps the identity (the node stores policies as TOML).
    let again = Policy::from_toml(&p.to_toml()).unwrap();
    assert_eq!(again.hash(), p.hash());
    assert!(Policy::from_canonical(&json, "00").is_err());
}

#[test]
fn rejects_bad_policies() {
    let bad = [
        "[[rule]]\nname='a'\naction='allow'\ndport=['80']\n", // ports without proto
        "[[rule]]\nname='a'\naction='allow'\nin_zone=['x']\n", // unknown zone
        "[[rule]]\nname='a'\naction='allow'\nin_zone=['node']\n", // node as in zone
        "[[rule]]\nname='a'\naction='allow'\n[[rule]]\nname='a'\naction='deny'\n", // duplicate name
        "[[rule]]\nname='a'\naction='allow'\nproto='tcp'\ndport=['90-80']\n", // reversed range
        "[[zone]]\nname='node'\n",
        "[[rule]]\nname='a'\naction='maybe'\n",
        "[[rule]]\nname='a'\naction='allow'\nbogus=1\n",
    ];
    for b in bad {
        assert!(Policy::from_toml(b).is_err(), "should reject: {b}");
    }
}

#[test]
fn empty_policy_matches_nothing() {
    let c = compile(&Policy::default()).unwrap();
    assert_eq!(c.lookup(&pkt("10.0.0.1", "10.0.0.2", 6, 1, 2, 2, 3)), None);
}

#[test]
fn ipv4_and_ipv6_any_are_distinct() {
    let p = Policy {
        rules: vec![Rule {
            id: Some(1),
            name: "v4 only".into(),
            action: Action::Allow,
            in_zone: vec![],
            out_zone: vec![],
            src: vec!["0.0.0.0/0".parse().unwrap()],
            dst: vec![],
            proto: None,
            sport: vec![],
            dport: vec![],
        }],
        ..Default::default()
    };
    let c = compile(&p).unwrap();
    assert!(c.lookup(&pkt("192.0.2.1", "10.0.0.1", 17, 1, 2, 0, 0)).is_some());
    assert!(
        c.lookup(&pkt("2001:db8::1", "10.0.0.1", 17, 1, 2, 0, 0))
            .is_none()
    );
}

// ---------------------------------------------------------------- property test

const NETS: &[&str] = &[
    "0.0.0.0/0",
    "10.0.0.0/8",
    "10.1.0.0/16",
    "10.1.2.0/24",
    "10.1.2.3/32",
    "192.168.0.0/16",
    "::/0",
    "fd00::/8",
    "10.1.2.128/25",
];
const ADDRS: &[&str] = &[
    "10.1.2.3",
    "10.1.2.4",
    "10.1.2.200",
    "10.1.9.9",
    "10.9.9.9",
    "192.168.1.1",
    "8.8.8.8",
    "fd00::1",
    "2001:db8::1",
];
const PORTS: &[u16] = &[
    0, 1, 22, 79, 80, 81, 443, 999, 1000, 1500, 2000, 2001, 65534, 65535,
];
const RANGES: &[&str] = &[
    "22",
    "80",
    "443",
    "1000-2000",
    "0-79",
    "65535",
    "80-443",
    "1-65535",
];

fn arb_rule(i: usize) -> impl Strategy<Value = Rule> {
    (
        prop_oneof![Just(Action::Allow), Just(Action::Deny), Just(Action::Reject)],
        prop::collection::vec(prop::sample::select(NETS), 0..3),
        prop::collection::vec(prop::sample::select(NETS), 0..3),
        prop::option::of(prop::sample::select(&["tcp", "udp", "icmp", "any", "47"][..])),
        prop::collection::vec(prop::sample::select(RANGES), 0..3),
        prop::collection::vec(prop::sample::select(RANGES), 0..3),
        prop::collection::vec(prop::sample::select(&["a", "b", "c"][..]), 0..3),
        prop::collection::vec(prop::sample::select(&["a", "b", "c", "node"][..]), 0..3),
    )
        .prop_map(move |(action, src, dst, proto, sp, dp, zi, zo)| {
            let ports_ok = matches!(proto, Some("tcp") | Some("udp"));
            Rule {
                id: Some(i as u32 + 1),
                name: format!("r{i}"),
                action,
                in_zone: zi.into_iter().map(String::from).collect(),
                out_zone: zo.into_iter().map(String::from).collect(),
                src: src.into_iter().map(|s| s.parse().unwrap()).collect(),
                dst: dst.into_iter().map(|s| s.parse().unwrap()).collect(),
                proto: proto.map(String::from),
                sport: if ports_ok {
                    sp.into_iter().map(String::from).collect()
                } else {
                    vec![]
                },
                dport: if ports_ok {
                    dp.into_iter().map(String::from).collect()
                } else {
                    vec![]
                },
            }
        })
}

fn arb_policy() -> impl Strategy<Value = Policy> {
    (0usize..60).prop_flat_map(|n| {
        let rules: Vec<_> = (0..n).map(arb_rule).collect();
        rules.prop_map(|rules| Policy {
            zones: ["a", "b", "c"]
                .iter()
                .map(|n| Zone {
                    name: n.to_string(),
                    interfaces: vec![],
                    subnets: vec![],
                })
                .collect(),
            rules,
            ..Default::default()
        })
    })
}

fn arb_packet() -> impl Strategy<Value = PacketMeta> {
    (
        prop::sample::select(ADDRS),
        prop::sample::select(ADDRS),
        prop::sample::select(&[1u8, 6, 17, 47][..]),
        prop::sample::select(PORTS),
        prop::sample::select(PORTS),
        0u8..6,
        0u8..6,
    )
        .prop_map(|(s, d, proto, sp, dp, zi, zo)| pkt(s, d, proto, sp, dp, zi, zo))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]
    #[test]
    fn compiled_tables_agree_with_reference(policy in arb_policy(), packets in prop::collection::vec(arb_packet(), 64)) {
        let c = compile(&policy).unwrap();
        for p in &packets {
            prop_assert_eq!(c.lookup(p), reference_eval(&c.rules, p), "packet {:?}", p);
        }
    }
}
