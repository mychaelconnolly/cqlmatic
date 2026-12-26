//! `check` accepts every search that a discovery run can ask for.
#[path = "support/tenant.rs"]
mod tenant;

use cqlmatic::{
    app,
    contracts::{CheckRequest, Outcome, Scope},
    discovery::{self, DiscoverRequest, DiscoveryDepth, Probe},
    inventory::{COUNT_SCOUT_QUERY, SCOUT_QUERY},
};
use serde_json::json;
use std::collections::BTreeMap;
use tenant::*;

/// A source with a rare kind, events without a kind, fields that occur only early in the day, and
/// names that need quotes or meet the names of the count columns.
fn busy(count: u64) -> Tenant {
    day(count, |minute| {
        let mut fields = vec![
            ("source.ip", "192.0.2.10"),
            ("events", "3"),
            ("custom kind", "one \"quoted\" * value"),
            ("Vendor.items[0].name", "synthetic"),
            ("#event.dataset", "synthetic.flow"),
        ];
        match minute {
            200..260 => fields.extend([("#event.kind", "alert"), ("rule.name", "Synthetic")]),
            300..310 => fields.push(("heartbeat.status", "ok")),
            _ => fields.push(("#event.kind", "event")),
        }
        fields
    })
}

/// The source without its events of the last 15 minutes.
fn quiet_end(count: u64) -> Tenant {
    let mut tenant = busy(count);
    tenant.0.truncate(1440 - 15);
    tenant
}

fn scope(repo: Option<&str>, type_: Option<&str>) -> Scope {
    Scope {
        repo: repo.map(Into::into),
        type_: type_.map(Into::into),
        event: None,
    }
}

/// What a search is, for the list of forms below.
fn form(r: &DiscoverRequest, p: &Probe) -> String {
    let window = if p.start == r.start {
        "whole"
    } else {
        "recent"
    };
    let filter = match p.kind.as_str() {
        "kind-fieldset" if p.query.contains("!=") => ", events without the kind",
        "value-sample" if p.query.contains("=") && p.query.contains("*") => ", events with a field",
        _ => "",
    };
    format!("{} {window}{filter}", p.kind)
}

#[test]
fn check_accepts_every_search_that_discovery_asks_for() {
    let mut searches = BTreeMap::<String, Vec<String>>::new();
    for source in [
        scope(Some(REPO), Some(TYPE)),
        scope(Some(REPO), None),
        scope(None, Some(TYPE)),
    ] {
        for cap in [Some(20), None] {
            for (tenant, census) in [(busy(100), true), (busy(1), false), (quiet_end(100), false)] {
                let mut r = request(cap);
                r.sources = vec![source.clone()];
                r.census = census;
                r.kind_fields = vec!["custom kind".into()];
                r.value_fields = vec!["events".into(), "rule.name".into(), "source.ip".into()];
                for p in tenant.searches(&r) {
                    searches.entry(form(&r, &p)).or_default().push(p.query);
                }
            }
        }
        let mut r = request(None);
        r.sources = vec![source.clone()];
        r.depth = DiscoveryDepth::SourcesOnly;
        for p in busy(1).searches(&r) {
            searches.entry(form(&r, &p)).or_default().push(p.query);
        }
        let quiet = discovery::quiet_census_query(&source).unwrap();
        searches.entry("quiet".into()).or_default().extend(quiet);
    }
    searches.insert("scout".into(), vec![SCOUT_QUERY.into()]);
    searches.insert("earlier scout".into(), vec![COUNT_SCOUT_QUERY.into()]);

    assert_eq!(
        searches.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "census whole",
            "earlier scout",
            "fieldset recent",
            "fieldset whole",
            "kind-fieldset whole",
            "kind-fieldset whole, events without the kind",
            "population recent",
            "population whole",
            "quiet",
            "record-kind-facet whole",
            "scout",
            "tag-batch recent",
            "tag-batch whole",
            "value-facet recent",
            "value-facet whole",
            "value-sample recent",
            "value-sample whole",
            "value-sample whole, events with a field",
            "volume whole",
            "volume-dataset whole",
        ]
    );
    for (form, queries) in &searches {
        for query in queries {
            let request = json!({"schema_version":1,"query":query});
            let request: CheckRequest = serde_json::from_value(request).unwrap();
            let result = app::check(request, None);
            let said: Vec<_> = result
                .diagnostics
                .iter()
                .map(|d| (&d.code, &d.message))
                .collect();
            assert_eq!(result.outcome, Outcome::Ready, "{form}: {query}\n{said:?}");
            let blocking = said
                .iter()
                .find(|(code, _)| app::BLOCKING_DEFECT_CODES.contains(&code.as_str()));
            assert!(blocking.is_none(), "{form}: {query}\n{blocking:?}");
        }
    }
}
