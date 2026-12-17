use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use laravel::Application;
use laravel::config::{Env, session::Driver};
use laravel::crypt::{Cipher, Encrypter};
use laravel::http::{Json, Request};
use laravel::testing::{MakesHttpRequests, TestResponse};
use laravel::validation::{
    Field, Rule, RuleError, Rules, Valid, ValidRequest, Validate, ValidatesRequest, ValidationRule,
};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize, Validate)]
struct Registration {
    #[validate(required, email)]
    email: String,
    age: u32,
    contacts: Option<Vec<Contact>>,
}

#[derive(Deserialize, Validate)]
struct Contact {
    #[validate(required, email, Available)]
    email: String,
}

struct Available;

impl ValidationRule for Available {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        if field.value.and_then(|value| value.as_str()) == Some("unavailable@example.com") {
            return Err(laravel::abort(429).into());
        }
        Ok(())
    }
}

impl ValidatesRequest for Registration {
    async fn authorize(request: &Request) -> laravel::Result<bool> {
        assert_eq!(request.is_precognitive(), request.is_attempting_precognition());
        Ok(request.header("deny").is_none())
    }

    async fn rules(&self, request: &Request, rules: Rules) -> laravel::Result<Rules> {
        let reserved = request.header("reserved").unwrap_or_default().to_owned();
        Ok(rules.field("email", [Rule::not_one_of([reserved])]))
    }
}

#[tokio::test]
async fn precognition_keeps_request_rules_when_another_field_cannot_decode() {
    let app = Application::configure()
        .replace_env(Env::default())
        .with_routing(|routing, _| {
            routing.api(|route| {
                route
                    .post("/users", |_: Valid<Registration>| async { "saved" })
                    .precognitive();
            });
        })
        .create();

    for age in ["34", "bad", ""] {
        app.post("/api/users")
            .precognitive()
            .header("precognition-validate-only", "email")
            .header("reserved", "admin@example.com")
            .json(json!({"email": "admin@example.com", "age": age}))
            .await
            .assert_status(422)
            .assert_invalid(&["email"])
            .assert_valid(&["age"])
            .assert_header_missing("precognition-success");
    }
}

#[tokio::test]
async fn precognition_selects_checks_before_the_action_runs() {
    let writes = Arc::new(AtomicUsize::new(0));
    let count = writes.clone();
    let app = Application::configure()
        .replace_env(Env::default())
        .with_routing(move |routing, _| {
            routing.api(move |route| {
                route
                    .post("/users", move |_: Valid<Registration>| async move {
                        count.fetch_add(1, Ordering::Relaxed);
                        "saved"
                    })
                    .precognitive();
                route.post("/plain", || async { "saved" });
            });
        })
        .create();
    let input = json!({
        "email": "a@example.com",
        "age": "bad",
        "contacts": [{"email": "bad"}, {"email": "bad"}],
    });
    let only = "precognition-validate-only";
    for fields in ["email", "", "contacts.*", "unknown"] {
        app.post("/api/users")
            .precognitive()
            .header(only, fields)
            .json(&input)
            .await
            .assert_successful_precognition()
            .assert_header("vary", "Precognition")
            .assert_nothing_reported();
    }
    app.post("/api/users")
        .precognitive()
        .header(only, "contacts.*.email")
        .json(&input)
        .await
        .assert_status(422)
        .assert_invalid(&["contacts.0.email", "contacts.1.email"])
        .assert_valid(&["age"])
        .assert_header("precognition", "true")
        .assert_header_missing("precognition-success");
    app.post("/api/users")
        .precognitive()
        .header(only, "age,contacts.1.email")
        .json(&input)
        .await
        .assert_status(422)
        .assert_invalid(&["age", "contacts.1.email"])
        .assert_valid(&["contacts.0.email"]);
    app.post("/api/users")
        .precognitive()
        .header("deny", "true")
        .json(&input)
        .await
        .assert_status(403)
        .assert_header("precognition", "true")
        .assert_header_missing("precognition-success");
    app.post("/api/plain")
        .precognitive()
        .await
        .assert_status(400)
        .assert_header_missing("precognition");
    app.post("/api/users")
        .header(only, "email")
        .json(&input)
        .await
        .assert_status(422)
        .assert_invalid(&["age"]);

    let unavailable = json!({
        "email": "a@example.com",
        "age": 34,
        "contacts": [{"email": "unavailable@example.com"}],
    });
    app.post("/api/users")
        .precognitive()
        .header(only, "email")
        .json(&unavailable)
        .await
        .assert_successful_precognition();
    app.post("/api/users")
        .precognitive()
        .json(unavailable)
        .await
        .assert_status(429)
        .assert_header("precognition", "true");

    let valid = json!({"email": "a@example.com", "age": 34});
    app.post("/api/users")
        .precognitive()
        .json(&valid)
        .await
        .assert_successful_precognition();
    assert_eq!(writes.load(Ordering::Relaxed), 0);
    app.post("/api/users")
        .json(valid)
        .await
        .assert_ok()
        .assert_header_missing("precognition")
        .assert_header("vary", "Precognition");
    assert_eq!(writes.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn precognition_preserves_flash_and_skips_handlers_in_a_group() {
    let app = Application::configure()
        .replace_env(Env::default())
        .with_config(|config, _| {
            config.app.key = Some(Encrypter::generate_key(Cipher::Aes256Cbc));
            config.session.driver = Driver::Memory;
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/start", |request: Request| async move {
                    request.session().unwrap().flash("notice", "saved");
                });
                route.precognitive().group(|route| {
                    route.post("/edit", |_: ValidRequest<Registration>| async { "saved" });
                    route.post("/empty", || async { "ran" });
                    route.delete("/users", || async { "deleted" });
                });
                route.get("/notice", |request: Request| async move {
                    Json(request.session().unwrap().get::<String>("notice"))
                });
            });
        })
        .create();
    let start = app.get("/start").await;
    start.assert_cookie_present("XSRF-TOKEN");
    app.post("/edit")
        .with_cookies_from(&start)
        .precognitive()
        .header("sec-fetch-site", "cross-site")
        .await
        .assert_status(403)
        .assert_header("x-csrf-error", "token-mismatch");
    app.post("/edit")
        .with_cookies_from(&start)
        .header("precognition", "true")
        .form([("email", "bad")])
        .await
        .assert_status(422)
        .assert_cookie_missing("XSRF-TOKEN")
        .assert_invalid(&["email", "age"]);
    app.post("/edit")
        .with_cookies_from(&start)
        .precognitive()
        .header("precognition-validate-only", "email")
        .form([("email", "a@example.com")])
        .await
        .assert_cookie_missing("XSRF-TOKEN")
        .assert_successful_precognition();
    app.post("/empty")
        .with_cookies_from(&start)
        .precognitive()
        .await
        .assert_successful_precognition();
    app.delete("/users?email=bad")
        .with_cookies_from(&start)
        .precognitive()
        .await
        .assert_status(400)
        .assert_header_missing("precognition-success");
    app.get("/notice")
        .with_cookies_from(&start)
        .await
        .assert_json(json!("saved"));
}

#[tokio::test]
async fn precognition_handles_large_wildcard_validate_only_headers() {
    #[derive(serde::Deserialize, laravel::validation::Validate)]
    #[validate(anyone)]
    struct ItemForm {
        #[validate(required, email)]
        email: String,
    }

    let app = Application::configure()
        .replace_env(Env::default())
        .with_routing(|routing, _| {
            routing.api(|route| {
                route
                    .post("/items", |Valid(form): Valid<ItemForm>| async move { form.email })
                    .precognitive();
            });
        })
        .create();

    let header = (0..2_000)
        .map(|i| format!("items.*.field_{i}"))
        .chain(std::iter::once("email".to_owned()))
        .collect::<Vec<_>>()
        .join(",");

    app.post("/api/items")
        .precognitive()
        .header("precognition-validate-only", &header)
        .json(json!({ "email": "not-an-email" }))
        .await
        .assert_status(422)
        .assert_invalid(&["email"]);
}

#[tokio::test]
async fn precognition_checks_each_field_in_time_that_doesnt_grow_with_the_header() {
    #[derive(Deserialize, Validate)]
    #[validate(anyone)]
    struct TagList {
        #[validate(each(max_length(50)))]
        tags: Vec<String>,
    }

    let app = Application::configure()
        .replace_env(Env::default())
        .with_routing(|routing, _| {
            routing.api(|route| {
                route
                    .post("/tags", |_: Valid<TagList>| async { "saved" })
                    .precognitive();
            });
        })
        .create();
    let body = json!({ "tags": vec!["x"; 20_000] });
    // The field the items match comes last, after 4,000 that they don't.
    let many = (0..4_000)
        .map(|i| format!("field_{i}"))
        .chain(std::iter::once("tags.*".to_owned()))
        .collect::<Vec<_>>()
        .join(",");

    let mut took = Vec::new();
    for header in ["tags.*", many.as_str()] {
        let start = Instant::now();
        app.post("/api/tags")
            .precognitive()
            .header("precognition-validate-only", header)
            .json(&body)
            .await
            .assert_successful_precognition();
        took.push(start.elapsed());
    }

    // Each of the 20,000 items used to be checked against every field the header lists in turn.
    let (one, all) = (took[0], took[1]);
    assert!(
        all < one * 10 + Duration::from_secs(1),
        "checking 20,000 items against 4,001 fields took {all:?}, against one {one:?}"
    );
}

#[tokio::test]
async fn precognition_refuses_a_validate_only_header_too_large_to_index() {
    #[derive(Deserialize, Validate)]
    #[validate(anyone)]
    struct Item {
        #[validate(required)]
        name: String,
    }

    let app = Application::configure()
        .replace_env(Env::default())
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.post("/items", |_: Valid<Item>| async { "saved" }).precognitive();
            });
        })
        .create();

    let longest = format!("name,{}", "a".repeat(64 * 1024 - 5));
    let mixed = std::iter::once("name".to_owned())
        .chain((0..32).map(|i| format!("n{i}*e")))
        .collect::<Vec<_>>()
        .join(",");
    // With the root and `name`, the header names 4,096 paths, counting the parents of each.
    let deepest = format!("name,{}", vec!["a"; 4_094].join("."));
    for header in [longest.as_str(), mixed.as_str(), deepest.as_str()] {
        app.post("/api/items")
            .precognitive()
            .header("precognition-validate-only", header)
            .json(json!({ "name": "" }))
            .await
            .assert_status(422)
            .assert_invalid(&["name"]);
    }

    let too_long = format!("{longest}b");
    let too_mixed = format!("{mixed},n32*e");
    let too_deep = format!("{deepest}.a");
    let dots = ".".repeat(64 * 1024);
    for header in [too_long, too_mixed, too_deep, dots] {
        app.post("/api/items")
            .precognitive()
            .header("precognition-validate-only", &header)
            .json(json!({ "name": "" }))
            .await
            .assert_status(400);
    }
}

#[tokio::test]
async fn precognition_keeps_a_lists_bail_for_the_items_it_selects() {
    static LOOKUPS: AtomicUsize = AtomicUsize::new(0);

    /// Stands in for a rule that queries the database for each value.
    struct Lookup;

    impl ValidationRule for Lookup {
        async fn validate(&self, _field: &Field<'_>) -> Result<(), RuleError> {
            LOOKUPS.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    #[derive(Deserialize, Validate)]
    #[validate(anyone)]
    struct Invites {
        #[validate(bail, max_items(10), each(Lookup))]
        emails: Vec<String>,
    }

    #[derive(Deserialize, Validate)]
    struct Invitee {
        #[validate(Lookup)]
        email: String,
    }

    #[derive(Deserialize, Validate)]
    #[validate(anyone)]
    struct Invitees {
        #[validate(bail, max_items(10))]
        invitees: Vec<Invitee>,
    }

    let app = Application::configure()
        .replace_env(Env::default())
        .with_routing(|routing, _| {
            routing.api(|route| {
                route
                    .post("/invites", |_: Valid<Invites>| async { "saved" })
                    .precognitive();
                route
                    .post("/invitees", |_: Valid<Invitees>| async { "saved" })
                    .precognitive();
            });
        })
        .create();
    let emails: Vec<String> = (0..5_000).map(|i| format!("user{i}@example.com")).collect();
    let invitees: Vec<Value> = emails.iter().map(|email| json!({ "email": email })).collect();

    for (uri, list, input, items) in [
        ("/api/invites", "emails", json!({ "emails": emails }), "emails.*"),
        (
            "/api/invitees",
            "invitees",
            json!({ "invitees": invitees }),
            "invitees.*.email",
        ),
    ] {
        app.post(uri)
            .header("accept", "application/json")
            .json(&input)
            .await
            .assert_status(422)
            .assert_invalid(&[list]);
        assert_eq!(LOOKUPS.swap(0, Ordering::Relaxed), 0, "a full submission of {uri}");

        // As in the full submission, no item is checked, and the list's error takes their place.
        let response = app
            .post(uri)
            .precognitive()
            .header("precognition-validate-only", items)
            .json(&input)
            .await;
        assert_eq!(
            reported(&response).into_keys().collect::<Vec<_>>(),
            [list],
            "{items} on {uri}"
        );
        assert_eq!(LOOKUPS.swap(0, Ordering::Relaxed), 0, "{items} on {uri}");
    }

    // A full submission reports nothing for an item of a list it stopped at, even one it couldn't
    // read, and neither does Precognition, which reports only the list.
    let mut unreadable: Vec<Value> = emails.iter().map(|email| json!(email)).collect();
    unreadable[4] = json!(5);
    let full = app
        .post("/api/invites")
        .header("accept", "application/json")
        .json(json!({ "emails": unreadable }))
        .await;
    assert_eq!(reported(&full).into_keys().collect::<Vec<_>>(), ["emails"]);
    let precognition = app
        .post("/api/invites")
        .precognitive()
        .header("precognition-validate-only", "emails.*")
        .json(json!({ "emails": unreadable }))
        .await;
    assert_eq!(reported(&precognition), reported(&full));

    app.post("/api/invites")
        .precognitive()
        .header("precognition-validate-only", "emails.*")
        .json(json!({ "emails": ["a@example.com", "b@example.com", "c@example.com"] }))
        .await
        .assert_successful_precognition();
    assert_eq!(
        LOOKUPS.load(Ordering::Relaxed),
        3,
        "a list within its limit checks every item"
    );
}

#[tokio::test]
async fn precognition_checks_selected_items_whatever_their_lists_other_rules_say() {
    #[derive(Deserialize, Validate)]
    #[validate(anyone)]
    struct Poll {
        #[validate(bail, min_items(2))]
        options: Vec<PollOption>,
        #[validate(bail, min_items(2), each(min_length(3)))]
        tags: Vec<String>,
        #[validate(max_items(1), each(min_length(3)))]
        notes: Vec<String>,
    }

    #[derive(Deserialize, Validate)]
    struct PollOption {
        #[validate(min_length(3))]
        label: String,
    }

    let app = Application::configure()
        .replace_env(Env::default())
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.post("/polls", |_: Valid<Poll>| async { "saved" }).precognitive();
            });
        })
        .create();
    let input = json!({ "options": [{ "label": "a" }], "tags": ["a"], "notes": ["a", "b"] });

    // Under `bail`, a list's failure stops a full submission before its items.
    let full = app
        .post("/api/polls")
        .header("accept", "application/json")
        .json(&input)
        .await;
    assert_eq!(
        reported(&full).into_keys().collect::<Vec<_>>(),
        ["notes", "notes.0", "notes.1", "options", "tags"]
    );

    // Precognition runs only the rules of the fields it selects, so it reports an item's errors while
    // the user is still adding items. Only a list over its `max_items` with `bail` stops it.
    for (fields, expected) in [
        ("options.0.label", &["options.0.label"][..]),
        ("options.*.label,tags.*", &["options.0.label", "tags.0"]),
        ("notes.*", &["notes.0", "notes.1"]),
    ] {
        let response = app
            .post("/api/polls")
            .precognitive()
            .header("precognition-validate-only", fields)
            .json(&input)
            .await;
        assert_eq!(
            reported(&response).into_keys().collect::<Vec<_>>(),
            expected,
            "{fields}"
        );
    }
}

/// The errors a response reports, by field, or none when it isn't a `422`.
fn reported(response: &TestResponse) -> BTreeMap<String, Value> {
    if response.status() != 422 {
        return BTreeMap::new();
    }
    let errors = response.json()["errors"].as_object().cloned().unwrap_or_default();
    errors.into_iter().collect()
}

#[tokio::test]
async fn precognition_reports_what_a_full_submission_reports_below_list_limits() {
    // The lists here have no rules but `bail` and `max_items`, which Precognition applies as a full
    // submission does: for the fields a request selects, it reports what the full submission does,
    // and where the full submission stops at a list above them, the list's error.
    #[derive(Deserialize, Validate)]
    #[validate(anyone)]
    struct Order {
        #[validate(required)]
        name: String,
        #[validate(bail, max_items(2), each(min_length(3)))]
        tags: Vec<String>,
        #[validate(max_items(2), each(min_length(3)))]
        notes: Vec<String>,
        #[validate(bail, max_items(2))]
        lines: Vec<Line>,
    }

    #[derive(Deserialize, Validate)]
    struct Line {
        #[validate(min_length(3))]
        sku: String,
        #[validate(bail, max_items(1), each(min_length(2)))]
        codes: Vec<String>,
    }

    /// Whether the comma-separated `fields` select `path`, or with `below`, a field below it, where
    /// `*` stands for one whole segment.
    fn selects(fields: &str, path: &str, below: bool) -> bool {
        fields.split(',').any(|field| {
            let (mut field, mut path) = (field.split('.'), path.split('.'));
            loop {
                match (field.next(), path.next()) {
                    (None, None) => return !below,
                    (Some(_), None) => return below,
                    (Some("*"), Some(segment)) if !segment.is_empty() => {}
                    (Some(expected), Some(segment)) if expected == segment => {}
                    _ => return false,
                }
            }
        })
    }

    let app = Application::configure()
        .replace_env(Env::default())
        .with_routing(|routing, _| {
            routing.api(|route| {
                route
                    .post("/orders", |_: Valid<Order>| async { "saved" })
                    .precognitive();
            });
        })
        .create();

    let line = |sku: &str, codes: &[&str]| json!({ "sku": sku, "codes": codes });
    let orders = [
        json!({ "name": "Order", "tags": ["abc"], "notes": ["abc"], "lines": [line("abc", &["ab"])] }),
        json!({
            "name": "Order",
            "tags": ["a", "b", "c"],
            "notes": ["a", "b", "c"],
            "lines": [line("a", &["a", "b"]), line("a", &["a", "b"]), line("a", &["a", "b"])],
        }),
        json!({
            "name": "",
            "tags": ["a"],
            "notes": ["a"],
            "lines": [line("a", &["a", "b"]), line("abcd", &["a"])],
        }),
    ];
    let selections = [
        "name",
        "tags",
        "tags.*",
        "tags.0",
        "notes.*",
        "lines",
        "lines.*",
        "lines.*.sku",
        "lines.0.codes.*",
        "lines.*.codes",
        "lines.*.codes.*",
        "name,tags.*,notes.*,lines.*.sku",
        "unknown",
    ];
    let cases = orders.iter().flat_map(|order| {
        selections
            .iter()
            .map(move |&fields| ("/api/orders", order.clone(), fields))
    });

    // The lists declared with `bail`, which a full submission stops at when they have too many items.
    let stops_at = |path: &str| path == "tags" || path == "lines" || selects("lines.*.codes", path, false);

    for (uri, input, fields) in cases {
        let full = app.post(uri).header("accept", "application/json").json(&input).await;
        let expected: BTreeMap<_, _> = reported(&full)
            .into_iter()
            .filter(|(path, _)| selects(fields, path, false) || (stops_at(path) && selects(fields, path, true)))
            .collect();
        let precognition = app
            .post(uri)
            .precognitive()
            .header("precognition-validate-only", fields)
            .json(&input)
            .await;
        assert_eq!(reported(&precognition), expected, "{fields} on {uri} with {input}");
    }
}
