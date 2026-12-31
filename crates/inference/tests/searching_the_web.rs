//! A search of the web a provider makes for its model's answer, on each wire that has one:
//! what is asked, what is read of the answer, and what each search costs.

use oath_core::context::{ContextAuthority, SemanticContext, SemanticMessage, SemanticRole};
use oath_core::ids::{ContextManifestId, InvocationId};
use oath_core::inference::{FinishReason, ReasoningIntensity};
use oath_inference::contract::{InferenceOutputItem, InferenceRequest};
use oath_inference::search::{Near, Searches, Searching};
use oath_inference::{ErrorClass, InferenceResult};
use serde_json::{Value, json};

use crate::files_sent::{adapter, path};
use crate::support::{Reply, Server};

fn request(searching: Searching) -> InferenceRequest {
    InferenceRequest::new(
        InvocationId::generate(),
        SemanticContext::new(
            ContextManifestId::generate(),
            vec![SemanticMessage::text(
                SemanticRole::CurrentUser,
                ContextAuthority::ActiveTaskState,
                "is rust 2.0 out",
            )],
        ),
        ReasoningIntensity::Off,
    )
    .searching(Some(searching))
}

fn three() -> Searching {
    Searching {
        most: 3,
        ..Searching::default()
    }
}

fn searched(id: &str, query: &str, address: &str) -> [Value; 2] {
    [
        json!({ "type": "server_tool_use", "id": id, "name": "web_search",
                "input": { "query": query } }),
        json!({ "type": "web_search_tool_result", "tool_use_id": id, "content": [
            { "type": "web_search_result", "url": address, "title": "Rust 2.0",
              "encrypted_content": "sealed", "page_age": "April 30, 2026" }] }),
    ]
}

fn message(content: &[Value], stop: &str, searches: u32) -> Reply {
    Reply::new(
        200,
        json!({ "id": "m", "type": "message", "role": "assistant", "content": content,
                "stop_reason": stop, "usage": { "input_tokens": 9, "output_tokens": 5,
                "server_tool_use": { "web_search_requests": searches } } }),
        "request-id",
        "r",
    )
}

fn text(result: &InferenceResult) -> &str {
    match result.items.as_slice() {
        [InferenceOutputItem::AssistantText { text }] => text,
        other => panic!("{other:?}"),
    }
}

// Each provider is asked in its own words for no more searches than it may make, near its
// person and within the sites they gave, and for every page with what stands on it.
#[tokio::test]
async fn a_search_is_asked_for_as_each_provider_takes_it() {
    let near = Near {
        country: Some("DE".to_owned()),
        timezone: Some("Europe/Berlin".to_owned()),
        ..Near::default()
    };
    let told = json!({ "type": "approximate", "country": "DE", "timezone": "Europe/Berlin" });
    let kept = Searching {
        sites: vec!["rust-lang.org".to_owned()],
        near: Some(near),
        ..three()
    };
    let left_out = Searching {
        not_sites: vec!["example.com".to_owned()],
        ..three()
    };

    let server = Server::start(message(&[], "end_turn", 0), path("anthropic")).await;
    for searching in [&kept, &left_out] {
        let asked = request(searching.clone());
        adapter("anthropic", &server.url)
            .invoke(asked)
            .await
            .unwrap();
    }
    let sent = server.requests();
    assert_eq!(
        sent[0].body["tools"],
        json!([{ "type": "web_search_20250305", "name": "web_search", "max_uses": 3,
                 "allowed_domains": ["rust-lang.org"], "user_location": told }])
    );
    assert_eq!(
        sent[1].body["tools"][0]["blocked_domains"],
        json!(["example.com"])
    );

    let done = json!({ "id": "r", "status": "completed", "output": [], "usage": {} });
    let server = Server::start(Reply::new(200, done, "x-request-id", "r"), path("openai")).await;
    for searching in [&kept, &left_out] {
        let asked = request(searching.clone());
        adapter("openai", &server.url).invoke(asked).await.unwrap();
    }
    let sent = server.requests();
    assert_eq!(
        sent[0].body["tools"],
        json!([{ "type": "web_search", "filters": { "allowed_domains": ["rust-lang.org"] },
                 "user_location": told }])
    );
    assert_eq!(sent[0].body["tool_choice"], "required");
    assert_eq!(sent[0].body["max_tool_calls"], 3);
    assert_eq!(
        sent[0].body["include"],
        json!(["web_search_call.action.sources", "web_search_call.results"])
    );
    assert_eq!(
        sent[1].body["tools"][0]["filters"],
        json!({ "blocked_domains": ["example.com"] })
    );
}

// What was found comes back with who said it: the words looked for, each page with its age and
// what stands on it, and each statement with its own pages; and the searches are counted.
#[tokio::test]
async fn an_answer_says_what_was_searched_for_and_found() {
    let mut content = searched("s1", "rust 2.0 release", "https://blog.rust-lang.org/2").to_vec();
    content.extend([
        json!({ "type": "text", "text": "It came out in April", "citations": [
            { "type": "web_search_result_location", "url": "https://blog.rust-lang.org/2",
              "title": "Rust 2.0", "encrypted_index": "x",
              "cited_text": "Today we release Rust 2.0" }] }),
        json!({ "type": "text", "text": ". I am sure." }),
    ]);
    let server = Server::start(message(&content, "end_turn", 1), path("anthropic")).await;
    let result = adapter("anthropic", &server.url)
        .invoke(request(three()))
        .await
        .unwrap();
    assert_eq!(result.finish_reason, FinishReason::Stop);
    assert_eq!(result.usage.searches, Some(1));
    assert_eq!(text(&result), "It came out in April. I am sure.");
    let found = result.found.unwrap();
    assert_eq!(found.queries, ["rust 2.0 release"]);
    let [page] = found.pages.as_slice() else {
        panic!("{found:?}")
    };
    assert_eq!(page.title, "Rust 2.0");
    assert_eq!(page.age.as_deref(), Some("April 30, 2026"));
    assert_eq!(page.passages, ["Today we release Rust 2.0"]);
    let pages: Vec<&[usize]> = found
        .said
        .iter()
        .map(|said| said.pages.as_slice())
        .collect();
    assert_eq!(pages, [[0].as_slice(), &[]]);

    let done = json!({ "id": "r", "status": "completed",
        "tool_usage": { "web_search": { "num_requests": 2 } },
        "output": [
            { "type": "web_search_call", "id": "w", "status": "completed",
              "action": { "type": "search", "queries": ["rust 2.0", "rust release"] } },
            { "type": "web_search_call", "id": "o", "status": "completed",
              "action": { "type": "open_page", "url": "https://a.org/" } },
            { "type": "message", "role": "assistant", "content": [
                { "type": "output_text", "text": "Yes.", "annotations": [] }] }],
        "usage": { "input_tokens": 9, "output_tokens": 5 } });
    let server = Server::start(Reply::new(200, done, "x-request-id", "r"), path("openai")).await;
    let result = adapter("openai", &server.url)
        .invoke(request(three()))
        .await
        .unwrap();
    assert_eq!(result.usage.searches, Some(2));
    let found = result.found.unwrap();
    assert_eq!(found.queries, ["rust 2.0", "rust release"]);
    assert_eq!(found.pages[0].address, "https://a.org/");
}

// A search that fails does so inside an answer, and says why; one its provider paused goes on
// from what it had, with only the searches it has left; and no other call may be paused so.
#[tokio::test]
async fn a_failed_search_says_why_and_a_paused_one_goes_on() {
    let failed = [
        json!({ "type": "server_tool_use", "id": "s", "name": "web_search",
                "input": { "query": "q" } }),
        json!({ "type": "web_search_tool_result", "tool_use_id": "s", "content":
            { "type": "web_search_tool_result_error", "error_code": "unavailable" } }),
    ];
    let server = Server::start(message(&failed, "end_turn", 0), path("anthropic")).await;
    let result = adapter("anthropic", &server.url)
        .invoke(request(three()))
        .await
        .unwrap();
    assert_eq!(result.usage.searches, None, "one that fails is free");
    assert_eq!(result.found.unwrap().failed, ["unavailable"]);

    let server = Server::answering(
        |body| {
            if body["messages"].as_array().unwrap().len() == 1 {
                let first = searched("s1", "one", "https://a.org/1");
                message(&first, "pause_turn", 1)
            } else {
                let mut then = searched("s2", "two", "https://b.org/2").to_vec();
                then.push(json!({ "type": "text", "text": "Both." }));
                message(&then, "end_turn", 1)
            }
        },
        path("anthropic"),
    )
    .await;
    let adapter = adapter("anthropic", &server.url);
    let paused = adapter.invoke(request(three())).await.unwrap();
    assert_eq!(paused.finish_reason, FinishReason::Length);
    let more = request(three()).going_on_with(paused.unfinished.unwrap());
    let whole = adapter.invoke(more).await.unwrap();
    assert_eq!(text(&whole), "Both.");
    let found = whole.found.unwrap();
    assert_eq!(found.queries, ["one", "two"]);
    assert_eq!(found.pages.len(), 2);
    let again = &server.requests()[1].body;
    assert_eq!(again["tools"][0]["max_uses"], 2);
    assert_eq!(
        again["messages"][1]["content"][1]["content"][0]["encrypted_content"],
        "sealed"
    );
    assert!(again.get("resumption").is_none(), "{again}");

    let server = Server::start(message(&[], "pause_turn", 0), path("anthropic")).await;
    let plain = InferenceRequest {
        searching: None,
        ..request(three())
    };
    let refused = crate::files_sent::adapter("anthropic", &server.url)
        .invoke(plain)
        .await
        .unwrap_err();
    assert_eq!(refused.class, ErrorClass::Unknown);
}

// A server that takes no limit on its searches, or will not say what stands on a page, is
// asked without from then on.
#[tokio::test]
async fn a_server_that_refuses_a_part_of_the_asking_is_asked_without_it() {
    let server = Server::answering(
        |body| {
            let include = body["include"].to_string();
            let refused = if body.get("max_tool_calls").is_some() {
                "max_tool_calls"
            } else if include.contains("results") {
                "include[1]: 'web_search_call.results'"
            } else {
                let done = json!({ "id": "r", "status": "completed", "output": [] });
                return Reply::new(200, done, "x-request-id", "r");
            };
            let error = json!({ "error": { "type": "invalid_request_error",
                "message": format!("Unsupported parameter: {refused}") } });
            Reply::new(400, error, "x-request-id", "r")
        },
        path("openai"),
    )
    .await;
    let adapter = adapter("openai", &server.url);
    for _ in 0..2 {
        adapter.invoke(request(three())).await.unwrap();
    }
    let sent = server.requests();
    assert_eq!(sent.len(), 4, "three to learn it and one that knew");
    assert_eq!(
        sent[3].body["include"],
        json!(["web_search_call.action.sources"])
    );
}

// Where a model is served says whether it can search: its maker's servers, not Amazon's own,
// and a gateway only where its person says so.
#[test]
fn a_model_searches_where_its_maker_serves_it() {
    use oath_inference::places::ClaudeAt;
    for (at, searches) in [
        ("https://api.anthropic.com/v1/messages", Searches::Itself),
        (
            "https://bedrock-runtime.us-east-1.amazonaws.com/model",
            Searches::Never,
        ),
        (
            "https://gateway.example.com/v1/messages",
            Searches::WhereNamed,
        ),
    ] {
        assert_eq!(ClaudeAt::of(at).searches(), searches, "{at}");
    }
    let elsewhere = adapter("openai", "https://gateway.example.com/v1/responses");
    assert_eq!(elsewhere.searches(), Searches::WhereNamed);
    let openais = adapter("openai", oath_inference::openai::DEFAULT_ENDPOINT);
    assert_eq!(openais.searches(), Searches::Itself);
    for none in ["google", "compatible"] {
        let none = adapter(none, "https://example.com/v1");
        assert_eq!(none.searches(), Searches::Never);
    }
}
