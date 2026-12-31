//! Who searches the web for a person's agents: `oath setup --search`, and the question setup
//! ends with.
//!
//! The model that answers an agent does where its provider has a search; a smaller one of the
//! same provider's does it for less; or a service with a key of the person's, a server of
//! their own, or nobody. A key is kept under the service's own name, in a binding that is
//! good at that service's address and nowhere else; one for a server of their own is named
//! beside its address, so that another server is never given it.

use oath_core::inference::WorkloadClass;
use oath_runtime::first_run::{self, KeptKey, KnownModel, ProviderKind, Secret, known_models};
use oath_runtime::settings::{SearchBy, SearchService};

use super::{AddArgs, Answers, Asker, File, Files, Kind, Plan, SetupArgs, Which, options};
use crate::CliError;

/// A service that takes a key: how a person sees it, and where they get one.
const fn sold(service: SearchService) -> (&'static str, &'static str) {
    match service {
        SearchService::Tavily => ("Tavily", "https://app.tavily.com"),
        SearchService::Exa => ("Exa", "https://dashboard.exa.ai"),
        SearchService::Searxng => ("SearXNG", ""),
    }
}

/// What a person chose.
enum Choice {
    By(SearchBy),
    /// This model, added beside the others for this and nothing else.
    Smaller(Kind, &'static KnownModel, String),
}

/// `oath setup --search`.
pub(super) fn run(cli: &crate::Cli, args: &SetupArgs) -> Result<(), CliError> {
    let mut files = Files::read(super::person_directory()?)?;
    let asker = Asker::for_answers(&args.answers);
    options::set_by_flags(&mut files, None, &args.answers.set)?;
    let named = args
        .answers
        .set
        .iter()
        .filter_map(|set| set.split_once('=')?.0.trim().strip_prefix("search."))
        .any(|key| key == "by");
    let mut key = None;
    if named || args.answers.key_stdin {
        if args.answers.key_stdin {
            let service = by_of(&files)?;
            key = Some((service, Secret::new(crate::keys::key_from_stdin()?)));
        }
    } else {
        match choose(&asker)? {
            Choice::Smaller(kind, model, on) => {
                put_by(&mut files, SearchBy::Model)?;
                if !super::write(&mut files, None, &args.answers)? {
                    return Ok(());
                }
                return add_smaller(kind, model, on);
            }
            Choice::By(by) => key = settle(&mut files, by, &asker)?,
        }
    }
    if let Some((service, _)) = &key {
        declare(&mut files, *service);
        if *service == SearchService::Searxng {
            let named = format!("search.credential={}", service.name());
            options::set_by_flags(&mut files, None, &[named])?;
        }
    }
    if !super::write(&mut files, None, &args.answers)? {
        return Ok(());
    }
    if let Some((service, material)) = &key {
        let name = service.name();
        crate::keys::keep(name, first_run::KEYRING_SERVICE, name, material)?;
    }
    if files.any_changed() || key.is_some() {
        println!("{}", super::taking_effect(cli));
    }
    Ok(())
}

/// The service `[search] by` names, which a key read from standard input is for.
fn by_of(files: &Files) -> Result<SearchService, CliError> {
    let named = files
        .file(Which::Config)
        .ok()
        .and_then(|file| file.doc.get("search")?.get("by")?.as_str())
        .and_then(SearchService::named);
    named.ok_or_else(|| {
        CliError::Usage(
            "--key-stdin is the key of a service: name it, --set search.by=tavily or \
             --set search.by=exa"
                .to_owned(),
        )
    })
}

/// The provider's smallest model that could search for others, by the catalog's prices.
fn smallest(provider: ProviderKind) -> Option<&'static KnownModel> {
    known_models::of(provider)
        .into_iter()
        .filter(|model| !model.only_hears() && model.pricing.is_some())
        .min_by_key(|model| {
            model
                .pricing
                .as_ref()
                .map(|price| price.input_micros_per_mtok)
        })
}

/// The keys kept for a provider's own address whose models search, one of each provider's: a
/// smaller model answers on the same one.
fn that_search() -> Vec<(Kind, KeptKey)> {
    let kept = first_run::kept_keys(&oath_runtime::extensions::ExtensionDirectories::host());
    [Kind::Anthropic, Kind::Openai]
        .into_iter()
        .filter_map(|kind| {
            kept.iter()
                .find(|key| {
                    key.provider == kind.provider() && key.endpoint == super::default_endpoint(kind)
                })
                .map(|key| (kind, key.clone()))
        })
        .collect()
}

fn choose(asker: &Asker) -> Result<Choice, CliError> {
    println!("Who searches the web for your agents?");
    println!();
    println!(
        "Each time a task first needs it you are asked, and shown the words that would go: only \
         they are sent, and nothing else of your session."
    );
    let mut offered: Vec<(String, Choice)> = vec![(
        "The model that answers, where its provider searches: Anthropic and OpenAI, by a key or \
         a ChatGPT plan. $10 for 1,000 searches, and what the model reads of them"
            .to_owned(),
        Choice::By(SearchBy::Model),
    )];
    for (kind, key) in that_search() {
        if let Some(model) = smallest(kind.provider()) {
            offered.push((
                format!(
                    "A smaller model for this alone, {} on your {} key: the same searches, and \
                     less for what it reads",
                    model.model,
                    kind.provider().config_name()
                ),
                Choice::Smaller(kind, model, key.binding),
            ));
        }
    }
    offered.extend([
        (
            "Tavily, a search service, with a key of yours: whichever model you use. By its \
             terms it may keep your words and train on them"
                .to_owned(),
            Choice::By(SearchBy::Service(SearchService::Tavily)),
        ),
        (
            "Exa, a search service, with a key of yours: whichever model you use".to_owned(),
            Choice::By(SearchBy::Service(SearchService::Exa)),
        ),
        (
            "SearXNG, a server of your own: no key and no price; it asks other search engines \
             for you"
                .to_owned(),
            Choice::By(SearchBy::Service(SearchService::Searxng)),
        ),
        ("Nobody".to_owned(), Choice::By(SearchBy::Off)),
    ]);
    println!();
    for (n, (about, _)) in offered.iter().enumerate() {
        println!("  {}) {about}", n + 1);
    }
    let chosen = asker.choose("Who", "--set search.by=", offered.len(), Some(0))?;
    Ok(offered.swap_remove(chosen).1)
}

/// Ask what `by` needs, and put it in the files; a service's key, to be kept once they are
/// written.
fn settle(
    files: &mut Files,
    by: SearchBy,
    asker: &Asker,
) -> Result<Option<(SearchService, Secret)>, CliError> {
    put_by(files, by)?;
    let SearchBy::Service(service) = by else {
        return Ok(None);
    };
    if service == SearchService::Searxng {
        println!("Its settings must allow the json format (`search.formats` in settings.yml).");
        let mut away = false;
        loop {
            let address = asker.line(
                "Its address, such as http://127.0.0.1:8080",
                "--set search.address=",
            )?;
            let mut set = vec![format!("search.address={address}")];
            away = away || super::plain_http_off_loopback(&address);
            if away {
                println!(
                    "It is reached by plain HTTP on your network: whoever shares the network can \
                     read what is searched for."
                );
                set.push("search.local_network=yes".to_owned());
            }
            match options::set_by_flags(files, None, &set) {
                Ok(()) => break,
                Err(why) => println!("  {why}"),
            }
        }
    }
    if service == SearchService::Searxng {
        let asks = asker.confirm("Does it ask who calls?", false, "--key-stdin")?;
        if !asks {
            return Ok(None);
        }
        let key = crate::keys::read_secret("Its key, or name:password (not shown): ")?;
        return Ok(Some((service, Secret::new(key))));
    }
    let (name, page) = sold(service);
    println!("Your {name} key, made at {page}.");
    let key = crate::keys::read_secret(&format!("{name} API key (not shown): "))?;
    Ok(Some((service, Secret::new(key))))
}

/// Say who answers in `config.toml`, and drop what was said of another.
fn put_by(files: &mut Files, by: SearchBy) -> Result<(), CliError> {
    let mut set = vec![
        "search.credential=-".to_owned(),
        "search.address=-".to_owned(),
        "search.local_network=-".to_owned(),
    ];
    set.push(match by {
        SearchBy::Model => "search.by=-".to_owned(),
        by => format!("search.by={}", by.name()),
    });
    options::set_by_flags(files, None, &set)
}

/// Declare the binding `service`'s key is kept under, where none is.
fn declare(files: &mut Files, service: SearchService) {
    let file: &mut File = &mut files.credentials;
    let name = service.name();
    let mut keyring = toml_edit::InlineTable::new();
    keyring.insert("service", first_run::KEYRING_SERVICE.into());
    keyring.insert("account", name.into());
    let mut binding = toml_edit::Table::new();
    binding.decor_mut().set_prefix("\n");
    binding["search"] = toml_edit::value(name);
    binding["keyring"] = toml_edit::value(keyring);
    super::set_entry(file, "credentials", name, binding, &["environment"]);
}

/// Add `model` beside what is there, on the key `binding` keeps, to search and nothing else.
fn add_smaller(kind: Kind, model: &KnownModel, binding: String) -> Result<(), CliError> {
    super::add(&AddArgs {
        provider: Some(kind),
        model: Some(model.model.clone()),
        credential: Some(binding),
        answers: Answers {
            yes: true,
            set: vec!["deployment.workloads=WEB_SEARCH".to_owned()],
            ..Answers::default()
        },
    })
}

/// Once a provider is set up, say who searches for its agents and offer another, unless its
/// person has said already.
pub(super) fn offer_after_setup(
    cli: &crate::Cli,
    plan: &Plan,
    asker: &Asker,
) -> Result<(), CliError> {
    let files = Files::read(super::person_directory()?)?;
    let said = files
        .file(Which::Config)
        .is_ok_and(|file| file.doc.get("search").is_some());
    let named = super::declared()
        .iter()
        .any(|deployment| deployment.workloads.contains(&WorkloadClass::WebSearch));
    if said || named {
        return Ok(());
    }
    let own = plan
        .endpoint
        .as_deref()
        .is_none_or(|at| at == super::default_endpoint(plan.kind));
    println!();
    match plan.kind {
        Kind::Anthropic | Kind::Openai | Kind::Chatgpt if own => println!(
            "Your agents can search the web by {}'s own search{}. You are asked the first time a \
             task needs it.",
            if plan.kind == Kind::Anthropic {
                "Anthropic"
            } else {
                "OpenAI"
            },
            if plan.kind == Kind::Chatgpt {
                ", counted against your plan"
            } else {
                ", $10 for 1,000 searches"
            }
        ),
        _ => println!(
            "Nobody searches the web for your agents yet: this provider has no search oath may \
             use. A search service or a server of your own can."
        ),
    }
    // Setup is done by now: nobody there to answer is no failure of it.
    let now = asker
        .confirm("Choose who searches?", false, "`oath setup --search`")
        .unwrap_or(false);
    if !now {
        println!("`oath setup --search` does it whenever you like.");
        return Ok(());
    }
    run(
        cli,
        &SetupArgs {
            provider: None,
            model: None,
            settings: false,
            search: true,
            answers: Answers::default(),
        },
    )
}
