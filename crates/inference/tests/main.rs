//! oath-inference's integration tests: each file a module of one test binary,
//! since linking every file as a binary of its own took longer than
//! running the tests in it. A file's tests are named `<file>::<test>`.

mod support;

mod anthropic_adapter;
mod claude_on_clouds;
mod compatible_adapter;
mod files_sent;
mod google_adapter;
mod held_to_schemas;
mod image_scaling;
mod openai_adapter;
mod openai_plan;
mod said_since;
mod schema_validation;
mod scripted_model;
mod searching_the_web;
mod transport_failures;
mod unfinished_answers;
mod what_is_shown;
