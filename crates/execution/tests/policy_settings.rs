//! Policy settings: what silence answers, and what a rule decides.

use crate::common;

use common::World;
use oath_core::capability::{
    GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope,
    PolicySetting,
};
use oath_execution::setting::{SettingContext, permits};

fn context(world: &World) -> SettingContext {
    SettingContext {
        principal_id: world.principal_id,
        session_id: Some(world.session_id),
        task_id: Some(world.task_id),
        workspace_id: Some(world.workspace_id),
    }
}

fn setting_rule(
    world: &World,
    setting: PolicySetting,
    effect: PolicyEffect,
    source: PolicyLayer,
    trusted: bool,
) {
    world.store_rule(&PolicyRule {
        id: world.ids.next_id(),
        scope: PolicyScope::Global,
        effect,
        matcher: PolicyMatcher::Setting { setting },
        constraints: GrantConstraints::default(),
        source,
        priority: 0,
        trusted,
        approved_by: None,
        provenance: None,
        created_at: world.now(),
        revoked_at: None,
    });
}

#[test]
fn silence_answers_what_each_setting_declares() {
    // Fallback parsing is never assumed; automatic Python provisioning is on
    // unless denied (owner, 2026-10-03).
    let world = World::new();
    assert!(
        !permits(
            &world.db,
            PolicySetting::StructuredOutputFallbackParsing,
            context(&world)
        )
        .unwrap()
    );
    assert!(permits(&world.db, PolicySetting::PythonAutoInstall, context(&world)).unwrap());
}

#[test]
fn a_user_deny_turns_automatic_provisioning_off() {
    let world = World::new();
    setting_rule(
        &world,
        PolicySetting::PythonAutoInstall,
        PolicyEffect::Deny,
        PolicyLayer::User,
        true,
    );
    assert!(!permits(&world.db, PolicySetting::PythonAutoInstall, context(&world)).unwrap());
}

#[test]
fn a_project_can_deny_automatic_provisioning_and_never_turn_on_fallback_parsing() {
    // An untrusted rule contributes its denials and nothing else, whatever the
    // setting's default.
    let world = World::new();
    setting_rule(
        &world,
        PolicySetting::PythonAutoInstall,
        PolicyEffect::Deny,
        PolicyLayer::Workspace,
        false,
    );
    setting_rule(
        &world,
        PolicySetting::StructuredOutputFallbackParsing,
        PolicyEffect::Allow,
        PolicyLayer::Workspace,
        false,
    );
    assert!(!permits(&world.db, PolicySetting::PythonAutoInstall, context(&world)).unwrap());
    assert!(
        !permits(
            &world.db,
            PolicySetting::StructuredOutputFallbackParsing,
            context(&world)
        )
        .unwrap()
    );
}

#[test]
fn asking_for_approval_is_read_as_no() {
    let world = World::new();
    setting_rule(
        &world,
        PolicySetting::PythonAutoInstall,
        PolicyEffect::RequireApproval,
        PolicyLayer::User,
        true,
    );
    assert!(!permits(&world.db, PolicySetting::PythonAutoInstall, context(&world)).unwrap());
}
