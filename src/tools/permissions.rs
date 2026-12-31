use crate::prelude::*;

pub(super) fn set_permissions() -> S {
    let recipients = || {
        object(vec![
            ("users", array(number()).optional().describe("User IDs")),
            ("groups", array(number()).optional().describe("Group IDs")),
        ])
        .optional()
    };
    object(vec![("view", recipients()), ("change", recipients())])
        .optional()
        .describe("Grant view (read) and change (edit) access to users and groups")
}
