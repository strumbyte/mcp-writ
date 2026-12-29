//! The work of the cleanup owner (see [`crate::stop_signal::owner`]): once
//! its guard has ended, act on each record the guard made.

/// Act on the records of the guard and return the exit code. No one waits
/// for the owner, so each kind keeps for later what it could not do: a
/// staged launch stays for the next `run-image`.
pub fn entry() -> i32 {
    for record in crate::stop_signal::owner::records_left() {
        let Some((kind, fields)) = record.split_first() else {
            continue;
        };
        match kind.as_str() {
            crate::warden::LEFT_PROCESS => crate::warden::end_left_process(fields),
            crate::container::runner::LEFT_LAUNCH => {
                crate::container::runner::remove_left_launch(fields);
            }
            // The guard is this same executable, so it made none.
            _ => {}
        }
    }
    0
}
