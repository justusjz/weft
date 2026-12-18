//! Starting the node's process (see `node::privsep`): this executable
//! again, as `weft node`, with the channel's end on its standard input
//! (and output, on Windows) and standard error shared for the log, in a
//! process group of its own, so that a Ctrl-C in the terminal only reaches
//! the parent (which stops the node).
//!
//! Each backend offers `spawn_node(end, channel)`, returning `Child`, which
//! has `kill()` and `wait()`, and `killer()`: a `Killer` another thread can
//! end the node with while this one waits for it. On Windows, the node runs in a sandbox from
//! the start (see the backend), and `channel` learns the node's process,
//! for sending it handles.

pub use super::imp::process::{Child, Killer, spawn_node};
