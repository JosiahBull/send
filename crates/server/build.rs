//! Record the build target and source revision for startup logs.

use vergen::{Cargo, Emitter};
use vergen_gitcl::Gitcl;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    Emitter::default()
        .add_instructions(&Cargo::builder().target_triple(true).build())?
        .add_instructions(&Gitcl::builder().sha(false).build())?
        .emit()?;
    Ok(())
}
