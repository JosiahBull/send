//! The build script for the server crate.

use vergen::{Build, Cargo, Emitter, Rustc, Sysinfo};
use vergen_gitcl::Gitcl;

fn main() {
    let build = Build::all_build();
    let cargo = Cargo::all_cargo();
    let rustc = Rustc::all_rustc();
    let si = Sysinfo::all_sysinfo();
    let git = Gitcl::all_git();

    Emitter::default()
        .add_instructions(&build)
        .expect("Unable to generate the vergen information for the build")
        .add_instructions(&cargo)
        .expect("Unable to generate the vergen information for the cargo")
        .add_instructions(&rustc)
        .expect("Unable to generate the vergen information for the rustc")
        .add_instructions(&si)
        .expect("Unable to generate the vergen information for the sysinfo")
        .add_instructions(&git)
        .expect("Unable to generate the vergen information for the git")
        .emit()
        .expect("Unable to generate the vergen information");
}
