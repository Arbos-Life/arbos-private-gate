#!/bin/sh
# Builds this program for one kind of Mac: ./build.sh aarch64-apple-darwin (or x86_64-apple-darwin). It needs rustup, and Xcode
# 26.2 for the bytes of the release: with the same Rust and Xcode they come out the same in any folder, so that anyone can
# compare theirs with the one in the app (deploy/arbos-private/check-app.mjs).
set -eu
cd "$(dirname "$0")"
here=$(pwd -P) crates=${CARGO_HOME:-$HOME/.cargo}
# -S: the linker leaves out its notes on where the parts were, which would change the program's UUID.
export RUSTFLAGS="--remap-path-prefix=$here=/src --remap-path-prefix=$crates=/cargo -Clink-arg=-Wl,-S"
export CFLAGS="-ffile-prefix-map=$here=/src -ffile-prefix-map=$crates=/cargo"
# By its path, because a Rust from elsewhere, such as Homebrew's, does not follow rust-toolchain.toml.
rust=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)
RUSTC=$(rustup which --toolchain "$rust" rustc)
cargo=$(rustup which --toolchain "$rust" cargo)
export RUSTC
exec "$cargo" build --release --locked --target "$1"
