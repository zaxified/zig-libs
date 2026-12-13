#!/bin/sh
# The matrix-sdk 0.20 crates use `cfg_select!`, stable since Rust 1.95. An older
# compiler has it behind a feature gate; open the gate for those crates.
rustc=$1
shift
case " $* " in
*" --crate-name matrix_sdk_"*)
    case $("$rustc" --version) in
    "rustc 1.9"[0-4].*) RUSTC_BOOTSTRAP=1 exec "$rustc" -Zcrate-attr='feature(cfg_select)' "$@" ;;
    esac
    ;;
esac
exec "$rustc" "$@"
