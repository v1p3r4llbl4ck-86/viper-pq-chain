// SPDX-License-Identifier: Apache-2.0
//! The module has no source of randomness, on purpose: verifying needs
//! none, and a request for some is answered with an error.

#[allow(unsafe_code)]
#[no_mangle]
// SAFETY: the symbol `getrandom` 0.4 looks for with
// `--cfg getrandom_backend="custom"`; it writes nothing.
unsafe extern "Rust" fn __getrandom_v03_custom(
    _dest: *mut u8,
    _len: usize,
) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

fn unsupported(_dest: &mut [u8]) -> Result<(), getrandom02::Error> {
    Err(getrandom02::Error::UNSUPPORTED)
}

getrandom02::register_custom_getrandom!(unsupported);
