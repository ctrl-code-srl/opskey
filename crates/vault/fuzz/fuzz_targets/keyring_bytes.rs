#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| opskey_vault::fuzzing::keyring_bytes(data));
