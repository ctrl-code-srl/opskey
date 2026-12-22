#![no_main]
use libfuzzer_sys::fuzz_target;

// corpo dello stato locale del sync, dopo la verifica della firma
fuzz_target!(|data: &[u8]| {
    let _ = opskey_sync::state::SyncState::from_bytes(data);
});
