#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_crypto::MetaLogKey;
use vault_sync::crdt::VaultCrdt;
use vault_sync::crypto_log::decrypt_log_blob;

fuzz_target!(|data: &[u8]| {
    let key = MetaLogKey::from_bytes([0x42; 32]);
    let vault_id = [0x11; 16];
    let device_id = [0x22; 16];

    let _ = decrypt_log_blob(&key, &vault_id, &device_id, 1, data);

    if let Ok(crdt) = VaultCrdt::open(&device_id, Some(data)) {
        let _ = crdt.extract_state();
    }

    if let Ok(crdt) = VaultCrdt::open(&device_id, None)
        && crdt.import_delta(data).is_ok()
    {
        let _ = crdt.extract_state();
    }
});
