#![no_main]
//! Fuzzing del parser de wire: cualquier entrada debe devolver error o una
//! trama válida, pero nunca hacer panic ni asignar memoria descontrolada.

use libfuzzer_sys::fuzz_target;

const NOW: u64 = 1_700_000_000_000;

fuzz_target!(|data: &[u8]| {
    let _ = aegis_protocol::Frame::decode(data);
    let _ = aegis_protocol::Message::decode(data, NOW);
    let _ = aegis_protocol::Message::decode(data, 0);
});
