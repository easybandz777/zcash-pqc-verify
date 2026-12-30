//! Staged externally awaiting maintainer confirmation on `zcash/librustzcash#3339`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use zcash_address::ZcashAddress;
use zcash_protocol::value::Zatoshis;
use zip321::{Payment, TransactionRequest};

// Public testnet example used by the ZIP 321 crate.
const RECIPIENT: &str = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU";

fuzz_target!(|value: u32| {
    let recipient = ZcashAddress::try_from_encoded(RECIPIENT).expect("testnet example");
    let amount = Zatoshis::from_u64(u64::from(value) + 1).expect("positive bounded value");
    let payment = Payment::without_memo(recipient, amount);
    let request = TransactionRequest::new(vec![payment]).expect("one payment");
    let parsed = TransactionRequest::from_uri(&request.to_uri()).expect("read serializer output");
    assert_eq!(parsed, request);
});
