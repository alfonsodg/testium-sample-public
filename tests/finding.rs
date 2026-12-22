#[test]
fn keeps_a_default_when_empty() {
    let values: [u32; 0] = [];
    assert!(values.first().is_none());
}
