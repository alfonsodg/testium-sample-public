fn greet(name: Option<&str>) -> String {
    match name {
        Some(value) => format!("Hello, {value}!"),
        None => "Hello, world!".to_string(),
    }
}

#[test]
fn greets_a_name() {
    assert_eq!(greet(Some("testium")), "Hello, testium!");
}

#[test]
fn greets_the_world() {
    assert_eq!(greet(None), "Hello, world!");
}
