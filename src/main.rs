fn greet(name: Option<&str>) -> String {
    match name {
        Some(value) => format!("Hello, {value}!"),
        None => "Hello, world!".to_string(),
    }
}

fn main() {
    println!("{}", greet(Some("testium")));
}
