static mut COUNTER: u32 = 0;

pub fn bump() -> u32 {
    unsafe {
        COUNTER += 1;
        COUNTER
    }
}

pub fn first_or_default(values: &[u32]) -> u32 {
    values.first().copied().unwrap()
}
