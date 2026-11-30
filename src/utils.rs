use rand::distr::Alphanumeric;
use rand::{rng, RngExt};

pub fn rand_string() -> String {
    rng()
        .sample_iter(&Alphanumeric)
        .take(10)
        .map(char::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::rand_string;

    #[test]
    fn generated_trace_suffix_is_ten_ascii_alphanumerics() {
        for _ in 0..64 {
            let suffix = rand_string();
            assert_eq!(suffix.len(), 10);
            assert!(suffix.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        }
    }
}
