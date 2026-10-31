//! What a small project's build and tests do: threads, a child process, a
//! file written and read back.

/// How many words `text` has.
///
/// ```
/// assert_eq!(oath_compat_fixture::word_count("two words"), 2);
/// ```
pub fn word_count(text: &str) -> usize {
    text.split_whitespace().count()
}

/// The sum of `values`, added on a thread for each half.
pub fn parallel_sum(values: &[u64]) -> u64 {
    let (left, right) = values.split_at(values.len() / 2);
    std::thread::scope(|scope| {
        let left = scope.spawn(|| left.iter().sum::<u64>());
        let right = scope.spawn(|| right.iter().sum::<u64>());
        left.join().unwrap() + right.join().unwrap()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_words() {
        assert_eq!(word_count("a small project"), 3);
    }

    #[test]
    fn sums_on_threads() {
        assert_eq!(parallel_sum(&(1..=100).collect::<Vec<_>>()), 5050);
    }

    #[test]
    fn writes_and_reads_a_file() {
        let path = std::env::temp_dir().join("oath-compat-fixture");
        std::fs::write(&path, "written").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "written");
        std::fs::remove_file(path).unwrap();
    }
}
