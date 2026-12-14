/// Information-theoretic and lexical distribution metrics for a string slice.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EntropyMetrics {
    pub length: usize,
    /// Shannon entropy H(X) in bits/byte (0.0 to 8.0).
    pub shannon_bits_per_char: f32,
    /// Normalized entropy relative to observed alphabet capacity [0.0, 1.0].
    pub normalized_entropy: f32,
    /// Total information content: length * shannon_bits_per_char.
    pub total_information_bits: f32,
    /// Fraction of adjacent byte pairs that cross character-class boundaries (lower/upper/digit/symbol).
    pub class_transition_rate: f32,
    pub digit_ratio: f32,
    pub upper_ratio: f32,
    pub symbol_ratio: f32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CharClass {
    Lower,
    Upper,
    Digit,
    Symbol,
}

#[inline]
fn classify_byte(b: u8) -> CharClass {
    if b.is_ascii_lowercase() {
        CharClass::Lower
    } else if b.is_ascii_uppercase() {
        CharClass::Upper
    } else if b.is_ascii_digit() {
        CharClass::Digit
    } else {
        CharClass::Symbol
    }
}

/// Computes exact Shannon entropy and lexical character-class transitions in a single pass.
///
/// Time Complexity:  O(L) where L = input.len()
/// Space Complexity: O(1) fixed 256-entry stack histogram (zero heap allocations)
pub fn compute_entropy_metrics(input: &str) -> EntropyMetrics {
    let bytes = input.as_bytes();
    let len = bytes.len();
    if len == 0 {
        return EntropyMetrics {
            length: 0,
            shannon_bits_per_char: 0.0,
            normalized_entropy: 0.0,
            total_information_bits: 0.0,
            class_transition_rate: 0.0,
            digit_ratio: 0.0,
            upper_ratio: 0.0,
            symbol_ratio: 0.0,
        };
    }

    let mut counts = [0u32; 256];
    let mut digits = 0u32;
    let mut uppers = 0u32;
    let mut symbols = 0u32;
    let mut transitions = 0u32;
    let mut prev_class: Option<CharClass> = None;

    for &b in bytes {
        counts[b as usize] += 1;
        let cls = classify_byte(b);
        match cls {
            CharClass::Digit => digits += 1,
            CharClass::Upper => uppers += 1,
            CharClass::Symbol => symbols += 1,
            CharClass::Lower => {}
        }
        if let Some(prev) = prev_class {
            if prev != cls {
                transitions += 1;
            }
        }
        prev_class = Some(cls);
    }

    let n = len as f32;
    let mut shannon = 0.0f32;
    let mut distinct = 0u32;
    for &c in &counts {
        if c > 0 {
            distinct += 1;
            let p = (c as f32) / n;
            shannon -= p * p.log2();
        }
    }

    let max_entropy = if distinct > 1 {
        (distinct as f32).log2()
    } else {
        1.0
    };
    let normalized = (shannon / max_entropy).clamp(0.0, 1.0);
    let transition_rate = if len > 1 {
        (transitions as f32) / ((len - 1) as f32)
    } else {
        0.0
    };

    EntropyMetrics {
        length: len,
        shannon_bits_per_char: shannon,
        normalized_entropy: normalized,
        total_information_bits: shannon * n,
        class_transition_rate: transition_rate,
        digit_ratio: (digits as f32) / n,
        upper_ratio: (uppers as f32) / n,
        symbol_ratio: (symbols as f32) / n,
    }
}
