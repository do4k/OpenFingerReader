// SPDX-License-Identifier: LGPL-2.1-or-later
use openfingerprint::matcher::{IMG_SIZE, coverage, match_score, preprocess};

fn generate(seed: u32) -> Vec<u8> {
    let mut out = vec![0u8; IMG_SIZE];
    let mut state = seed.wrapping_mul(747_796_405).wrapping_add(2_891_336_453);
    for px in &mut out {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *px = (state >> 24) as u8;
    }
    out
}

fn main() {
    let mut preps = Vec::new();
    for seed in 1..=5 {
        let raw = generate(seed);
        println!("coverage {seed} {:.9}", coverage(&raw));
        preps.push(preprocess(&raw));
    }
    for a in 0..5 {
        for b in a..5 {
            println!(
                "score {} {} {:.12}",
                a + 1,
                b + 1,
                match_score(&preps[a], &preps[b], 2.0)
            );
        }
    }
}
