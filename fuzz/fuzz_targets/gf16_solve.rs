//! Independent elimination with row swaps and unpacked polynomial arithmetic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use uov_is_pkc::gf16;

mod field;
use field::{field_mul, nibble};

// An echelon form with non-unit pivots suffices to test full rank.
fn full_rank(mut matrix: Vec<Vec<u8>>) -> bool {
    let n = matrix.len();
    for col in 0..n {
        let Some(row) = (col..n).find(|&j| matrix[j][col] != 0) else {
            return false;
        };
        matrix.swap(row, col);
        let (head, rest) = matrix.split_at_mut(col + 1);
        let pivot = &head[col];
        for row in rest {
            let factor = row[col];
            for j in col..n {
                row[j] = field_mul(row[j], pivot[col]) ^ field_mul(pivot[j], factor);
            }
        }
    }
    true
}

fuzz_target!(|data: &[u8]| {
    let n = data.first().copied().unwrap_or(0) as usize % 65;
    let diagonal = data.get(1).copied().unwrap_or(0) & 15;
    let mut rows = vec![[0u8; 32]; n];
    let mut rhs = vec![0; n];
    for (i, row) in rows.iter_mut().enumerate() {
        let start = 2 + i * 33;
        for (j, value) in row.iter_mut().enumerate() {
            *value = data.get(start + j).copied().unwrap_or(0);
        }
        row[i / 2] ^= diagonal << (4 * (i % 2));
        rhs[i] = data.get(start + 32).copied().unwrap_or(i as u8) & 15;
    }
    let matrix: Vec<Vec<_>> = rows
        .iter()
        .map(|row| (0..n).map(|j| nibble(row, j)).collect())
        .collect();
    let target = rhs.clone();
    let result = gf16::eliminate(&mut rows, &mut rhs, &mut vec![0; n], &mut vec![0; n]);
    assert_eq!(result, u8::from(full_rank(matrix.clone())));
    if result == 1 {
        let mut solution = vec![0xff; n];
        gf16::back_substitute(&rows, &rhs, &mut solution);
        assert!(solution.iter().all(|&v| v < 16));
        for (row, expected) in matrix.iter().zip(target) {
            let actual = row
                .iter()
                .zip(&solution)
                .fold(0, |sum, (&a, &b)| sum ^ field_mul(a, b));
            assert_eq!(actual, expected);
        }
    }
});
