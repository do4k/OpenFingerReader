// SPDX-License-Identifier: LGPL-2.1-or-later
//! Image correlation matcher for the FocalTech area sensors.
//!
//! Direct Rust port of `ft9338w_match.c` from
//! <https://github.com/sevir/fingerprint_reader_FocalTech_FT9201>
//! (LGPL-2.1-or-later, Copyright (C) 2026 jose@digio.es), generalised to
//! handle both the 88x88 FT9338W and the 96x96 FT9348W variants.
//!
//! The sensor is only about 5 mm across, far too small for minutiae matching.
//! Instead each image is:
//!
//! 1. band-pass filtered (difference of Gaussians, sigma 0.8 / 4.0) and
//!    divided by the local RMS, which removes pressure / wetness differences;
//! 2. compared against the probe by normalised cross-correlation while
//!    rotating the probe in 5 degree steps (+/-20) and shifting it over
//!    +/-20 px (coarse 2 px, then 1 px refinement), requiring at least 35 %
//!    overlap.

/// Sensor image dimensions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    pub w: usize,
    pub h: usize,
}

impl Shape {
    pub const FT9338W: Shape = Shape { w: 88, h: 88 };
    pub const FT9348W: Shape = Shape { w: 96, h: 96 };

    pub const fn size(self) -> usize {
        self.w * self.h
    }

    pub fn label(self) -> String {
        format!("{}x{}", self.w, self.h)
    }
}

const SIGMA_FINE: f64 = 0.8;
const SIGMA_COARSE: f64 = 4.0;
const ROT_MAX: i32 = 20;
const ROT_STEP: i32 = 5;
const SHIFT_MAX: i32 = 20;
const SHIFT_STEP: i32 = 2;
const MIN_OVERLAP: f64 = 0.35;

/// A normalised, band-pass filtered image ready for matching.
#[derive(Clone, Debug, PartialEq)]
pub struct Preprocessed {
    pub shape: Shape,
    pub px: Vec<f32>,
}

impl Preprocessed {
    fn new(shape: Shape) -> Self {
        Self {
            shape,
            px: vec![0.0; shape.size()],
        }
    }
}

fn reflect(mut i: i32, n: i32) -> i32 {
    // scipy.ndimage "reflect" mode: d c b a | a b c d | d c b a
    while i < 0 || i >= n {
        i = if i < 0 { -i - 1 } else { 2 * n - i - 1 };
    }
    i
}

fn gaussian_blur(src: &[f32], dst: &mut [f32], shape: Shape, sigma: f64) {
    let (w, h) = (shape.w, shape.h);
    let radius = (4.0 * sigma + 0.5) as i32;
    let mut kernel = vec![0.0f32; (2 * radius + 1) as usize];
    let mut tmp = vec![0.0f32; shape.size()];
    let mut sum = 0.0f64;

    for k in -radius..=radius {
        let weight = (-0.5 * f64::from(k) * f64::from(k) / (sigma * sigma)).exp();
        kernel[(k + radius) as usize] = weight as f32;
        sum += weight;
    }
    for k in &mut kernel {
        *k = (f64::from(*k) / sum) as f32;
    }

    for y in 0..h {
        for x in 0..w {
            let mut acc = 0.0f32;
            for k in -radius..=radius {
                let sx = reflect(x as i32 + k, w as i32) as usize;
                acc += kernel[(k + radius) as usize] * src[y * w + sx];
            }
            tmp[y * w + x] = acc;
        }
    }

    for y in 0..h {
        for x in 0..w {
            let mut acc = 0.0f32;
            for k in -radius..=radius {
                let sy = reflect(y as i32 + k, h as i32) as usize;
                acc += kernel[(k + radius) as usize] * tmp[sy * w + x];
            }
            dst[y * w + x] = acc;
        }
    }
}

/// Band-pass filter and local contrast normalise one raw 8-bit frame.
pub fn preprocess(raw: &[u8], shape: Shape) -> Preprocessed {
    assert_eq!(
        raw.len(),
        shape.size(),
        "raw image must be {} bytes",
        shape.size()
    );

    let mut img = vec![0.0f32; shape.size()];
    let mut fine = vec![0.0f32; shape.size()];
    let mut coarse = vec![0.0f32; shape.size()];
    let mut energy = vec![0.0f32; shape.size()];

    for (dst, &src) in img.iter_mut().zip(raw) {
        *dst = f32::from(src);
    }

    gaussian_blur(&img, &mut fine, shape, SIGMA_FINE);
    gaussian_blur(&fine, &mut coarse, shape, SIGMA_COARSE);

    for i in 0..shape.size() {
        fine[i] -= coarse[i];
        img[i] = fine[i] * fine[i];
    }

    gaussian_blur(&img, &mut energy, shape, SIGMA_COARSE);

    let mut out = Preprocessed::new(shape);
    for i in 0..shape.size() {
        out.px[i] = fine[i] / (energy[i].sqrt() + 1e-3f32);
    }
    out
}

/// Fraction of 8x8 blocks that contain enough ridge contrast to be usable.
/// The driver requires at least 0.55 before accepting a frame.
pub fn coverage(raw: &[u8], shape: Shape) -> f64 {
    assert_eq!(
        raw.len(),
        shape.size(),
        "raw image must be {} bytes",
        shape.size()
    );
    let (w, h) = (shape.w, shape.h);
    let mut covered = 0usize;
    let mut total = 0usize;

    let mut by = 0;
    while by + 8 <= h {
        let mut bx = 0;
        while bx + 8 <= w {
            let mut sum = 0.0f64;
            let mut sum2 = 0.0f64;
            for y in by..by + 8 {
                for x in bx..bx + 8 {
                    let v = f64::from(raw[y * w + x]);
                    sum += v;
                    sum2 += v * v;
                }
            }
            let mean = sum / 64.0;
            if sum2 / 64.0 - mean * mean > 20.0 * 20.0 {
                covered += 1;
            }
            total += 1;
            bx += 8;
        }
        by += 8;
    }

    covered as f64 / total as f64
}

fn rotate(src: &[f32], dst: &mut [f32], shape: Shape, degrees: f64) {
    let (w, h) = (shape.w, shape.h);
    // Bilinear rotation about the image centre, zero outside (scipy order=1).
    let a = degrees * std::f64::consts::PI / 180.0;
    let (c, s) = (a.cos(), a.sin());
    let cx = (w - 1) as f64 / 2.0;
    let cy = (h - 1) as f64 / 2.0;

    for y in 0..h {
        for x in 0..w {
            let sx = c * (x as f64 - cx) - s * (y as f64 - cy) + cx;
            let sy = s * (x as f64 - cx) + c * (y as f64 - cy) + cy;
            let x0 = sx.floor() as i32;
            let y0 = sy.floor() as i32;
            let fx = sx - f64::from(x0);
            let fy = sy - f64::from(y0);
            let mut v = 0.0f64;

            for dy in 0..=1 {
                for dx in 0..=1 {
                    let xx = x0 + dx;
                    let yy = y0 + dy;
                    let wx = if dx == 1 { fx } else { 1.0 - fx };
                    let wy = if dy == 1 { fy } else { 1.0 - fy };
                    if xx >= 0 && xx < w as i32 && yy >= 0 && yy < h as i32 {
                        v += wx * wy * f64::from(src[yy as usize * w + xx as usize]);
                    }
                }
            }
            dst[y * w + x] = v as f32;
        }
    }
}

fn ncc_shift(a: &[f32], b: &[f32], shape: Shape, dx: i32, dy: i32) -> f64 {
    let (w, h) = (shape.w as i32, shape.h as i32);
    let x0 = if dx < 0 { -dx } else { 0 };
    let x1 = if dx > 0 { w - dx } else { w };
    let y0 = if dy < 0 { -dy } else { 0 };
    let y1 = if dy > 0 { h - dy } else { h };
    let n = i64::from(x1 - x0) * i64::from(y1 - y0);

    if (n as f64) < MIN_OVERLAP * (shape.size() as f64) {
        return -1.0;
    }

    let mut sa = 0.0f64;
    let mut sb = 0.0f64;
    let mut saa = 0.0f64;
    let mut sbb = 0.0f64;
    let mut sab = 0.0f64;

    for y in y0..y1 {
        for x in x0..x1 {
            let va = f64::from(a[(y * w + x) as usize]);
            let vb = f64::from(b[((y + dy) * w + dx + x) as usize]);
            sa += va;
            sb += vb;
            saa += va * va;
            sbb += vb * vb;
            sab += va * vb;
        }
    }

    let n = n as f64;
    let den = (saa - sa * sa / n) * (sbb - sb * sb / n);
    if den <= 1e-12 {
        return 0.0;
    }

    (sab - sa * sb / n) / den.sqrt()
}

/// Best normalised cross-correlation score between a stored template and a
/// probe image. Scores are in `[-1, 1]`; the default accept threshold is 0.65.
pub fn match_score(template: &Preprocessed, probe: &Preprocessed, stop_at: f64) -> f64 {
    assert_eq!(
        template.shape, probe.shape,
        "template and probe dimensions must match"
    );
    let shape = template.shape;
    let mut rotated = vec![0.0f32; shape.size()];
    let mut best = -1.0f64;
    let mut best_rot = 0;
    let mut best_dx = 0;
    let mut best_dy = 0;

    for r in (-ROT_MAX..=ROT_MAX).step_by(ROT_STEP as usize) {
        let p = if r == 0 {
            &probe.px
        } else {
            rotate(&probe.px, &mut rotated, shape, f64::from(r));
            &rotated
        };

        for dy in (-SHIFT_MAX..=SHIFT_MAX).step_by(SHIFT_STEP as usize) {
            for dx in (-SHIFT_MAX..=SHIFT_MAX).step_by(SHIFT_STEP as usize) {
                let s = ncc_shift(&template.px, p, shape, dx, dy);
                if s > best {
                    best = s;
                    best_rot = r;
                    best_dx = dx;
                    best_dy = dy;
                }
            }
        }

        if best >= stop_at {
            return best;
        }
    }

    // 1 px refinement around the best coarse pose.
    let p = if best_rot == 0 {
        &probe.px
    } else {
        rotate(&probe.px, &mut rotated, shape, f64::from(best_rot));
        &rotated
    };
    for dy in best_dy - 1..=best_dy + 1 {
        for dx in best_dx - 1..=best_dx + 1 {
            let s = ncc_shift(&template.px, p, shape, dx, dy);
            if s > best {
                best = s;
            }
        }
    }

    best
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic(seed: u32, shape: Shape) -> Vec<u8> {
        // Deterministic pseudo-random texture with enough contrast for coverage.
        let mut out = vec![0u8; shape.size()];
        let mut state = seed.wrapping_mul(747_796_405).wrapping_add(2_891_336_453);
        for px in &mut out {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *px = (state >> 24) as u8;
        }
        out
    }

    #[test]
    fn identical_images_score_one_88() {
        let shape = Shape::FT9338W;
        let p = preprocess(&synthetic(1, shape), shape);
        assert!((match_score(&p, &p, 2.0) - 1.0).abs() < 1e-6);
    }

    #[test]
    fn identical_images_score_one_96() {
        let shape = Shape::FT9348W;
        let p = preprocess(&synthetic(1, shape), shape);
        assert!((match_score(&p, &p, 2.0) - 1.0).abs() < 1e-6);
    }

    #[test]
    fn unrelated_images_score_low() {
        let shape = Shape::FT9348W;
        let a = preprocess(&synthetic(1, shape), shape);
        let b = preprocess(&synthetic(7, shape), shape);
        let score = match_score(&a, &b, 2.0);
        assert!(
            score < 0.65,
            "unrelated score {score} should be below threshold"
        );
    }

    #[test]
    fn coverage_counts_textured_area() {
        let shape = Shape::FT9348W;
        let blank = vec![128u8; shape.size()];
        assert_eq!(coverage(&blank, shape), 0.0);
        assert!(coverage(&synthetic(3, shape), shape) > 0.5);
    }

    #[test]
    fn preprocess_rejects_bad_size() {
        let res = std::panic::catch_unwind(|| preprocess(&[0u8; 10], Shape::FT9348W));
        assert!(res.is_err());
    }
}
