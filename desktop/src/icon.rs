//! Weft's icon, drawn here: for the panel, the window and notifications.

/// The corners of the W, in a square of 108 (as in the phone apps' icons).
const W: [(f32, f32); 5] = [
    (24.0, 32.0),
    (39.0, 76.0),
    (54.0, 44.0),
    (69.0, 76.0),
    (84.0, 32.0),
];

/// `size` by `size` pixels of RGBA. Gray unless a network is connected.
pub fn draw(size: u32, connected: bool) -> Vec<u8> {
    let back = match connected {
        true => [0x25, 0x63, 0xeb],
        false => [0x6b, 0x74, 0x80],
    };
    let scale = 108.0 / size as f32;
    // thicker where it's tiny
    let width = if size <= 32 { 6.0 } else { 4.5 };
    let mut pixels = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let p = ((x as f32 + 0.5) * scale, (y as f32 + 0.5) * scale);
            let line = W
                .windows(2)
                .map(|ends| distance(p, ends[0], ends[1]))
                .fold(f32::MAX, f32::min);
            // how much of the pixel each covers
            let line = ((width - line) / scale + 0.5).clamp(0.0, 1.0);
            let square = (0.5 - rounded_square(p) / scale).clamp(0.0, 1.0);
            for c in back {
                pixels.push((c as f32 + (255.0 - c as f32) * line) as u8);
            }
            pixels.push((square * 255.0) as u8);
        }
    }
    pixels
}

fn distance(p: (f32, f32), a: (f32, f32), b: (f32, f32)) -> f32 {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let along = ((p.0 - a.0) * dx + (p.1 - a.1) * dy) / (dx * dx + dy * dy);
    let along = along.clamp(0.0, 1.0);
    (p.0 - a.0 - along * dx).hypot(p.1 - a.1 - along * dy)
}

/// Distance to the edge of the background, negative inside.
fn rounded_square(p: (f32, f32)) -> f32 {
    const RADIUS: f32 = 24.0;
    let x = ((p.0 - 54.0).abs() - (54.0 - RADIUS)).max(0.0);
    let y = ((p.1 - 54.0).abs() - (54.0 - RADIUS)).max(0.0);
    x.hypot(y) - RADIUS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_on_a_square() {
        for size in [16, 22, 64] {
            let icon = draw(size, true);
            assert_eq!(icon.len(), (size * size * 4) as usize);
            let pixel = |x: u32, y: u32| &icon[((y * size + x) * 4) as usize..][..4];
            assert_eq!(pixel(0, 0)[3], 0, "a round corner");
            assert_eq!(pixel(size / 2, size / 8), [0x25, 0x63, 0xeb, 255]);
            assert!(pixel(size / 2, size * 46 / 108)[0] > 0xc0, "the W");
        }
    }
}
