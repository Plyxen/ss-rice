// The look of steam-rice and discord-rice: the misty wallpaper, Iosevka and the logo, for the window and the report.
use std::ptr::{null, null_mut};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::Graphics::GdiPlus::*;
use windows_sys::Win32::UI::Shell::SHCreateMemStream;

pub const REGULAR: &[u8] = include_bytes!("../res/iosevka-400.ttf");
pub const SEMIBOLD: &[u8] = include_bytes!("../res/iosevka-600.ttf");
/// discord-rice-icons.ttf with a full name table, which Windows insists on.
const ICONS: &[u8] = include_bytes!("../res/icons.ttf");
pub const WALLPAPER: &[u8] = include_bytes!("../res/wallpaper.jpg");
/// The logo's place in the icon font.
pub const LOGO: &str = "\u{E001}";

/// Makes the fonts known to this program only, and tells whether Iosevka and the logo can be used:
/// a PC can be set to refuse fonts that are not installed.
pub fn load_fonts() -> (bool, bool) {
    let load = |f: &[u8]| unsafe {
        let mut n = 0u32;
        !AddFontMemResourceEx(f.as_ptr() as *const _, f.len() as u32, null(), &mut n).is_null() && n > 0
    };
    (load(REGULAR) && load(SEMIBOLD), load(ICONS))
}

/// The wallpaper in shades of grey.
pub struct Picture {
    w: usize,
    h: usize,
    px: Vec<u8>,
}
impl Picture {
    /// Needs GDI+ to be running. A picture that cannot be read becomes plain grey.
    pub fn load() -> Picture {
        unsafe {
            // Both objects live as long as the program.
            let stream = SHCreateMemStream(WALLPAPER.as_ptr(), WALLPAPER.len() as u32);
            let mut bmp: *mut GpBitmap = null_mut();
            let (mut w, mut h) = (0u32, 0u32);
            if !stream.is_null() && GdipCreateBitmapFromStream(stream as *mut _, &mut bmp) == 0 && !bmp.is_null() {
                GdipGetImageWidth(bmp as *mut _, &mut w);
                GdipGetImageHeight(bmp as *mut _, &mut h);
            }
            if w < 2 || h < 2 {
                return Picture { w: 2, h: 2, px: vec![90; 4] };
            }
            let mut px = Vec::with_capacity((w * h) as usize);
            for y in 0..h {
                for x in 0..w {
                    let mut c = 0u32;
                    GdipBitmapGetPixel(bmp, x as i32, y as i32, &mut c);
                    px.push(((c & 0xFF) + (c >> 8 & 0xFF) * 2 + (c >> 16 & 0xFF)).div_ceil(4).min(255) as u8);
                }
            }
            Picture { w: w as usize, h: h as usize, px }
        }
    }

    /// The wallpaper over the whole window, with the shades of the theme and a little grain.
    pub fn backdrop(&self, w: i32, h: i32) -> HBITMAP {
        let (w, h) = (w.max(1) as usize, h.max(1) as usize);
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32, biWidth: w as i32, biHeight: -(h as i32), biPlanes: 1, biBitCount: 32, biCompression: BI_RGB,
                biSizeImage: 0, biXPelsPerMeter: 0, biYPelsPerMeter: 0, biClrUsed: 0, biClrImportant: 0,
            },
            bmiColors: [RGBQUAD { rgbBlue: 0, rgbGreen: 0, rgbRed: 0, rgbReserved: 0 }],
        };
        let mut bits = null_mut();
        let bmp = unsafe { CreateDIBSection(null_mut(), &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0) };
        if bmp.is_null() || bits.is_null() {
            return null_mut();
        }
        let out = unsafe { std::slice::from_raw_parts_mut(bits as *mut u32, w * h) };
        let rows = h.div_ceil(4);
        std::thread::scope(|s| {
            for (i, part) in out.chunks_mut(rows * w).enumerate() {
                s.spawn(move || part.chunks_mut(w).enumerate().for_each(|(y, row)| self.row(row, i * rows + y, h)));
            }
        });
        bmp
    }
    fn row(&self, row: &mut [u32], y: usize, h: usize) {
        let w = row.len();
        let scale = (w as f32 / (self.w - 1) as f32).max(h as f32 / (self.h - 1) as f32);
        let at = |v: usize, full: usize, src: usize| {
            let p = ((v as f32 - (full as f32 - (src - 1) as f32 * scale) / 2.0) / scale).clamp(0.0, (src - 1) as f32 - 0.001);
            (p as usize, p.fract())
        };
        let (sy, ty) = at(y, h, self.h);
        let fy = y as f32 / h as f32;
        for (x, out) in row.iter_mut().enumerate() {
            let (sx, tx) = at(x, w, self.w);
            let g = |x: usize, y: usize| self.px[y * self.w + x] as f32;
            let v = (g(sx, sy) * (1.0 - tx) + g(sx + 1, sy) * tx) * (1.0 - ty) + (g(sx, sy + 1) * (1.0 - tx) + g(sx + 1, sy + 1) * tx) * ty;
            let fx = x as f32 / w as f32;
            // Darker at the left, where the lists are, at the top right, where the sky is brightest, and at the edges.
            let left = if fx < 0.3 { 0.5 - 0.2 * fx / 0.3 } else { 0.3 * (1.0 - (fx - 0.3) / 0.2).max(0.0) };
            let sky = 0.4 * (1.0 - (((fx - 0.7) / 0.6).powi(2) + (fy / 0.8).powi(2)).sqrt()).max(0.0);
            let edge = 0.45 * (((((fx - 0.6) / 0.85).powi(2) + ((fy - 0.4) / 0.85).powi(2)).sqrt() - 0.35) / 0.65).clamp(0.0, 1.0);
            let mut n = (x as u32).wrapping_mul(374_761_393) ^ (y as u32).wrapping_mul(668_265_263);
            n = (n ^ n >> 13).wrapping_mul(1_274_126_177);
            let grain = ((n ^ n >> 16) & 0xFF) as f32 / 255.0 * 5.0;
            let v = (9.0 + v * 0.4 * (1.0 - left) * (1.0 - sky) * (1.0 - edge) + grain) as u32;
            *out = v << 16 | v << 8 | v;
        }
    }
}

pub fn base64(b: &[u8]) -> String {
    const SET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::with_capacity(b.len() / 3 * 4 + 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            o.push(if i <= c.len() { SET[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    o
}

#[cfg(test)]
mod tests {
    #[test]
    fn base64_padding() {
        assert_eq!(super::base64(b"Man"), "TWFu");
        assert_eq!(super::base64(b"Ma"), "TWE=");
        assert_eq!(super::base64(b"M"), "TQ==");
    }
}
