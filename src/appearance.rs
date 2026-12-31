//! Appearance: the switch for the heavy effects (blur, motion). Off on slow computers: the app then draws no
//! backdrop blur and no animation (`.app.lite` in main.css).
//!
//! The background textures (noise, squares, stripes, rings) are gone: nothing is drawn behind the app any more.
//! The switch is kept in localStorage ("xvapp"); an older value that still carries the texture fields is read as is.

use dioxus::prelude::*;

#[derive(Clone, PartialEq, Debug)]
pub struct Appearance {
    /// Blur and motion.
    pub heavy: bool,
}

impl Default for Appearance {
    fn default() -> Self {
        Appearance { heavy: true }
    }
}

pub static APPEARANCE: GlobalSignal<Appearance> = Signal::global(Appearance::default);

/// Reads the saved switch once, at start. A missing or broken value keeps the default. Also removes the texture
/// fields of an older saved value, so no leftover can bring a texture back.
pub async fn load() {
    let mut ev = document::eval(
        "(function(){var v=localStorage.getItem('xvapp')||'';var p=v.split('|');\
         if(p.length==4){localStorage.setItem('xvapp','false|grid-noise|0.00|'+p[3]);}\
         dioxus.send(v)})()",
    );
    let Ok(s) = ev.recv::<String>().await else { return };
    let parts: Vec<&str> = s.split('|').collect();
    if parts.len() != 4 {
        return;
    }
    *APPEARANCE.write() = Appearance { heavy: parts[3] == "true" };
}
