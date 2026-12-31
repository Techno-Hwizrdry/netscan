use super::text_colors::*;
use colored::*;
use std::collections::BTreeMap;
use std::fmt;

pub struct Host {
    pub ip: String,
    pub ports: BTreeMap<u16, String>,
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}", self.ip.truecolor(R, G, B))?;
        for (port, desc) in &self.ports {
            writeln!(
                f,
                "\t\t{} -> {}",
                port.to_string().truecolor(_R, _G, _B),
                desc.truecolor(_R, _G, _B)
            )?;
        }
        Ok(())
    }
}
