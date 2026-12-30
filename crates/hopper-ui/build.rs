//! Embeds the multi-size Hopper application icon and version metadata into the Windows `.exe`
//! PE resources, and tracks `HOPPER_VERSION` for tag-driven release builds.

fn main() {
    println!("cargo:rerun-if-changed=../../assets/hopper.ico");
    println!("cargo:rerun-if-env-changed=HOPPER_VERSION");

    #[cfg(windows)]
    {
        if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
            let version = std::env::var("HOPPER_VERSION")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
            let mut res = winresource::WindowsResource::new();
            res.set_icon("../../assets/hopper.ico");
            res.set("ProductName", "Hopper");
            res.set("FileDescription", "Hopper — Native API Client");
            res.set("ProductVersion", &version);
            res.set("FileVersion", &version);
            if let Err(err) = res.compile() {
                panic!("failed to compile Windows icon resource: {err}");
            }
        }
    }
}
