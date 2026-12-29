//! Embeds the multi-size Hopper application icon into the Windows `.exe` PE resources.

fn main() {
    println!("cargo:rerun-if-changed=../../assets/hopper.ico");

    #[cfg(windows)]
    {
        if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
            let mut res = winresource::WindowsResource::new();
            res.set_icon("../../assets/hopper.ico");
            res.set("ProductName", "Hopper");
            res.set("FileDescription", "Hopper — Native API Client");
            if let Err(err) = res.compile() {
                panic!("failed to compile Windows icon resource: {err}");
            }
        }
    }
}
