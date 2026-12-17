use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=assets/icons/shuddhi.ico");
    println!("cargo:rerun-if-changed=assets/icons/shuddhi.png");
    println!("cargo:rerun-if-changed=assets/icons/tray_active_32.rgba");
    println!("cargo:rerun-if-changed=assets/icons/tray_paused_32.rgba");
    println!("cargo:rerun-if-changed=assets/icons/tray_macos_template_36.rgba");
    println!("cargo:rerun-if-changed=assets/icons/tray_macos_paused_36.rgba");
    println!("cargo:rerun-if-changed=assets/icons/tray_active_64.rgba");
    println!("cargo:rerun-if-changed=assets/icons/tray_paused_64.rgba");

    embed_platform_resources();
}

#[cfg(target_os = "windows")]
fn embed_platform_resources() {
    let icon_path = Path::new("assets/icons/shuddhi.ico");
    if !icon_path.exists() {
        panic!(
            "Missing Windows application icon at {}",
            icon_path.display()
        );
    }

    let mut res = winresource::WindowsResource::new();
    res.set_icon("assets/icons/shuddhi.ico");
    res.set("ProductName", "Shuddhi");
    res.set("FileDescription", "Shuddhi Intelligent URL Privacy Engine");
    res.set("CompanyName", "Shuddhi");
    res.set("InternalName", "shuddhi");
    res.set("OriginalFilename", "shuddhi.exe");
    res.compile()
        .expect("failed to compile Windows icon and version resources");
}

#[cfg(not(target_os = "windows"))]
fn embed_platform_resources() {
    let _ = Path::new("assets/icons/shuddhi.png");
}
