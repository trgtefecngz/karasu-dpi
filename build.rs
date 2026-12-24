fn main() {
    let style = slint_build::CompilerConfiguration::new().with_style("fluent".into());
    slint_build::compile_with_config("ui/panel.slint", style).expect("ui/panel.slint");

    // The catalogue is a readable file in the repo and a third of its size in the exe.
    println!("cargo:rerun-if-changed=res/catalogue.txt");
    let text = std::fs::read("res/catalogue.txt").expect("res/catalogue.txt");
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    std::fs::write(
        out.join("catalogue"),
        miniz_oxide::deflate::compress_to_vec(&text, 9),
    )
    .expect("write catalogue");

    println!("cargo:rerun-if-changed=res/karasu-dpi.rc");
    println!("cargo:rerun-if-changed=res/karasu-dpi.manifest");
    println!("cargo:rerun-if-changed=res/karasu-dpi.ico");
    // Cargo is the single source of the Windows product and file version.
    let version = env!("CARGO_PKG_VERSION");
    let major = env!("CARGO_PKG_VERSION_MAJOR");
    let minor = env!("CARGO_PKG_VERSION_MINOR");
    let patch = env!("CARGO_PKG_VERSION_PATCH");
    std::fs::write(
        out.join("karasu-version.h"),
        format!(
            "#define KARASU_VERSION_NUMBERS {major},{minor},{patch},0\n#define KARASU_VERSION_TEXT \"{version}\"\n"
        ),
    )
    .expect("write Windows version resource");
    // The preview exe gets no manifest: it must start without administrator rights.
    embed_resource::compile_for(
        "res/karasu-dpi.rc",
        ["karasu-dpi", "karasu-dpi-cli"],
        embed_resource::ParamsIncludeDirs([&out]),
    )
    .manifest_required()
    .expect("compile Windows resources");

    // windivert-sys links the WinDivert.dll import library (see .cargo/config.toml). Delay-load
    // the DLL so the exe starts without WinDivert.dll beside it; `driver::ensure_extracted`
    // extracts and loads it before the first WinDivert call. Needs delayimp.lib.
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-link-arg=/DELAYLOAD:WinDivert.dll");
    println!("cargo:rustc-link-arg=delayimp.lib");
    // One function of advapi32.dll lives in CRYPTBASE.dll. Named directly, Windows looks that file up
    // beside the exe before the first line of ours runs; delayed, `platform::harden` comes first.
    println!("cargo:rustc-link-arg=/DELAYLOAD:advapi32.dll");

    // Windows' own DLLs come from System32 only, never from the folder the exe was downloaded to:
    // any program can put a file there, and ours runs elevated.
    println!("cargo:rustc-link-arg=/DEPENDENTLOADFLAG:0x800");
}
