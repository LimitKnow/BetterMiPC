fn main() {
    println!("cargo:rerun-if-changed=src/ui/app.slint");
    println!("cargo:rerun-if-changed=assets/bettermipc.css");
    println!("cargo:rerun-if-changed=assets/bettermipc.js");
    println!("cargo:rerun-if-changed=resources/bettermipc_gui.rc");
    println!("cargo:rerun-if-changed=resources/bettermipc_gui.exe.manifest");
    println!("cargo:rerun-if-changed=resources/bettermipc_cli.rc");
    println!("cargo:rerun-if-changed=resources/bettermipc_cli.exe.manifest");

    if std::env::var_os("CARGO_FEATURE_GUI").is_some() {
        slint_build::compile("src/ui/app.slint").expect("failed to compile src/ui/app.slint");
    }

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("PROFILE").as_deref() == Ok("release")
        && std::env::var_os("BETTERMIPC_SKIP_MANIFEST").is_none()
    {
        embed_resource::compile_for(
            "resources/bettermipc_cli.rc",
            ["BetterMiPC_CLI"],
            embed_resource::NONE,
        )
        .manifest_optional()
        .expect("failed to embed CLI manifest");

        if std::env::var_os("CARGO_FEATURE_GUI").is_some() {
            embed_resource::compile_for(
                "resources/bettermipc_gui.rc",
                ["BetterMiPC_GUI"],
                embed_resource::NONE,
            )
            .manifest_optional()
            .expect("failed to embed GUI manifest");
        }
    }
}
