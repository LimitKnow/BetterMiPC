use std::path::Path;

fn emit_rerun_recursive(path: &Path) {
    if !path.exists() {
        return;
    }
    println!("cargo:rerun-if-changed={}", path.display());
    if path.is_dir() {
        let mut entries: Vec<_> = std::fs::read_dir(path)
            .expect("failed to read UI asset directory")
            .map(|e| e.expect("failed to read UI asset entry").path())
            .collect();
        entries.sort();
        for entry in entries {
            emit_rerun_recursive(&entry);
        }
    }
}

fn main() {
    println!("cargo:rerun-if-changed=src/ui/app.slint");
    emit_rerun_recursive(Path::new("src/ui/glass"));
    println!("cargo:rerun-if-changed=assets/bettermipc.css");
    println!("cargo:rerun-if-changed=assets/bettermipc.js");
    println!("cargo:rerun-if-changed=resources/bettermipc_gui.rc");
    println!("cargo:rerun-if-changed=resources/bettermipc_gui.exe.manifest");
    println!("cargo:rerun-if-changed=resources/bettermipc_cli.rc");
    println!("cargo:rerun-if-changed=resources/bettermipc_cli.exe.manifest");

    if std::env::var_os("CARGO_FEATURE_GUI").is_some() {
        let config = slint_build::CompilerConfiguration::new()
            .embed_resources(slint_build::EmbedResourcesKind::EmbedFiles);
        slint_build::compile_with_config("src/ui/app.slint", config)
            .expect("failed to compile src/ui/app.slint");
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
