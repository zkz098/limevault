fn main() {
    println!("cargo:rerun-if-changed=lang");
    println!("cargo:rerun-if-changed=ui");

    let config = slint_build::CompilerConfiguration::new()
        .with_scale_factor(2.0)
        .with_default_translation_context(slint_build::DefaultTranslationContext::None)
        .with_bundled_translations("lang");

    slint_build::compile_with_config("ui/app.slint", config).expect("failed to compile Slint UI");
}
