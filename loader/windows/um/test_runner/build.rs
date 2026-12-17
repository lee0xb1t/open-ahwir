fn main() {
    println!("cargo:rerun-if-changed=test_runner-manifest.rc");
    println!("cargo:rerun-if-changed=test_runner.exe.manifest");

    embed_resource::compile("test_runner-manifest.rc", embed_resource::NONE)
        .manifest_required()
        .unwrap();
}
