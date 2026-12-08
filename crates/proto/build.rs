fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A vendored protoc, so builds need no system protobuf compiler.
    // SAFETY: build scripts are single-threaded.
    unsafe { std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?) };
    println!("cargo:rerun-if-changed=proto/rustynail.proto");
    tonic_prost_build::configure().compile_protos(&["proto/rustynail.proto"], &["proto"])?;
    Ok(())
}
