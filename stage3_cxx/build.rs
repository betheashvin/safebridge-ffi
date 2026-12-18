fn main() {
    let mut build = cxx_build::bridge("src/lib.rs");
    build.std("c++17");
    // Match the C++ side's sanitizer flags when building the instrumented
    // variant so the generated cxx glue is covered too.
    if std::env::var_os("SAFEBRIDGE_SANITIZE").is_some() {
        build.flag("-fsanitize=address,undefined");
        build.flag("-fno-omit-frame-pointer");
    }
    build.compile("safebridge_stage3_cxx");
    println!("cargo:rerun-if-changed=src/lib.rs");
    println!("cargo:rerun-if-env-changed=SAFEBRIDGE_SANITIZE");
}
