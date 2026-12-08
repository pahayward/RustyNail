fn main() {
    // The web UI (web/dist, built with `npm run build`) is embedded in release
    // builds; rebuild when it changes.
    println!("cargo:rerun-if-changed=../../web/dist");
}
