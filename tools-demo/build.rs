fn main() {
    // Rebuild when templates are added or changed.
    println!("cargo:rerun-if-changed=templates");
}
