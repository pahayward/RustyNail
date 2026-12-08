use anyhow::{Context as _, anyhow};
use aya_build::Toolchain;

/// The eBPF crate needs nightly; pin the toolchain that bpf-linker was tested with.
const EBPF_TOOLCHAIN: &str = "nightly-2026-10-23";

fn main() -> anyhow::Result<()> {
    let cargo_metadata::Metadata { packages, .. } = cargo_metadata::MetadataCommand::new()
        .no_deps()
        .exec()
        .context("MetadataCommand::exec")?;
    let pkg = packages
        .into_iter()
        .find(|p| p.name.as_str() == "rustynail-ebpf")
        .ok_or_else(|| anyhow!("rustynail-ebpf package not found"))?;
    let root = pkg
        .manifest_path
        .parent()
        .ok_or_else(|| anyhow!("no parent for {}", pkg.manifest_path))?;
    aya_build::build_ebpf(
        [aya_build::Package {
            name: pkg.name.as_str(),
            root_dir: root.as_str(),
            ..Default::default()
        }],
        Toolchain::Custom(EBPF_TOOLCHAIN),
    )
}
