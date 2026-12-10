use std::env;
use std::fs;
use std::path::PathBuf;

pub struct VmAsset {
    pub name: &'static str,
    pub mode: u32,
    pub bytes: &'static [u8],
}

pub const EMBEDDED_VM_ASSETS: &[VmAsset] = &[
    VmAsset {
        name: "bake.sh",
        mode: 0o755,
        bytes: include_bytes!("../vm/bake.sh"),
    },
    VmAsset {
        name: "cloud-fetch-exec",
        mode: 0o755,
        bytes: include_bytes!("../vm/cloud-fetch-exec"),
    },
    VmAsset {
        name: "cloud-fetch-pull-tar",
        mode: 0o755,
        bytes: include_bytes!("../vm/cloud-fetch-pull-tar"),
    },
    VmAsset {
        name: "cloud-fetch-idle",
        mode: 0o755,
        bytes: include_bytes!("../vm/cloud-fetch-idle"),
    },
    VmAsset {
        name: "cloud-fetch-idle.service",
        mode: 0o644,
        bytes: include_bytes!("../vm/cloud-fetch-idle.service"),
    },
    VmAsset {
        name: "cloud-fetch-idle.timer",
        mode: 0o644,
        bytes: include_bytes!("../vm/cloud-fetch-idle.timer"),
    },
    VmAsset {
        name: "cloud-fetch-keygen",
        mode: 0o755,
        bytes: include_bytes!("../vm/cloud-fetch-keygen"),
    },
    VmAsset {
        name: "cloud-fetch-keygen.service",
        mode: 0o644,
        bytes: include_bytes!("../vm/cloud-fetch-keygen.service"),
    },
    VmAsset {
        name: "cloud-fetch-publish-hostkey",
        mode: 0o755,
        bytes: include_bytes!("../vm/cloud-fetch-publish-hostkey"),
    },
    VmAsset {
        name: "cloud-fetch-publish-hostkey.service",
        mode: 0o644,
        bytes: include_bytes!("../vm/cloud-fetch-publish-hostkey.service"),
    },
];

pub struct LoadedVmAsset {
    pub name: &'static str,
    pub mode: u32,
    pub bytes: Vec<u8>,
}

pub fn load_vm_assets() -> Result<Vec<LoadedVmAsset>, String> {
    if let Some(override_dir) = env::var_os("CLOUD_FETCH_VM_DIR") {
        let dir = PathBuf::from(override_dir);
        if !dir.is_dir() {
            return Err(format!("CLOUD_FETCH_VM_DIR {} does not exist", dir.display()));
        }
        let mut out = Vec::with_capacity(EMBEDDED_VM_ASSETS.len());
        for asset in EMBEDDED_VM_ASSETS {
            let src = dir.join(asset.name);
            if !src.is_file() {
                return Err(format!("missing VM asset file: {}", src.display()));
            }
            let bytes = fs::read(&src).map_err(|e| format!("failed reading {}: {e}", src.display()))?;
            out.push(LoadedVmAsset {
                name: asset.name,
                mode: asset.mode,
                bytes,
            });
        }
        return Ok(out);
    }
    Ok(EMBEDDED_VM_ASSETS
        .iter()
        .map(|a| LoadedVmAsset {
            name: a.name,
            mode: a.mode,
            bytes: a.bytes.to_vec(),
        })
        .collect())
}
