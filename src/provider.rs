use crate::config::{is_valid_controller_id, Config, RegionConfig};
use crate::gcp::GcpProvider;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default)]
pub struct InstanceInfo {
    pub name: String,
    pub zone: String,
    pub status: String,
    pub ip: Option<String>,
    pub id: String,
    pub creation_timestamp: Option<String>,
    pub last_start_timestamp: Option<String>,
    pub last_stop_timestamp: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub service_accounts: Vec<Value>,
    pub machine_type: String,
    pub provisioning_model: String,
    pub metadata: BTreeMap<String, String>,
    pub metadata_items: Vec<(String, String)>,
    pub metadata_fingerprint: String,
}

#[derive(Debug, Clone)]
pub struct CreatedVm {
    pub name: String,
    pub zone: String,
    pub region_alias: String,
    pub id: String,
    pub ip: String,
    pub host_key: String,
}

#[derive(Debug, Clone)]
pub struct CreateFailure {
    pub message: String,
    pub exit_code: i32,
    pub cleaned_up: bool,
}

#[derive(Debug, Clone)]
pub struct ImageInfo {
    pub name: String,
    pub status: String,
    pub managed_by: Option<String>,
    pub raw: Value,
}

#[derive(Debug, Clone)]
pub struct RunnerVmSpec<'a> {
    pub name: &'a str,
    pub region_alias: &'a str,
    pub region_cfg: &'a RegionConfig,
    pub zone_offset: usize,
    pub run_id: &'a str,
    pub attempt_id: &'a str,
    pub shard: usize,
    pub image_name: &'a str,
    pub machine_type: &'a str,
    pub disk_gb: u32,
}

#[derive(Debug, Clone)]
pub struct BakeRequest<'a> {
    pub region_alias: &'a str,
    pub region_cfg: &'a RegionConfig,
    pub candidate_zones: &'a [String],
    pub idle_seconds: u32,
    pub runner_pub: &'a str,
}

#[derive(Debug, Clone)]
pub struct BakeOutcome {
    pub candidate_image: String,
    pub storage_location: String,
    pub baked_zone: String,
}

pub trait Provider: Send + Sync {
    fn name(&self) -> &'static str;

    fn query_quotas(&self) -> Result<Option<Value>, (String, i32)>;

    fn describe_image(&self, image_name: &str) -> Result<Option<ImageInfo>, (String, i32)>;

    fn delete_image(&self, image_name: &str) -> Result<(), (String, i32)>;

    fn bake_image(
        &self,
        req: &BakeRequest<'_>,
        cancel_check: &dyn Fn() -> bool,
    ) -> Result<BakeOutcome, (String, i32)>;

    fn create_runner_vm(
        &self,
        spec: &RunnerVmSpec<'_>,
        cancel_check: &dyn Fn() -> bool,
    ) -> Result<CreatedVm, CreateFailure>;

    fn describe_vm(
        &self,
        target: &str,
        zone: &str,
        cancel_check: &dyn Fn() -> bool,
    ) -> Result<InstanceInfo, (String, i32)>;

    fn list_managed_vms(&self) -> Result<Vec<InstanceInfo>, (String, i32)>;

    fn start_vm_for_recovery(
        &self,
        instance_id: &str,
        zone: &str,
        previous_host_key: &str,
    ) -> Result<(String, String), (String, i32)>;

    fn stop_vm_by_id_checked(
        &self,
        instance_id: &str,
        zone: &str,
        expected_managed_by: &str,
        wait: bool,
    ) -> Result<bool, (String, i32)>;

    fn delete_vm_by_id_checked(
        &self,
        instance_id: &str,
        zone: &str,
        expected_managed_by: &str,
        require_stopped: bool,
    ) -> Result<bool, (String, i32)>;
}

pub fn build_provider(cfg: &Config) -> Result<Box<dyn Provider>, (String, i32)> {
    match cfg.provider.as_str() {
        "" | "gcp" => {
            if cfg.project.trim().is_empty() {
                return Err((
                    "no GCP project configured; run `cloud-fetch init --project <PROJECT_ID>` or set CLOUD_FETCH_PROJECT"
                        .to_string(),
                    2,
                ));
            }
            if !is_valid_controller_id(&cfg.controller_id) {
                return Err((
                    "no valid controllerId configured; run `cloud-fetch init` first".to_string(),
                    2,
                ));
            }
            Ok(Box::new(GcpProvider::new(cfg.clone())))
        }
        other => Err((
            format!("unsupported provider {other:?} (supported: gcp)"),
            2,
        )),
    }
}
