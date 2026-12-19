use std::path::PathBuf;

use clap::Args;
use vault_sync::RemoteConfig;

#[derive(Debug, Args)]
pub struct RemoteArgs {
    /// Local or mounted NAS directory used as encrypted remote store
    #[arg(long)]
    pub remote_fs: Option<PathBuf>,

    /// WebDAV endpoint URL (e.g. `<https://nas.example.com/dav>`)
    #[arg(long)]
    pub webdav_endpoint: Option<String>,
    #[arg(long, default_value = "")]
    pub webdav_user: String,
    #[arg(long, env = "VAULT_WEBDAV_PASSWORD", default_value = "")]
    pub webdav_password: String,

    /// S3 bucket name (AWS S3 / MinIO / Cloudflare R2 / Aliyun OSS)
    #[arg(long)]
    pub s3_bucket: Option<String>,
    #[arg(long, default_value = "")]
    pub s3_endpoint: String,
    #[arg(long, default_value = "auto")]
    pub s3_region: String,
    #[arg(long, env = "AWS_ACCESS_KEY_ID", default_value = "")]
    pub s3_access_key: String,
    #[arg(long, env = "AWS_SECRET_ACCESS_KEY", default_value = "")]
    pub s3_secret_key: String,

    /// Sub-path prefix inside WebDAV or S3 bucket
    #[arg(long, default_value = "/")]
    pub remote_root: String,
}

impl RemoteArgs {
    pub fn into_remote_config(self) -> Result<RemoteConfig, String> {
        if let Some(root) = self.remote_fs {
            return Ok(RemoteConfig::Fs { root });
        }
        if let Some(endpoint) = self.webdav_endpoint {
            return Ok(RemoteConfig::WebDav {
                endpoint,
                username: self.webdav_user,
                password: self.webdav_password,
                root: self.remote_root,
            });
        }
        if let Some(bucket) = self.s3_bucket {
            return Ok(RemoteConfig::S3 {
                endpoint: self.s3_endpoint,
                region: self.s3_region,
                bucket,
                access_key_id: self.s3_access_key,
                secret_access_key: self.s3_secret_key,
                root: self.remote_root,
            });
        }
        Err("specify one of --remote-fs, --webdav-endpoint, or --s3-bucket".into())
    }
}
