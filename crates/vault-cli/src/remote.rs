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

    /// Google Drive OAuth2 access token
    #[arg(long, env = "VAULT_GDRIVE_TOKEN")]
    pub gdrive_token: Option<String>,

    /// OneDrive OAuth2 access token
    #[arg(long, env = "VAULT_ONEDRIVE_TOKEN")]
    pub onedrive_token: Option<String>,

    /// Dropbox OAuth2 access token
    #[arg(long, env = "VAULT_DROPBOX_TOKEN")]
    pub dropbox_token: Option<String>,

    /// Backblaze B2 bucket name
    #[arg(long)]
    pub b2_bucket: Option<String>,
    #[arg(long, default_value = "")]
    pub b2_bucket_id: String,
    #[arg(long, env = "B2_APPLICATION_KEY_ID", default_value = "")]
    pub b2_key_id: String,
    #[arg(long, env = "B2_APPLICATION_KEY", default_value = "")]
    pub b2_app_key: String,

    /// Aliyun OSS bucket name (native protocol)
    #[arg(long)]
    pub oss_bucket: Option<String>,
    #[arg(long, default_value = "")]
    pub oss_endpoint: String,
    #[arg(long, env = "OSS_ACCESS_KEY_ID", default_value = "")]
    pub oss_access_key: String,
    #[arg(long, env = "OSS_ACCESS_KEY_SECRET", default_value = "")]
    pub oss_secret_key: String,

    /// Sub-path prefix inside WebDAV, S3, or cloud drive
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
        if let Some(access_token) = self.gdrive_token {
            return Ok(RemoteConfig::GDrive {
                access_token,
                root: self.remote_root,
            });
        }
        if let Some(access_token) = self.onedrive_token {
            return Ok(RemoteConfig::OneDrive {
                access_token,
                root: self.remote_root,
            });
        }
        if let Some(access_token) = self.dropbox_token {
            return Ok(RemoteConfig::Dropbox {
                access_token,
                root: self.remote_root,
            });
        }
        if let Some(bucket) = self.b2_bucket {
            return Ok(RemoteConfig::B2 {
                application_key_id: self.b2_key_id,
                application_key: self.b2_app_key,
                bucket,
                bucket_id: self.b2_bucket_id,
                root: self.remote_root,
            });
        }
        if let Some(bucket) = self.oss_bucket {
            return Ok(RemoteConfig::Oss {
                endpoint: self.oss_endpoint,
                bucket,
                access_key_id: self.oss_access_key,
                access_key_secret: self.oss_secret_key,
                root: self.remote_root,
            });
        }
        Err("specify one of --remote-fs, --webdav-endpoint, --s3-bucket, --gdrive-token, --onedrive-token, --dropbox-token, --b2-bucket, or --oss-bucket".into())
    }
}
