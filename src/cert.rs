use anyhow::Result;
use rcgen::{Certificate, CertificateParams, SanType};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

pub fn generate_self_signed(host: &str) -> Result<(String, String)> {
    let mut params = CertificateParams::default();
    params.subject_alt_names = vec![SanType::DnsName(host.to_string())];
    let cert = Certificate::from_params(params)?;
    let cert_pem = cert.serialize_pem()?;
    let key_pem = cert.serialize_private_key_pem();
    Ok((cert_pem, key_pem))
}

pub fn load_or_generate(cert_path: &Path, key_path: &Path, host: &str) -> Result<(String, String)> {
    if cert_path.exists() && key_path.exists() {
        let cert = fs::read_to_string(cert_path)?;
        let key = fs::read_to_string(key_path)?;
        return Ok((cert, key));
    }
    let (cert, key) = generate_self_signed(host)?;
    if let Some(parent) = cert_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(cert_path, &cert)?;
    fs::write(key_path, &key)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(key_path, fs::Permissions::from_mode(0o600))?;
    }
    Ok((cert, key))
}

pub fn cert_fingerprint(cert_pem: &str) -> Result<String> {
    let pem = pem::parse(cert_pem)?;
    let digest = Sha256::digest(pem.contents());
    Ok(hex::encode(digest))
}
