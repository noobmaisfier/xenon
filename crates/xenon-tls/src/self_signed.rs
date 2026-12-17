use rcgen::{generate_simple_self_signed, CertifiedKey};

/// Generate an in-memory self-signed X.509 certificate + PKCS#8 private key PEM pair.
pub fn generate_self_signed_pem(domains: &[String]) -> Result<(String, String), rcgen::Error> {
    let mut san_list: Vec<String> = if domains.is_empty() {
        vec!["localhost".to_string(), "127.0.0.1".to_string()]
    } else {
        domains.to_vec()
    };
    if !san_list.iter().any(|d| d == "localhost") {
        san_list.push("localhost".to_string());
    }
    if !san_list.iter().any(|d| d == "127.0.0.1") {
        san_list.push("127.0.0.1".to_string());
    }

    let CertifiedKey { cert, signing_key } = generate_simple_self_signed(san_list)?;
    Ok((cert.pem(), signing_key.serialize_pem()))
}
