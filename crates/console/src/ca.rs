//! The node CA: signs node client certificates and the console's gRPC server
//! certificate. Its key is stored sealed with the deployment secret.

use anyhow::{Context, Result, anyhow};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SerialNumber,
};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::crypto::{Sealer, random_bytes, sha256_hex};

pub const NODE_CERT_DAYS: i64 = 90;
const CA_NAME: &str = "RustyNail node CA";

pub struct Ca {
    pub cert_pem: String,
    pub fingerprint: String,
    key: KeyPair,
}

pub struct Issued {
    pub cert_pem: String,
    pub fingerprint: String,
    pub serial: String,
    pub not_after: OffsetDateTime,
}

pub fn pem_fingerprint(pem: &str) -> Result<String> {
    let der =
        CertificateDer::from_pem_slice(pem.as_bytes()).map_err(|e| anyhow!("bad certificate PEM: {e}"))?;
    Ok(sha256_hex(&der))
}

fn serial() -> (SerialNumber, String) {
    let mut b = random_bytes::<16>();
    b[0] &= 0x7f; // positive
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    (SerialNumber::from_slice(&b), hex)
}

impl Ca {
    pub async fn load_or_create(db: &PgPool, sealer: &Sealer) -> Result<Ca> {
        if let Some((cert_pem, sealed)) =
            sqlx::query_as::<_, (String, Vec<u8>)>("SELECT cert_pem, key_sealed FROM ca WHERE id = 1")
                .fetch_optional(db)
                .await?
        {
            let key_pem = String::from_utf8(sealer.open(&sealed).context("opening the CA key")?)?;
            let key = KeyPair::from_pem(&key_pem)?;
            let fingerprint = pem_fingerprint(&cert_pem)?;
            return Ok(Ca {
                cert_pem,
                fingerprint,
                key,
            });
        }
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, CA_NAME);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::hours(1);
        params.not_after = now + Duration::days(3650);
        params.serial_number = Some(serial().0);
        let cert = params.self_signed(&key)?;
        let cert_pem = cert.pem();
        let inserted = sqlx::query(
            "INSERT INTO ca (id, cert_pem, key_sealed) VALUES (1, $1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(&cert_pem)
        .bind(sealer.seal(key.serialize_pem().as_bytes()))
        .execute(db)
        .await?;
        if inserted.rows_affected() == 0 {
            // Another console instance won the race.
            return Box::pin(Ca::load_or_create(db, sealer)).await;
        }
        log::info!("created node CA");
        Ok(Ca {
            fingerprint: sha256_hex(cert.der()),
            cert_pem,
            key,
        })
    }

    fn issuer(&self) -> Result<Issuer<'static, &KeyPair>> {
        Ok(Issuer::from_ca_cert_pem(&self.cert_pem, &self.key)?)
    }

    /// Signs a node's CSR. Only the public key is taken from the request; the
    /// subject is the node id and the certificate is for client auth only.
    pub fn sign_node(&self, csr_pem: &str, node_id: Uuid) -> Result<Issued> {
        let mut csr = CertificateSigningRequestParams::from_pem(csr_pem).context("parsing the CSR")?;
        let mut p = CertificateParams::default();
        p.distinguished_name = DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, node_id.to_string());
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let now = OffsetDateTime::now_utc();
        p.not_before = now - Duration::minutes(10);
        p.not_after = now + Duration::days(NODE_CERT_DAYS);
        let (sn, serial) = serial();
        p.serial_number = Some(sn);
        p.use_authority_key_identifier_extension = true;
        csr.params = p;
        let cert = csr.signed_by(&self.issuer()?)?;
        Ok(Issued {
            fingerprint: sha256_hex(cert.der()),
            cert_pem: cert.pem(),
            serial,
            not_after: csr.params.not_after,
        })
    }

    /// The gRPC server identity: (certificate chain PEM including the CA, key PEM).
    pub fn server_identity(&self) -> Result<(String, String)> {
        let key = KeyPair::generate()?;
        let mut p = CertificateParams::new(vec![rustynail_proto::SERVER_NAME.to_string()])?;
        p.distinguished_name = DistinguishedName::new();
        p.distinguished_name
            .push(DnType::CommonName, rustynail_proto::SERVER_NAME);
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let now = OffsetDateTime::now_utc();
        p.not_before = now - Duration::minutes(10);
        p.not_after = now + Duration::days(365);
        p.serial_number = Some(serial().0);
        p.use_authority_key_identifier_extension = true;
        let cert = p.signed_by(&key, &self.issuer()?)?;
        Ok((format!("{}{}", cert.pem(), self.cert_pem), key.serialize_pem()))
    }
}

/// A self-signed HTTPS certificate for first start (replace with your own).
pub fn self_signed_https(names: &[String]) -> Result<(String, String)> {
    let key = KeyPair::generate()?;
    let mut p = CertificateParams::new(names.to_vec())?;
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name.push(
        DnType::CommonName,
        names.first().cloned().unwrap_or_else(|| "rustynail".into()),
    );
    let now = OffsetDateTime::now_utc();
    p.not_before = now - Duration::hours(1);
    p.not_after = now + Duration::days(825);
    p.serial_number = Some(serial().0);
    let cert = p.self_signed(&key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_node_csr() {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, CA_NAME);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let cert = params.self_signed(&key).unwrap();
        let ca = Ca {
            fingerprint: sha256_hex(cert.der()),
            cert_pem: cert.pem(),
            key,
        };
        let node_key = KeyPair::generate().unwrap();
        let csr = CertificateParams::new(vec![])
            .unwrap()
            .serialize_request(&node_key)
            .unwrap()
            .pem()
            .unwrap();
        let id = Uuid::new_v4();
        let issued = ca.sign_node(&csr, id).unwrap();
        assert_eq!(pem_fingerprint(&issued.cert_pem).unwrap(), issued.fingerprint);
        let (chain, _) = ca.server_identity().unwrap();
        assert!(chain.matches("BEGIN CERTIFICATE").count() == 2);
    }
}
