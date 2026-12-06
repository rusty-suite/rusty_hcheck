//! Signature numérique des programmes Windows (Authenticode : `.exe`, `.dll`, `.sys`…).
//!
//! Lecture **sans dépendre du système** (même résultat sous Windows et Linux) :
//! - la signature PKCS#7 rangée à la fin du fichier (table des certificats du format PE) ;
//! - le certificat du signataire (nom, émetteur, validité, numéro de série, empreintes) ;
//! - l'horodatage (date de la signature, autorité d'horodatage) ;
//! - l'empreinte du contenu, recalculée et comparée à celle que la signature a scellée :
//!   un fichier modifié après la signature est repéré.
//!
//! Sous Windows, [`system_trust`] demande en plus au système si la signature est **digne de
//! confiance** (chaîne jusqu'à une autorité reconnue, signature cryptographique valide,
//! certificat non révoqué ni banni). Sous Linux, cette vérification n'est pas faite : la page
//! le dit.

use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier, SignerInfo};
use der::asn1::{Any, GeneralizedTime, ObjectIdentifier, OctetString, UtcTime};
use der::{Decode, Encode, Tag, Tagged};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use x509_cert::name::Name;
use x509_cert::Certificate;

/// Identifiants (OID) utilisés.
mod oid {
    use der::asn1::ObjectIdentifier as O;
    pub const SIGNED_DATA: O = O::new_unwrap("1.2.840.113549.1.7.2");
    pub const COMMON_NAME: O = O::new_unwrap("2.5.4.3");
    pub const ORGANIZATION: O = O::new_unwrap("2.5.4.10");
    pub const SIGNING_TIME: O = O::new_unwrap("1.2.840.113549.1.9.5");
    /// Contre-signature d'horodatage (ancienne forme, PKCS#9).
    pub const COUNTER_SIGNATURE: O = O::new_unwrap("1.2.840.113549.1.9.6");
    /// Horodatage RFC 3161 (forme actuelle).
    pub const RFC3161_TIMESTAMP: O = O::new_unwrap("1.3.6.1.4.1.311.3.3.1");
    /// Signatures supplémentaires imbriquées (ex. SHA-1 + SHA-256).
    pub const NESTED_SIGNATURE: O = O::new_unwrap("1.3.6.1.4.1.311.2.4.1");
    pub const SHA1: O = O::new_unwrap("1.3.14.3.2.26");
    pub const SHA256: O = O::new_unwrap("2.16.840.1.101.3.4.2.1");
    pub const SHA384: O = O::new_unwrap("2.16.840.1.101.3.4.2.2");
    pub const SHA512: O = O::new_unwrap("2.16.840.1.101.3.4.2.3");
}

/// Taille maximale de la table des certificats lue (une signature fait quelques Ko à
/// quelques dizaines de Ko) : protège d'un fichier corrompu qui annoncerait des Go.
const MAX_CERT_TABLE: u64 = 16 * 1024 * 1024;

/// Un certificat, sous une forme lisible.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CertInfo {
    /// Nom courant (CN) du titulaire, sinon son organisation.
    pub name: String,
    pub organization: String,
    /// Nom complet du titulaire (`CN=…,O=…`).
    pub subject: String,
    /// Nom courant de l'émetteur (l'autorité qui a délivré le certificat).
    pub issuer: String,
    pub serial: String,
    /// Validité « AAAA-MM-JJ HH:MM UTC ».
    pub not_before: String,
    pub not_after: String,
    /// Le certificat a expiré (date du jour).
    pub expired: bool,
    pub sha1: String,
    pub sha256: String,
}

/// Horodatage de la signature.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Timestamp {
    /// Date « AAAA-MM-JJ HH:MM UTC ».
    pub date: String,
    /// Autorité d'horodatage (nom courant), si son certificat est joint.
    pub authority: Option<String>,
}

/// Contenu d'une signature.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SignatureInfo {
    pub signer: CertInfo,
    /// Autres certificats joints (chaîne vers l'autorité, autorité d'horodatage…).
    pub others: Vec<CertInfo>,
    pub timestamp: Option<Timestamp>,
    /// Algorithme de l'empreinte du contenu (`SHA-256`…).
    pub digest_alg: String,
    /// L'empreinte recalculée du fichier est celle que la signature a scellée.
    pub digest_ok: bool,
    /// Nombre de signatures supplémentaires imbriquées (souvent une en SHA-1 pour les
    /// anciens Windows).
    pub nested: usize,
}

/// Résultat de la lecture.
#[derive(Clone, Debug, PartialEq)]
pub enum Signature {
    /// Pas un programme Windows (le format ne porte pas de signature Authenticode).
    NotPe,
    Unsigned,
    Signed(Box<SignatureInfo>),
    /// Une signature est présente mais illisible (fichier tronqué ou corrompu).
    Invalid(String),
}

/// Lit la signature du fichier `path`.
pub fn inspect(path: &Path) -> Signature {
    match std::fs::File::open(path) {
        Ok(mut f) => inspect_reader(&mut f),
        Err(e) => Signature::Invalid(e.to_string()),
    }
}

/// Emplacements utiles d'un fichier PE.
struct PeLayout {
    /// Position du champ « somme de contrôle » (4 octets, exclu de l'empreinte).
    checksum_at: u64,
    /// Position de l'entrée « table des certificats » du répertoire de données (8 octets).
    cert_dir_at: u64,
    /// Table des certificats : position et taille (0 : non signé).
    cert_offset: u64,
    cert_size: u64,
}

fn read_u16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Analyse les en-têtes PE (`None` : pas un programme Windows).
fn pe_layout<R: Read + Seek>(f: &mut R) -> Option<PeLayout> {
    let mut head = vec![0u8; 4096];
    f.seek(SeekFrom::Start(0)).ok()?;
    let n = f.read(&mut head).ok()?;
    head.truncate(n);
    if head.get(0..2)? != b"MZ" {
        return None;
    }
    let pe = read_u32(&head, 0x3C)? as usize;
    if head.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let opt = pe + 4 + 20;
    // PE32 (0x10b) ou PE32+ (0x20b, 64 bits) : le répertoire de données n'est pas au même endroit.
    let dirs = match read_u16(&head, opt)? {
        0x10b => opt + 96,
        0x20b => opt + 112,
        _ => return None,
    };
    let cert_dir = dirs + 4 * 8;
    let cert_offset = read_u32(&head, cert_dir)? as u64;
    let cert_size = read_u32(&head, cert_dir + 4)? as u64;
    Some(PeLayout { checksum_at: (opt + 64) as u64, cert_dir_at: cert_dir as u64, cert_offset, cert_size })
}

fn inspect_reader<R: Read + Seek>(f: &mut R) -> Signature {
    let Some(pe) = pe_layout(f) else { return Signature::NotPe };
    if pe.cert_offset == 0 || pe.cert_size < 8 {
        return Signature::Unsigned;
    }
    let len = f.seek(SeekFrom::End(0)).unwrap_or(0);
    if pe.cert_size > MAX_CERT_TABLE || pe.cert_offset + pe.cert_size > len {
        return Signature::Invalid("table des certificats hors du fichier".into());
    }
    let mut table = vec![0u8; pe.cert_size as usize];
    if f.seek(SeekFrom::Start(pe.cert_offset)).is_err() || f.read_exact(&mut table).is_err() {
        return Signature::Invalid("lecture impossible".into());
    }
    // WIN_CERTIFICATE : longueur (4), révision (2), type (2 = PKCS#7), puis la signature.
    let (Some(wlen), Some(kind)) = (read_u32(&table, 0), read_u16(&table, 6)) else { return Signature::Invalid("en-tête".into()) };
    if kind != 2 || (wlen as usize) < 8 || wlen as usize > table.len() {
        return Signature::Invalid("type de certificat inconnu".into());
    }
    let mut info = match parse_pkcs7(&table[8..wlen as usize]) {
        Ok(i) => i,
        Err(e) => return Signature::Invalid(e),
    };
    info.0.digest_ok = match file_digest(f, &pe, len, &info.1) {
        Some(d) => d == info.2,
        None => false,
    };
    Signature::Signed(Box::new(info.0))
}

/// Empreinte Authenticode du fichier : tout le fichier sauf la somme de contrôle, l'entrée
/// de la table des certificats et la table elle-même (les seules parties qu'ajoute la
/// signature).
fn file_digest<R: Read + Seek>(f: &mut R, pe: &PeLayout, len: u64, alg: &ObjectIdentifier) -> Option<Vec<u8>> {
    let mut h: Box<dyn sha2::digest::DynDigest> = match *alg {
        oid::SHA1 => Box::new(Sha1::new()),
        oid::SHA256 => Box::new(Sha256::new()),
        oid::SHA384 => Box::new(Sha384::new()),
        oid::SHA512 => Box::new(Sha512::new()),
        _ => return None,
    };
    let ranges = [
        (0, pe.checksum_at),
        (pe.checksum_at + 4, pe.cert_dir_at),
        (pe.cert_dir_at + 8, pe.cert_offset),
        (pe.cert_offset + pe.cert_size, len),
    ];
    let mut buf = vec![0u8; 1 << 20];
    for (start, end) in ranges {
        if end <= start {
            continue;
        }
        f.seek(SeekFrom::Start(start)).ok()?;
        let mut left = end - start;
        while left > 0 {
            let n = left.min(buf.len() as u64) as usize;
            f.read_exact(&mut buf[..n]).ok()?;
            h.update(&buf[..n]);
            left -= n as u64;
        }
    }
    Some(h.finalize().to_vec())
}

fn alg_name(o: &ObjectIdentifier) -> String {
    match *o {
        oid::SHA1 => "SHA-1".into(),
        oid::SHA256 => "SHA-256".into(),
        oid::SHA384 => "SHA-384".into(),
        oid::SHA512 => "SHA-512".into(),
        _ => o.to_string(),
    }
}

/// Signature PKCS#7 → (informations, algorithme d'empreinte, empreinte scellée).
fn parse_pkcs7(der_bytes: &[u8]) -> Result<(SignatureInfo, ObjectIdentifier, Vec<u8>), String> {
    let sd = signed_data(der_bytes)?;
    // Contenu scellé (SpcIndirectDataContent) : SEQUENCE { données, DigestInfo { algorithme, empreinte } }.
    let content = sd.encap_content_info.econtent.as_ref().ok_or("contenu absent")?;
    let parts: Vec<Any> = content.decode_as().map_err(|e| e.to_string())?;
    let digest_info: Vec<Any> = parts.get(1).ok_or("empreinte absente")?.decode_as().map_err(|e| e.to_string())?;
    let alg: Vec<Any> = digest_info.first().ok_or("algorithme absent")?.decode_as().map_err(|e| e.to_string())?;
    let alg: ObjectIdentifier = alg.first().ok_or("algorithme absent")?.decode_as().map_err(|e| e.to_string())?;
    let sealed: OctetString = digest_info.get(1).ok_or("empreinte absente")?.decode_as().map_err(|e| e.to_string())?;

    let certs: Vec<Certificate> = certificates(&sd);
    let si = sd.signer_infos.0.iter().next().ok_or("aucun signataire")?;
    let signer_cert = find_cert(&certs, &si.sid).ok_or("certificat du signataire absent")?;
    let signer = cert_info(signer_cert);
    let others = certs.iter().filter(|c| *c != signer_cert).map(cert_info).collect();
    let nested = si
        .unsigned_attrs
        .iter()
        .flat_map(|a| a.iter())
        .filter(|a| a.oid == oid::NESTED_SIGNATURE)
        .map(|a| a.values.len())
        .sum();
    let info = SignatureInfo { signer, others, timestamp: timestamp(si, &certs), digest_alg: alg_name(&alg), digest_ok: false, nested };
    Ok((info, alg, sealed.as_bytes().to_vec()))
}

fn signed_data(der_bytes: &[u8]) -> Result<SignedData, String> {
    // La table est complétée par des zéros jusqu'à un multiple de 8 octets : seul l'objet
    // DER lui-même est lu, l'éventuel remplissage qui suit est ignoré.
    let mut reader = der::SliceReader::new(der_bytes).map_err(|e| e.to_string())?;
    let ci = ContentInfo::decode(&mut reader).map_err(|e| e.to_string())?;
    if ci.content_type != oid::SIGNED_DATA {
        return Err("pas une signature PKCS#7".into());
    }
    ci.content.decode_as::<SignedData>().map_err(|e| e.to_string())
}

fn certificates(sd: &SignedData) -> Vec<Certificate> {
    sd.certificates
        .iter()
        .flat_map(|set| set.0.iter())
        .filter_map(|c| match c {
            cms::cert::CertificateChoices::Certificate(c) => Some(c.clone()),
            _ => None,
        })
        .collect()
}

fn find_cert<'a>(certs: &'a [Certificate], sid: &SignerIdentifier) -> Option<&'a Certificate> {
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(id) => {
            certs.iter().find(|c| c.tbs_certificate.issuer == id.issuer && c.tbs_certificate.serial_number == id.serial_number)
        }
        // Identifiant de clé : rare en Authenticode ; à défaut, le premier certificat.
        SignerIdentifier::SubjectKeyIdentifier(_) => certs.first(),
    }
}

/// Valeur texte d'un attribut du nom (CN, O…).
fn name_attr(name: &Name, wanted: ObjectIdentifier) -> String {
    for rdn in name.0.iter() {
        for atv in rdn.0.iter() {
            if atv.oid == wanted {
                // BMPString (UTF-16) : rare ; les autres types de chaîne sont de l'ASCII / UTF-8.
                if atv.value.tag() == Tag::BmpString {
                    let u: Vec<u16> = atv.value.value().chunks(2).filter(|c| c.len() == 2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
                    return String::from_utf16_lossy(&u);
                }
                return String::from_utf8_lossy(atv.value.value()).into_owned();
            }
        }
    }
    String::new()
}

fn fmt_date(d: der::DateTime) -> String {
    format!("{:04}-{:02}-{:02} {:02}:{:02} UTC", d.year(), d.month(), d.day(), d.hour(), d.minutes())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn cert_info(c: &Certificate) -> CertInfo {
    let tbs = &c.tbs_certificate;
    let organization = name_attr(&tbs.subject, oid::ORGANIZATION);
    let cn = name_attr(&tbs.subject, oid::COMMON_NAME);
    let issuer_cn = name_attr(&tbs.issuer, oid::COMMON_NAME);
    let der = c.to_der().unwrap_or_default();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    CertInfo {
        name: if cn.is_empty() { organization.clone() } else { cn },
        organization,
        subject: tbs.subject.to_string(),
        issuer: if issuer_cn.is_empty() { tbs.issuer.to_string() } else { issuer_cn },
        serial: hex(tbs.serial_number.as_bytes()),
        not_before: fmt_date(tbs.validity.not_before.to_date_time()),
        not_after: fmt_date(tbs.validity.not_after.to_date_time()),
        expired: tbs.validity.not_after.to_unix_duration() < now,
        sha1: hex(&Sha1::digest(&der)),
        sha256: hex(&Sha256::digest(&der)),
    }
}

/// Date de signature d'un SignerInfo (attribut `signingTime`).
fn signing_time(si: &SignerInfo) -> Option<String> {
    let attr = si.signed_attrs.as_ref()?.iter().find(|a| a.oid == oid::SIGNING_TIME)?;
    let v = attr.values.iter().next()?;
    if let Ok(t) = v.decode_as::<UtcTime>() {
        return Some(fmt_date(t.to_date_time()));
    }
    v.decode_as::<GeneralizedTime>().ok().map(|t| fmt_date(t.to_date_time()))
}

/// Horodatage : contre-signature PKCS#9 (ancienne) ou jeton RFC 3161 (actuel).
fn timestamp(si: &SignerInfo, certs: &[Certificate]) -> Option<Timestamp> {
    for attr in si.unsigned_attrs.iter().flat_map(|a| a.iter()) {
        let Some(v) = attr.values.iter().next() else { continue };
        if attr.oid == oid::COUNTER_SIGNATURE {
            let cs: SignerInfo = v.decode_as().ok()?;
            let authority = find_cert(certs, &cs.sid).map(|c| cert_info(c).name);
            return signing_time(&cs).map(|date| Timestamp { date, authority });
        }
        if attr.oid == oid::RFC3161_TIMESTAMP {
            // Jeton : SignedData dont le contenu est un TSTInfo ; sa date (genTime) est le
            // premier GeneralizedTime de la séquence.
            let sd = signed_data(&v.to_der().ok()?).ok()?;
            let tst = sd.encap_content_info.econtent.as_ref()?;
            let tst: OctetString = tst.decode_as().ok()?;
            let fields: Vec<Any> = Vec::from_der(tst.as_bytes()).ok()?;
            let time = fields.iter().find(|a| a.tag() == Tag::GeneralizedTime)?.decode_as::<GeneralizedTime>().ok()?;
            let tsa_certs = certificates(&sd);
            let authority = sd.signer_infos.0.iter().next().and_then(|s| find_cert(&tsa_certs, &s.sid)).map(|c| cert_info(c).name);
            return Some(Timestamp { date: fmt_date(time.to_date_time()), authority });
        }
    }
    None
}

/// Avis du système sur la signature (Windows).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    /// Signature valide, chaîne reconnue par Windows.
    Trusted,
    /// Contenu modifié depuis la signature.
    BadDigest,
    /// Autorité racine inconnue de ce poste.
    UntrustedRoot,
    /// Certificat expiré sans horodatage valable.
    Expired,
    Revoked,
    /// Certificat explicitement banni sur ce poste.
    Distrusted,
    /// Autre refus (code Windows).
    Other(u32),
}

impl Trust {
    pub fn key(self) -> &'static str {
        match self {
            Trust::Trusted => "sig_trust_ok",
            Trust::BadDigest => "sig_trust_bad_digest",
            Trust::UntrustedRoot => "sig_trust_untrusted_root",
            Trust::Expired => "sig_trust_expired",
            Trust::Revoked => "sig_trust_revoked",
            Trust::Distrusted => "sig_trust_distrusted",
            Trust::Other(_) => "sig_trust_other",
        }
    }
}

/// Vérification par Windows (`WinVerifyTrust`) ; `None` hors Windows. Sans accès au réseau
/// (révocation lue seulement dans le cache) : la vérification reste rapide et hors ligne.
#[cfg(windows)]
pub fn system_trust(path: &Path) -> Option<Trust> {
    use windows_sys::Win32::Security::WinTrust::*;
    let wide: Vec<u16> = path.as_os_str().to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY : structures initialisées à zéro puis remplies ; chemins valides pendant l'appel ;
    // l'état ouvert est refermé par le second appel (WTD_STATEACTION_CLOSE).
    unsafe {
        let mut file: WINTRUST_FILE_INFO = std::mem::zeroed();
        file.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        file.pcwszFilePath = wide.as_ptr();
        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let code = WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data as *mut _ as _) as u32;
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data as *mut _ as _);
        Some(match code {
            0 => Trust::Trusted,
            0x8009_6010 => Trust::BadDigest,
            0x800B_0109 | 0x800B_010A => Trust::UntrustedRoot,
            0x800B_0101 => Trust::Expired,
            0x800B_010C => Trust::Revoked,
            0x800B_0111 => Trust::Distrusted,
            c => Trust::Other(c),
        })
    }
}

#[cfg(not(windows))]
pub fn system_trust(_path: &Path) -> Option<Trust> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn non_pe_files_are_recognised() {
        assert_eq!(inspect_reader(&mut Cursor::new(b"bonjour".to_vec())), Signature::NotPe);
    }

    /// PE minimal (en-têtes seulement), sans table des certificats.
    fn tiny_pe() -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x98..0x9A].copy_from_slice(&0x20bu16.to_le_bytes());
        b
    }

    #[test]
    fn unsigned_pe_is_unsigned() {
        assert_eq!(inspect_reader(&mut Cursor::new(tiny_pe())), Signature::Unsigned);
    }

    #[test]
    fn broken_table_is_reported_not_panicking() {
        let mut b = tiny_pe();
        // Table annoncée hors du fichier.
        let dir = 0x98 + 112 + 32;
        b[dir..dir + 4].copy_from_slice(&400u32.to_le_bytes());
        b[dir + 4..dir + 8].copy_from_slice(&4000u32.to_le_bytes());
        assert!(matches!(inspect_reader(&mut Cursor::new(b)), Signature::Invalid(_)));
    }

    /// Fichier réel donné par `HCHECK_SIG_FILE` (`cargo test -- --ignored --nocapture`) :
    /// affiche la signature lue et l'avis du système.
    #[test]
    #[ignore]
    fn prints_real_file_signature() {
        let Ok(p) = std::env::var("HCHECK_SIG_FILE") else { return };
        println!("{:#?}
{:?}", inspect(Path::new(&p)), system_trust(Path::new(&p)));
    }

    /// Programme signé du système (Windows) : signataire Microsoft, empreinte conforme.
    #[cfg(windows)]
    #[test]
    fn reads_a_signed_system_program() {
        let dir = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        let p = Path::new(&dir).join("explorer.exe");
        match inspect(&p) {
            Signature::Signed(i) => {
                assert!(i.digest_ok, "empreinte : {i:?}");
                assert!(i.signer.name.contains("Microsoft"), "{:?}", i.signer);
            }
            // Fichiers du système signés par catalogue (sans signature intégrée) : rien à lire.
            Signature::Unsigned => {}
            other => panic!("{other:?}"),
        }
    }
}
