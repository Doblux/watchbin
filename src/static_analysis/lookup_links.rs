use crate::static_analysis::FileHashes;

/// Enlace externo de consulta por hash hacia una plataforma de análisis/amenazas.
///
/// Qué representa: un enlace de consulta externa armado a partir de un hash.
///
/// Invariante de representación:
/// 1. `url` contiene únicamente el prefijo fijo de la plataforma, un hash hexadecimal validado y el sufijo fijo.
/// 2. Nunca contiene la muestra, su contenido ni rutas.
/// 3. Los textos de plataforma y descripción son estáticos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupLink {
    pub platform: &'static str,
    pub description: &'static str,
    pub hash_kind: &'static str,
    pub url: String,
}

/// Qué representa: el orden de preferencia de hashes de una plataforma.
///
/// Variantes: `Sha256Only`, `Sha256ThenSha1ThenMd5`, `Md5ThenSha256ThenSha1`.
#[derive(Clone, Copy)]
enum HashPreference {
    Sha256Only,
    Sha256ThenSha1ThenMd5,
    Md5ThenSha256ThenSha1,
}

/// Qué representa: la especificación estática de una plataforma de consulta.
///
/// Invariante de representación: el prefijo y el sufijo juntos forman una URL válida cuando se intercala un hash hexadecimal. La tabla `PLATFORMS` es una constante fija de cinco elementos en orden estable.
struct PlatformSpec {
    platform: &'static str,
    description: &'static str,
    preference: HashPreference,
    prefix: &'static str,
    suffix: &'static str,
}

const PLATFORMS: &[PlatformSpec] = &[
    PlatformSpec {
        platform: "VirusTotal",
        description: "Análisis multi-motor y reputación de archivo",
        preference: HashPreference::Sha256ThenSha1ThenMd5,
        prefix: "https://www.virustotal.com/gui/file/",
        suffix: "",
    },
    PlatformSpec {
        platform: "MalwareBazaar",
        description: "Repositorio público de muestras de malware (abuse.ch)",
        preference: HashPreference::Sha256Only,
        prefix: "https://bazaar.abuse.ch/sample/",
        suffix: "/",
    },
    PlatformSpec {
        platform: "Hybrid Analysis",
        description: "Sandbox pública y reportes de comportamiento",
        preference: HashPreference::Sha256Only,
        prefix: "https://www.hybrid-analysis.com/sample/",
        suffix: "",
    },
    PlatformSpec {
        platform: "MetaDefender Cloud",
        description: "Escaneo multi-motor y metadatos por hash (OPSWAT)",
        preference: HashPreference::Sha256Only,
        prefix: "https://metadefender.opswat.com/results/file/",
        suffix: "/hash/overview",
    },
    PlatformSpec {
        platform: "MalShare",
        description: "Índice comunitario de muestras maliciosas",
        preference: HashPreference::Md5ThenSha256ThenSha1,
        prefix: "https://malshare.com/sample.php?action=detail&hash=",
        suffix: "",
    },
];

/// Genera enlaces validados hacia plataformas externas a partir de `FileHashes` (sin red).
/// - Requiere: nada.
/// - Asegura: normaliza cada hash (recorta, exige longitud exacta y solo hexadecimal, pasa a minúsculas), elige el primero disponible según la preferencia de cada plataforma y genera como máximo un enlace por plataforma.
/// - Modifica: nada.
/// - Puede pasar: devolver menos de cinco enlaces si faltan hashes válidos; devolver un vector vacío si ninguno es válido.
/// - No puede pasar: incluir un hash no hexadecimal o de longitud incorrecta; panic; hacer red.
/// - Invariante: lo establece en el resultado.
pub fn build_lookup_links(hashes: &FileHashes) -> Vec<LookupLink> {
    let sha256 = normalize_hex(&hashes.sha256, 64);
    let sha1 = normalize_hex(&hashes.sha1, 40);
    let md5 = normalize_hex(&hashes.md5, 32);

    PLATFORMS
        .iter()
        .filter_map(|spec| {
            let (hash_kind, hash_value) = select_hash(
                spec.preference,
                sha256.as_deref(),
                sha1.as_deref(),
                md5.as_deref(),
            )?;

            Some(LookupLink {
                platform: spec.platform,
                description: spec.description,
                hash_kind,
                url: format!("{}{}{}", spec.prefix, hash_value, spec.suffix),
            })
        })
        .collect()
}

/// Consulta sin efecto: devuelve el primer par de tipo y valor disponible según la preferencia, o `None`.
fn select_hash<'a>(
    preference: HashPreference,
    sha256: Option<&'a str>,
    sha1: Option<&'a str>,
    md5: Option<&'a str>,
) -> Option<(&'static str, &'a str)> {
    let candidates = match preference {
        HashPreference::Sha256Only => [("SHA-256", sha256), ("", None), ("", None)],
        HashPreference::Sha256ThenSha1ThenMd5 => {
            [("SHA-256", sha256), ("SHA-1", sha1), ("MD5", md5)]
        }
        HashPreference::Md5ThenSha256ThenSha1 => {
            [("MD5", md5), ("SHA-256", sha256), ("SHA-1", sha1)]
        }
    };

    candidates
        .into_iter()
        .find_map(|(kind, value)| value.map(|v| (kind, v)))
}

/// Consulta sin efecto: devuelve el hash en minúsculas solo si, tras recortar, tiene la longitud exacta y todos sus bytes son hexadecimales; si no, `None`.
fn normalize_hex(raw: &str, expected_len: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() != expected_len || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_MD5: &str = "900150983cd24fb0d6963f7d28e17f72";
    const SAMPLE_SHA1: &str = "a9993e364706816aba3e25717850c26c9cd0d89d";
    const SAMPLE_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn valid_hashes() -> FileHashes {
        FileHashes {
            sha256: SAMPLE_SHA256.to_owned(),
            sha1: SAMPLE_SHA1.to_owned(),
            md5: SAMPLE_MD5.to_owned(),
        }
    }

    #[test]
    fn generates_expected_links_for_valid_hashes() {
        let links = build_lookup_links(&valid_hashes());

        assert_eq!(links.len(), 5);
        assert_eq!(links[0].platform, "VirusTotal");
        assert_eq!(links[0].hash_kind, "SHA-256");
        assert_eq!(
            links[0].url,
            format!("https://www.virustotal.com/gui/file/{SAMPLE_SHA256}")
        );

        assert_eq!(links[1].platform, "MalwareBazaar");
        assert_eq!(
            links[1].url,
            format!("https://bazaar.abuse.ch/sample/{SAMPLE_SHA256}/")
        );

        assert_eq!(links[2].platform, "Hybrid Analysis");
        assert_eq!(
            links[2].url,
            format!("https://www.hybrid-analysis.com/sample/{SAMPLE_SHA256}")
        );

        assert_eq!(links[3].platform, "MetaDefender Cloud");
        assert_eq!(
            links[3].url,
            format!("https://metadefender.opswat.com/results/file/{SAMPLE_SHA256}/hash/overview")
        );

        assert_eq!(links[4].platform, "MalShare");
        assert_eq!(links[4].hash_kind, "MD5");
        assert_eq!(
            links[4].url,
            format!("https://malshare.com/sample.php?action=detail&hash={SAMPLE_MD5}")
        );
    }

    #[test]
    fn normalizes_uppercase_and_trimmed_hashes() {
        let hashes = FileHashes {
            sha256: format!("  {}  ", SAMPLE_SHA256.to_ascii_uppercase()),
            sha1: SAMPLE_SHA1.to_ascii_uppercase(),
            md5: SAMPLE_MD5.to_ascii_uppercase(),
        };

        let links = build_lookup_links(&hashes);
        assert_eq!(links.len(), 5);
        assert!(links[0].url.ends_with(SAMPLE_SHA256));
        assert!(links[4].url.ends_with(SAMPLE_MD5));
    }

    #[test]
    fn omits_all_links_when_hashes_are_empty() {
        let empty = FileHashes {
            sha256: String::new(),
            sha1: String::new(),
            md5: String::new(),
        };

        assert!(build_lookup_links(&empty).is_empty());
    }

    #[test]
    fn rejects_malformed_hashes_and_uses_safe_fallbacks() {
        // SHA-256 inválido (inyección de query/path de 64 caracteres) y MD5 corto; SHA-1 válido.
        let hashes = FileHashes {
            sha256: format!("{}?evil=1", &SAMPLE_SHA256[..57]),
            sha1: SAMPLE_SHA1.to_owned(),
            md5: String::from("900150983cd24fb0"),
        };

        let links = build_lookup_links(&hashes);

        // Solo las plataformas con fallback a SHA-1 deben generarse.
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].platform, "VirusTotal");
        assert_eq!(links[0].hash_kind, "SHA-1");
        assert_eq!(
            links[0].url,
            format!("https://www.virustotal.com/gui/file/{SAMPLE_SHA1}")
        );
        assert_eq!(links[1].platform, "MalShare");
        assert_eq!(links[1].hash_kind, "SHA-1");
        assert_eq!(
            links[1].url,
            format!("https://malshare.com/sample.php?action=detail&hash={SAMPLE_SHA1}")
        );
    }

    #[test]
    fn rejects_non_hex_characters_of_exact_length() {
        let hashes = FileHashes {
            sha256: "z".repeat(64),
            sha1: "g".repeat(40),
            md5: "!".repeat(32),
        };

        assert!(build_lookup_links(&hashes).is_empty());
    }
}
