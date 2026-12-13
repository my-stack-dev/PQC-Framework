'use strict';
const QR_GROUPS = {
  "policy": "qr-tls-groups-2",
  "classes": {
    "classical": {
      "label": "Classical key exchange",
      "names": [
        "X25519",
        "x25519",
        "X448",
        "x448",
        "secp256r1",
        "secp384r1",
        "secp521r1",
        "prime256v1",
        "P-256",
        "P-384",
        "P-521",
        "ffdhe2048",
        "ffdhe3072",
        "ffdhe4096",
        "ffdhe6144",
        "ffdhe8192"
      ]
    },
    "hybrid": {
      "label": "RFC 10024 hybrid key exchange",
      "names": [
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024"
      ]
    },
    "pure": {
      "label": "Registered pure ML-KEM group",
      "names": [
        "MLKEM512",
        "MLKEM768",
        "MLKEM1024"
      ]
    },
    "legacy": {
      "label": "Obsolete Kyber draft group",
      "names": [
        "X25519Kyber768Draft00",
        "SecP256r1Kyber768Draft00"
      ]
    }
  },
  "not_assessed": [
    "Certificate key and signature algorithms",
    "TLS CertificateVerify signature",
    "TLS 1.2 and older protocol support",
    "Untested offers and service paths",
    "Organisational readiness or regulatory compliance"
  ],
  "reasons": {
    "missing_context": "Compare matching path, vantage, offer and trust-profile labels on both sides.",
    "incomplete_handshake": "Obtain a completed TLS 1.3 observation for this exact context.",
    "untrusted_peer": "Review the source trust result. Obtain evidence of certificate chain and hostname verification for the same context.",
    "unclassified_group": "Record the exact negotiated TLS group, not a cipher suite or advertised group list.",
    "legacy_group": "Trace the obsolete draft label to its source. Review current ML-KEM interoperability before treating it as migration evidence.",
    "conclusive": "This classifies one reported exchange. Keep certificate authentication and untested paths out of the conclusion."
  }
};
if (typeof module !== 'undefined') module.exports = QR_GROUPS;
