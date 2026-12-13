"use strict";
const QR_DEMO = {
  "before": {
    "canonical": "{\"captured_at\":\"2026-11-10T09:00:00Z\",\"kind\":\"synthetic\",\"observations\":[{\"group\":\"X25519\",\"handshake\":\"tls13_complete\",\"offer\":\"default-policy-A\",\"path\":\"Primary ingress\",\"trust\":\"verified\",\"trust_profile\":\"fixture-root-A\",\"vantage\":\"Lab A\"},{\"group\":\"X25519\",\"handshake\":\"tls13_complete\",\"offer\":\"default-policy-A\",\"path\":\"Partner gateway\",\"trust\":\"verified\",\"trust_profile\":\"fixture-root-A\",\"vantage\":\"Lab B\"},{\"group\":\"X25519\",\"handshake\":\"tls13_complete\",\"offer\":\"default-policy-A\",\"path\":\"Backup ingress\",\"trust\":\"verified\",\"trust_profile\":\"fixture-root-A\",\"vantage\":\"Lab A\"}],\"schema\":\"qr-tls-snapshot-1\",\"source\":\"Bundled synthetic TLS migration fixture\",\"target\":\"payments.example.invalid\"}",
    "sha256": "1b3ec04d26cf7b2a03a1f02f3d0094fcb56df370b546eec7c9e0e0e793eec817"
  },
  "after": {
    "canonical": "{\"captured_at\":\"2026-11-12T09:00:00Z\",\"kind\":\"synthetic\",\"observations\":[{\"group\":\"X25519MLKEM768\",\"handshake\":\"tls13_complete\",\"offer\":\"default-policy-A\",\"path\":\"Primary ingress\",\"trust\":\"verified\",\"trust_profile\":\"fixture-root-A\",\"vantage\":\"Lab A\"},{\"group\":\"X25519MLKEM768\",\"handshake\":\"tls13_complete\",\"offer\":\"default-policy-A\",\"path\":\"Partner gateway\",\"trust\":\"failed\",\"trust_profile\":\"fixture-root-A\",\"vantage\":\"Lab B\"}],\"schema\":\"qr-tls-snapshot-1\",\"source\":\"Bundled synthetic TLS migration fixture\",\"target\":\"payments.example.invalid\"}",
    "sha256": "cd1556b158372724447e77339adea751028058e375976a97dad62c74f1fffed9"
  }
};
