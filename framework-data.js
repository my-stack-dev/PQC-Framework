"use strict";
const REPOSITORY_MAP = [
  {
    "name": "CycloneDX/specification",
    "role": "CBOM schema",
    "lane": "reference",
    "url": "https://github.com/CycloneDX/specification"
  },
  {
    "name": "openssl/openssl",
    "role": "Hybrid TLS",
    "lane": "observed",
    "url": "https://github.com/openssl/openssl"
  },
  {
    "name": "jtesta/ssh-audit",
    "role": "SSH inventory",
    "lane": "inventory",
    "url": "https://github.com/jtesta/ssh-audit"
  },
  {
    "name": "testssl/testssl.sh",
    "role": "TLS inventory",
    "lane": "inventory",
    "url": "https://github.com/testssl/testssl.sh"
  },
  {
    "name": "cbomkit/cbomkit",
    "role": "CBOM tooling",
    "lane": "inventory",
    "url": "https://github.com/cbomkit/cbomkit"
  },
  {
    "name": "g1mn/pqproof",
    "role": "Evidence design",
    "lane": "reference",
    "url": "https://github.com/g1mn/pqproof"
  },
  {
    "name": "cbomkit/sonar-cryptography",
    "role": "Source inventory",
    "lane": "inventory",
    "url": "https://github.com/cbomkit/sonar-cryptography"
  },
  {
    "name": "aquasecurity/trivy",
    "role": "Dependency SBOM",
    "lane": "inventory",
    "url": "https://github.com/aquasecurity/trivy"
  },
  {
    "name": "Azure/azure-sdk-for-python",
    "role": "Cloud inventory",
    "lane": "inventory",
    "url": "https://github.com/Azure/azure-sdk-for-python"
  },
  {
    "name": "kubernetes-client/python",
    "role": "Cloud inventory",
    "lane": "inventory",
    "url": "https://github.com/kubernetes-client/python"
  },
  {
    "name": "IBM/CBOM",
    "role": "CBOM reference",
    "lane": "reference",
    "url": "https://github.com/IBM/CBOM"
  },
  {
    "name": "qubitac/AC-Scanner",
    "role": "TLS/SSH inventory",
    "lane": "inventory",
    "url": "https://github.com/qubitac/AC-Scanner"
  },
  {
    "name": "qshiftlabs/qshift",
    "role": "Source inventory",
    "lane": "inventory",
    "url": "https://github.com/qshiftlabs/qshift"
  },
  {
    "name": "PQBlocks/cbom-scanner",
    "role": "Source inventory",
    "lane": "inventory",
    "url": "https://github.com/PQBlocks/cbom-scanner"
  },
  {
    "name": "osquery/osquery",
    "role": "Endpoint inventory",
    "lane": "inventory",
    "url": "https://github.com/osquery/osquery"
  },
  {
    "name": "MahdiHedhli/PQC-Scanner",
    "role": "TLS evidence; SSH/source inventory",
    "lane": "observed",
    "url": "https://github.com/MahdiHedhli/PQC-Scanner"
  },
  {
    "name": "sunilgentyala/pqc-migration-checklist",
    "role": "Checklist reference",
    "lane": "reference",
    "url": "https://github.com/sunilgentyala/pqc-migration-checklist"
  },
  {
    "name": "open-quantum-safe/liboqs",
    "role": "PQC lab tooling",
    "lane": "lab",
    "url": "https://github.com/open-quantum-safe/liboqs"
  },
  {
    "name": "open-quantum-safe/oqs-provider",
    "role": "PQC lab tooling",
    "lane": "lab",
    "url": "https://github.com/open-quantum-safe/oqs-provider"
  },
  {
    "name": "jimbo111/open-quantum-secure",
    "role": "Source inventory",
    "lane": "inventory",
    "url": "https://github.com/jimbo111/open-quantum-secure"
  },
  {
    "name": "jonyplayz/pqc-deps",
    "role": "Dependency context",
    "lane": "inventory",
    "url": "https://github.com/jonyplayz/pqc-deps"
  },
  {
    "name": "matthewmgamble/check-pqc",
    "role": "Hybrid TLS",
    "lane": "observed",
    "url": "https://github.com/matthewmgamble/check-pqc"
  },
  {
    "name": "singe/pqc4free",
    "role": "Linux checklist",
    "lane": "reference",
    "url": "https://github.com/singe/pqc4free"
  },
  {
    "name": "quantexlabs/qscout",
    "role": "Asset inventory",
    "lane": "inventory",
    "url": "https://github.com/quantexlabs/qscout"
  },
  {
    "name": "sebastianbenitezW/QSafe-NIST-Compliance-Engine",
    "role": "Policy mapping",
    "lane": "reference",
    "url": "https://github.com/sebastianbenitezW/QSafe-NIST-Compliance-Engine"
  },
  {
    "name": "kkmookhey/cloud-pqc-checker",
    "role": "Cloud inventory",
    "lane": "inventory",
    "url": "https://github.com/kkmookhey/cloud-pqc-checker"
  },
  {
    "name": "postquantdev/postquant",
    "role": "Multi-area inventory",
    "lane": "inventory",
    "url": "https://github.com/postquantdev/postquant"
  },
  {
    "name": "genieincodebottle/pqc-readiness-check",
    "role": "Source inventory",
    "lane": "inventory",
    "url": "https://github.com/genieincodebottle/pqc-readiness-check"
  },
  {
    "name": "cyberqtw/pqc-doctor",
    "role": "TLS/SSH inventory",
    "lane": "observed",
    "url": "https://github.com/cyberqtw/pqc-doctor"
  },
  {
    "name": "Kumail786/pqcheckup",
    "role": "Multi-area readiness",
    "lane": "signals",
    "url": "https://github.com/Kumail786/pqcheckup"
  },
  {
    "name": "moncef00327-cloud/quantum-aether",
    "role": "TLS monitoring",
    "lane": "signals",
    "url": "https://github.com/moncef00327-cloud/quantum-aether"
  },
  {
    "name": "hmillerbakewell/pqc-immediate-actions-check",
    "role": "Checklist reference",
    "lane": "reference",
    "url": "https://github.com/hmillerbakewell/pqc-immediate-actions-check"
  },
  {
    "name": "AlexanderSmyslowski/pqc-stack-check",
    "role": "Hybrid TLS",
    "lane": "observed",
    "url": "https://github.com/AlexanderSmyslowski/pqc-stack-check"
  },
  {
    "name": "DrCintas/quantum-safe",
    "role": "Remediation reference",
    "lane": "reference",
    "url": "https://github.com/DrCintas/quantum-safe"
  },
  {
    "name": "foikwuogu/cbom-builder",
    "role": "OT inventory",
    "lane": "inventory",
    "url": "https://github.com/foikwuogu/cbom-builder"
  },
  {
    "name": "krisztianhari-wq/pqcheck",
    "role": "Hybrid TLS",
    "lane": "signals",
    "url": "https://github.com/krisztianhari-wq/pqcheck"
  },
  {
    "name": "davidpshaw/PQCEndpointChecker",
    "role": "Endpoint readiness",
    "lane": "observed",
    "url": "https://github.com/davidpshaw/PQCEndpointChecker"
  },
  {
    "name": "aaronott/pqc-checker",
    "role": "Hybrid TLS",
    "lane": "signals",
    "url": "https://github.com/aaronott/pqc-checker"
  },
  {
    "name": "JohnEngates/check-pqc",
    "role": "Hybrid TLS",
    "lane": "signals",
    "url": "https://github.com/JohnEngates/check-pqc"
  },
  {
    "name": "mberrys/pqc-checker",
    "role": "Checklist reference",
    "lane": "reference",
    "url": "https://github.com/mberrys/pqc-checker"
  },
  {
    "name": "0x-Apollyon/pqchecker",
    "role": "Hybrid TLS",
    "lane": "signals",
    "url": "https://github.com/0x-Apollyon/pqchecker"
  },
  {
    "name": "Youngbasedtony/pqc-check",
    "role": "Bulk audit concept",
    "lane": "signals",
    "url": "https://github.com/Youngbasedtony/pqc-check"
  },
  {
    "name": "jnchowdary/PQC-Readiness-audit-Toolkit",
    "role": "Hosted readiness demo",
    "lane": "signals",
    "url": "https://github.com/jnchowdary/PQC-Readiness-audit-Toolkit"
  },
  {
    "name": "timfrazier1/pqc-checker",
    "role": "Browser-history concept",
    "lane": "outside",
    "url": "https://github.com/timfrazier1/pqc-checker"
  },
  {
    "name": "Nazgulion/pqc-check",
    "role": "Domain configuration signals",
    "lane": "signals",
    "url": "https://github.com/Nazgulion/pqc-check"
  },
  {
    "name": "harsh-mr/check-vuln-in-keys",
    "role": "Coverage only",
    "lane": "outside"
  },
  {
    "name": "LiuYuancheng/Network_PQC_Attack_Resistance_Evaluator",
    "role": "Coverage only",
    "lane": "outside"
  },
  {
    "name": "tensorflow/quantum",
    "role": "Quantum computing",
    "lane": "outside",
    "url": "https://github.com/tensorflow/quantum"
  },
  {
    "name": "microsoft/QuantumKatas",
    "role": "Quantum computing",
    "lane": "outside",
    "url": "https://github.com/microsoft/QuantumKatas"
  },
  {
    "name": "microsoft/Quantum",
    "role": "Quantum computing",
    "lane": "outside",
    "url": "https://github.com/microsoft/Quantum"
  },
  {
    "name": "microsoft/azure-quantum-python",
    "role": "Quantum computing",
    "lane": "outside",
    "url": "https://github.com/microsoft/azure-quantum-python"
  },
  {
    "name": "Ali-Badami/Quantum-IDS",
    "role": "Quantum research",
    "lane": "outside",
    "url": "https://github.com/Ali-Badami/Quantum-IDS"
  },
  {
    "name": "renich/crystal-pqc-constant",
    "role": "Crystal PQC library",
    "lane": "lab",
    "url": "https://github.com/renich/crystal-pqc-constant"
  },
  {
    "name": "Rdx1S/capweir",
    "role": "Treasury research",
    "lane": "lab",
    "url": "https://github.com/Rdx1S/capweir"
  },
  {
    "name": "anandkrshnn-ai/gcp-pqc-migration-toolkit",
    "role": "GCP inventory",
    "lane": "inventory",
    "url": "https://github.com/anandkrshnn-ai/gcp-pqc-migration-toolkit"
  },
  {
    "name": "roei10101/pqscan",
    "role": "Source inventory",
    "lane": "inventory",
    "url": "https://github.com/roei10101/pqscan"
  },
  {
    "name": "patrol-jev/yangsik-crypto-mcp",
    "role": "Korean policy mapping",
    "lane": "reference",
    "url": "https://github.com/patrol-jev/yangsik-crypto-mcp"
  },
  {
    "name": "sagarkotian/pqc-posture",
    "role": "Negotiation & baseline",
    "lane": "observed",
    "url": "https://github.com/sagarkotian/pqc-posture"
  },
  {
    "name": "harness/post-quantum-crypto-migration-skill",
    "role": "Assessment and planning workflow",
    "lane": "reference",
    "url": "https://github.com/harness/post-quantum-crypto-migration-skill"
  },
  {
    "name": "enareto/pqc-checker",
    "role": "Browser TLS observation",
    "lane": "observed",
    "url": "https://github.com/enareto/pqc-checker"
  },
  {
    "name": "adilalperenciftci/pqdown",
    "role": "Outside scope",
    "lane": "outside"
  },
  {
    "name": "pmscheffler/pqc-tester",
    "role": "OpenSSL/OQS container recipe",
    "lane": "lab",
    "url": "https://github.com/pmscheffler/pqc-tester"
  },
  {
    "name": "YubicoLabs/pqc-checker-android",
    "role": "Android capability / component evidence",
    "lane": "signals",
    "url": "https://github.com/YubicoLabs/pqc-checker-android"
  },
  {
    "name": "katoki-dev/campus-safety-system",
    "role": "Campus surveillance",
    "lane": "outside",
    "url": "https://github.com/katoki-dev/campus-safety-system"
  },
  {
    "name": "Dj-Shortcut/quantumcheck",
    "role": "Public HTTPS negotiation comparison",
    "lane": "observed",
    "url": "https://github.com/Dj-Shortcut/quantumcheck"
  },
  {
    "name": "AmruthaVarshini111/taskflow",
    "role": "General task orchestration",
    "lane": "outside",
    "url": "https://github.com/AmruthaVarshini111/taskflow"
  },
  {
    "name": "TencentCloud/Octop",
    "role": "General self-hosted AI assistant",
    "lane": "outside",
    "url": "https://github.com/TencentCloud/Octop"
  },
  {
    "name": "cbomkit/cbomkit-theia",
    "role": "Image and directory CBOM",
    "lane": "inventory",
    "url": "https://github.com/cbomkit/cbomkit-theia"
  },
  {
    "name": "nabla-c0d3/sslyze",
    "role": "TLS configuration and certificates",
    "lane": "inventory",
    "url": "https://github.com/nabla-c0d3/sslyze"
  },
  {
    "name": "kubescape/kubescape",
    "role": "Kubernetes manifest policy",
    "lane": "inventory",
    "url": "https://github.com/kubescape/kubescape"
  },
  {
    "name": "anchore/syft",
    "role": "Software package SBOM",
    "lane": "inventory",
    "url": "https://github.com/anchore/syft"
  },
  {
    "name": "usnistgov/ACVP",
    "role": "Algorithm conformance",
    "lane": "reference",
    "url": "https://github.com/usnistgov/ACVP"
  }
];
