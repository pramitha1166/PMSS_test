# DEMO ONLY — DO NOT USE IN PRODUCTION

These keypairs exist purely so the `build-tenant-sdk.sh` pipeline can run
end-to-end on a developer laptop with no secret-store dependencies. They
are committed to the repository. Every byte of private-key material in
this directory MUST be considered public. Never copy these files into a
production build, signing server, or HSM.

## Contents

| File                           | Purpose                                            |
|--------------------------------|----------------------------------------------------|
| `killswitch.key.pem`           | P-256 private key (K-KILL analog — demo)           |
| `killswitch.pub.der`           | DER-encoded SPKI public key                         |
| `killswitch.pub.der.b64`       | Base64 of the DER (what the pipeline embeds)       |
| `killswitch.pub.sha256.bin`    | Raw 32-byte SHA-256 of the DER (native C array src)|
| `config.key.pem`               | P-256 private key (K-CONFIG analog — demo)         |
| `config.pub.der(.b64)`         | DER / Base64-DER public key                         |
| `auth.key.pem`                 | RSA-2048 private key (K-AUTH analog — demo)        |
| `auth.pub.der(.b64)`           | DER / Base64-DER public key                         |
| `build-pipeline.key.pem`       | P-256 private key used by `sign-outputs.sh` to      |
|                                | attest provenance of build artefacts (demo)         |
| `build-pipeline.pub.pem`       | Public half — operators publish this to release     |
|                                | manifest so downstream parties verify signatures    |

## Regenerating

```
cd examples/example-keys
openssl ecparam -name prime256v1 -genkey -noout -out killswitch.key.pem
openssl ec -in killswitch.key.pem -pubout -outform DER -out killswitch.pub.der
openssl base64 -A -in killswitch.pub.der -out killswitch.pub.der.b64
openssl dgst -sha256 -binary killswitch.pub.der > killswitch.pub.sha256.bin
# ... (analogous for config and auth, RSA for auth)
openssl ecparam -name prime256v1 -genkey -noout -out build-pipeline.key.pem
openssl ec -in build-pipeline.key.pem -pubout -out build-pipeline.pub.pem
```

## In production

Real K-KILL / K-CONFIG / K-AUTH private keys are generated in an
air-gapped ceremony (see `docs/security/KEY_CEREMONY.md`). Only the
public DER + SHA-256 are provisioned to the build host. Private keys
never leave the HSM / smartcards.
