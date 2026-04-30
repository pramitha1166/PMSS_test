/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 *
 * Minimal mbedTLS configuration for libpmss_core.so (F1 kill-switch
 * signature verification).
 *
 * Enables ONLY what is needed to verify an ECDSA-P256 signature over a
 * SHA-256 hash, plus the ASN.1 / OID / PK plumbing required to parse a
 * DER-encoded SubjectPublicKeyInfo. Everything else (TLS, X.509 chain
 * validation, RSA, DSA, DH, AEADs, PSA crypto, entropy, DRBGs, etc.) is
 * disabled to keep `libpmss_core.so` under the 1.5 MB per-ABI budget.
 */

#ifndef PMSS_MBEDTLS_CUSTOM_CONFIG_H
#define PMSS_MBEDTLS_CUSTOM_CONFIG_H

/* --------------------------------------------------------------------- */
/*  System / platform                                                    */
/* --------------------------------------------------------------------- */

#define MBEDTLS_HAVE_ASM
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_PLATFORM_MEMORY
/* We provide no custom allocator — default to calloc/free from libc. */

/* --------------------------------------------------------------------- */
/*  Hashes — only SHA-256 (F1 needs SHA256withECDSA).                    */
/* --------------------------------------------------------------------- */

#define MBEDTLS_SHA224_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_MD_C

/* --------------------------------------------------------------------- */
/*  Elliptic curves — secp256r1 only.                                    */
/* --------------------------------------------------------------------- */

#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_NIST_OPTIM

#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_LIGHT
#define MBEDTLS_ECDSA_C
#define MBEDTLS_ECDSA_DETERMINISTIC  /* requires HMAC_DRBG for sign, harmless for verify */
#define MBEDTLS_HMAC_DRBG_C

/* --------------------------------------------------------------------- */
/*  PK / ASN.1 parsing for SubjectPublicKeyInfo.                         */
/* --------------------------------------------------------------------- */

#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_OID_C
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#define MBEDTLS_BASE64_C   /* Not used by us, but referenced by pem.h */

/* --------------------------------------------------------------------- */
/*  Everything else — NOT defined. Explicitly DO NOT enable:             */
/*    - MBEDTLS_SSL_* (TLS)                                              */
/*    - MBEDTLS_X509_* (we don't chain-validate)                         */
/*    - MBEDTLS_RSA_C, MBEDTLS_DHM_C                                     */
/*    - MBEDTLS_AES_C, MBEDTLS_GCM_C, MBEDTLS_CIPHER_C                   */
/*    - MBEDTLS_PSA_CRYPTO_C (we call the classic API only)              */
/*    - MBEDTLS_ENTROPY_C, MBEDTLS_CTR_DRBG_C (verify needs no RNG)      */
/* --------------------------------------------------------------------- */

/* Error strings pulled in on demand for logging in debug builds.        */
#define MBEDTLS_ERROR_C

#endif /* PMSS_MBEDTLS_CUSTOM_CONFIG_H */
