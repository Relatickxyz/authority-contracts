/* Copyright (c) 2017, Google Inc., modifications by the Open Quantum Safe
 * project 2020.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
 * SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION
 * OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
 * CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE. */

#include <openssl/evp.h>

#include <openssl/bytestring.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/mem.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <oqs/oqs.h>
#include <stdio.h>

#include "../internal.h"
#include "internal.h"

// This file intentionally combines the former p_oqs_asn1.cc and p_oqs.cc,
// matching the single-file layout used by EVP implementations such as
// p_ed25519.cc. Keep crypto/evp/p_oqs_asn1.cc out of the build when using this
// file, otherwise the OQS ASN.1 symbols will be defined twice.

BSSL_NAMESPACE_BEGIN

typedef struct {
    OQS_SIG *ctx;
    uint8_t *pub;
    uint8_t *priv;
    char has_private;
    int nid;
    EVP_PKEY *classical_pkey;
} OQS_KEY;

typedef enum {
    KEY_TYPE_PUBLIC,
    KEY_TYPE_PRIVATE,
} oqs_key_type_t;

#define SIZE_OF_UINT32 4

#define ENCODE_UINT32(pbuf, i)  (pbuf)[0] = (unsigned char)((i>>24) & 0xff); \
                                (pbuf)[1] = (unsigned char)((i>>16) & 0xff); \
                                (pbuf)[2] = (unsigned char)((i>> 8) & 0xff); \
                                (pbuf)[3] = (unsigned char)((i    ) & 0xff)

#define DECODE_UINT32(i, pbuf)  i  = ((uint32_t) (pbuf)[0]) << 24; \
                                i |= ((uint32_t) (pbuf)[1]) << 16; \
                                i |= ((uint32_t) (pbuf)[2]) <<  8; \
                                i |= ((uint32_t) (pbuf)[3])

///// OQS_TEMPLATE_FRAGMENT_DECLARE_METHS_START
extern const EVP_PKEY_ASN1_METHOD CROSSrsdp128balanced_asn1_meth;
extern const EVP_PKEY_CTX_METHOD CROSSrsdp128balanced_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD OV_Ip_pkc_asn1_meth;
extern const EVP_PKEY_CTX_METHOD OV_Ip_pkc_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD OV_Ip_pkc_skc_asn1_meth;
extern const EVP_PKEY_CTX_METHOD OV_Ip_pkc_skc_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD falcon1024_asn1_meth;
extern const EVP_PKEY_CTX_METHOD falcon1024_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD falcon512_asn1_meth;
extern const EVP_PKEY_CTX_METHOD falcon512_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD rsa3072_falcon512_asn1_meth;
extern const EVP_PKEY_CTX_METHOD rsa3072_falcon512_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD falconpadded1024_asn1_meth;
extern const EVP_PKEY_CTX_METHOD falconpadded1024_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD falconpadded512_asn1_meth;
extern const EVP_PKEY_CTX_METHOD falconpadded512_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD mayo1_asn1_meth;
extern const EVP_PKEY_CTX_METHOD mayo1_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD mayo2_asn1_meth;
extern const EVP_PKEY_CTX_METHOD mayo2_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD mayo3_asn1_meth;
extern const EVP_PKEY_CTX_METHOD mayo3_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD mayo5_asn1_meth;
extern const EVP_PKEY_CTX_METHOD mayo5_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD p256_mayo2_asn1_meth;
extern const EVP_PKEY_CTX_METHOD p256_mayo2_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD p384_mayo3_asn1_meth;
extern const EVP_PKEY_CTX_METHOD p384_mayo3_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD p521_mayo5_asn1_meth;
extern const EVP_PKEY_CTX_METHOD p521_mayo5_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD snova2454_asn1_meth;
extern const EVP_PKEY_CTX_METHOD snova2454_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD snova2454esk_asn1_meth;
extern const EVP_PKEY_CTX_METHOD snova2454esk_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD snova37172_asn1_meth;
extern const EVP_PKEY_CTX_METHOD snova37172_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD snova2455_asn1_meth;
extern const EVP_PKEY_CTX_METHOD snova2455_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD snova2965_asn1_meth;
extern const EVP_PKEY_CTX_METHOD snova2965_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD slhdsasha2128s_asn1_meth;
extern const EVP_PKEY_CTX_METHOD slhdsasha2128s_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD slhdsasha2128f_asn1_meth;
extern const EVP_PKEY_CTX_METHOD slhdsasha2128f_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD slhdsasha2192s_asn1_meth;
extern const EVP_PKEY_CTX_METHOD slhdsasha2192s_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD slhdsasha2192f_asn1_meth;
extern const EVP_PKEY_CTX_METHOD slhdsasha2192f_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD slhdsasha2256s_asn1_meth;
extern const EVP_PKEY_CTX_METHOD slhdsasha2256s_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD slhdsasha2256f_asn1_meth;
extern const EVP_PKEY_CTX_METHOD slhdsasha2256f_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD slhdsashake128s_asn1_meth;
extern const EVP_PKEY_CTX_METHOD slhdsashake128s_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD slhdsashake128f_asn1_meth;
extern const EVP_PKEY_CTX_METHOD slhdsashake128f_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD slhdsashake192s_asn1_meth;
extern const EVP_PKEY_CTX_METHOD slhdsashake192s_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD slhdsashake192f_asn1_meth;
extern const EVP_PKEY_CTX_METHOD slhdsashake192f_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD slhdsashake256s_asn1_meth;
extern const EVP_PKEY_CTX_METHOD slhdsashake256s_pkey_meth;
extern const EVP_PKEY_ASN1_METHOD slhdsashake256f_asn1_meth;
extern const EVP_PKEY_CTX_METHOD slhdsashake256f_pkey_meth;
///// OQS_TEMPLATE_FRAGMENT_DECLARE_METHS_END

static void oqs_free(EvpPkey *pkey) {
  OPENSSL_free(pkey->pkey);
  pkey->pkey = NULL;
}

static void oqs_pkey_ctx_free(OQS_KEY *key) {
  int privkey_len = 0;
  if (key == NULL) {
    return;
  }
  if (key->ctx) {
    privkey_len = key->ctx->length_secret_key;
    OQS_SIG_free(key->ctx);
  }
  if (key->priv) {
    OPENSSL_secure_clear_free(key->priv, privkey_len);
  }
  if (key->pub) {
    OPENSSL_free(key->pub);
  }
  if (key->classical_pkey) {
    EVP_PKEY_free(key->classical_pkey);
  }
  OPENSSL_free(key);
}

static int get_classical_nid(int hybrid_id) {
  switch (hybrid_id) {
///// OQS_TEMPLATE_FRAGMENT_ASSIGN_CLASSICAL_NIDS_START
    case NID_rsa3072_falcon512:
      return NID_rsaEncryption;
    case NID_p256_mayo2:
      return NID_X9_62_prime256v1;
    case NID_p384_mayo3:
      return NID_secp384r1;
    case NID_p521_mayo5:
      return NID_secp521r1;
///// OQS_TEMPLATE_FRAGMENT_ASSIGN_CLASSICAL_NIDS_END
    default:
      return 0;
  }
}

static int is_oqs_hybrid_alg(int hybrid_nid) {
  switch (hybrid_nid) {
///// OQS_TEMPLATE_FRAGMENT_LIST_HYBRID_NIDS_START
    case NID_rsa3072_falcon512:
      return 1;
    case NID_p256_mayo2:
      return 1;
    case NID_p384_mayo3:
      return 1;
    case NID_p521_mayo5:
      return 1;
///// OQS_TEMPLATE_FRAGMENT_LIST_HYBRID_NIDS_END
    default:
      return 0;
  }
}

static int is_EC_nid(int nid) {
  return (nid == NID_X9_62_prime256v1 || nid == NID_secp384r1 ||
          nid == NID_secp521r1);
}

static int get_classical_sig_len(int classical_id) {
  switch (classical_id) {
    case NID_rsaEncryption:
      return 384;
    case NID_X9_62_prime256v1:
      return 72;
    case NID_secp384r1:
      return 104;
    case NID_secp521r1:
      return 141;
    default:
      return 0;
  }
}

#define DEFINE_OQS_SET_PRIV_RAW(ALG, OQS_METH)                                \
  static int ALG##_set_priv_raw(EvpPkey *pkey, const uint8_t *in,             \
                                size_t len) {                                 \
    OQS_KEY *key =                                                            \
        reinterpret_cast<OQS_KEY *>(OPENSSL_malloc(sizeof(OQS_KEY)));         \
    if (!key) {                                                               \
      OPENSSL_PUT_ERROR(EVP, ERR_R_MALLOC_FAILURE);                           \
      goto err;                                                               \
    }                                                                         \
                                                                              \
    key->ctx = OQS_SIG_new(OQS_METH);                                         \
    if (!key->ctx) {                                                          \
      OPENSSL_PUT_ERROR(EVP, ERR_R_MALLOC_FAILURE);                           \
      goto err;                                                               \
    }                                                                         \
                                                                              \
    {                                                                         \
      unsigned int max_privkey_len =                                          \
          key->ctx->length_secret_key + key->ctx->length_public_key;          \
      int id = NID_##ALG;                                                     \
      int index = 0;                                                          \
      int is_hybrid = is_oqs_hybrid_alg(id);                                  \
      key->nid = id;                                                          \
      if (is_hybrid) {                                                        \
        max_privkey_len +=                                                    \
            (SIZE_OF_UINT32 +                                                 \
             get_classical_key_len(KEY_TYPE_PRIVATE, get_classical_nid(id))); \
        unsigned int actual_classical_privkey_len;                            \
        DECODE_UINT32(actual_classical_privkey_len, in);                      \
        const unsigned char *privkey_temp = in + SIZE_OF_UINT32;              \
        key->classical_pkey =                                                 \
            d2i_AutoPrivateKey(&key->classical_pkey, &privkey_temp,           \
                               actual_classical_privkey_len);                 \
        if (key->classical_pkey == NULL) {                                    \
          OPENSSL_PUT_ERROR(EVP, EVP_R_DECODE_ERROR);                         \
          goto err;                                                           \
        }                                                                     \
        index += (SIZE_OF_UINT32 + actual_classical_privkey_len);             \
      }                                                                       \
                                                                              \
      if (len != max_privkey_len) {                                           \
        OPENSSL_PUT_ERROR(EVP, EVP_R_DECODE_ERROR);                           \
        goto err;                                                             \
      }                                                                       \
                                                                              \
      key->priv = (uint8_t *)(malloc(key->ctx->length_secret_key));           \
      OPENSSL_memcpy(key->priv, in + index, key->ctx->length_secret_key);     \
      key->has_private = 1;                                                   \
                                                                              \
      key->pub = (uint8_t *)(malloc(key->ctx->length_public_key));            \
      OPENSSL_memcpy(key->pub, in + index + key->ctx->length_secret_key,      \
                     key->ctx->length_public_key);                            \
    }                                                                         \
    oqs_free(pkey);                                                           \
    evp_pkey_set0(pkey, &ALG##_asn1_meth, key);                               \
    return 1;                                                                 \
  err:                                                                        \
    oqs_pkey_ctx_free(key);                                                   \
    return 0;                                                                 \
  }

#define DEFINE_OQS_PRIV_DECODE(ALG)                                        \
  static evp_decode_result_t ALG##_priv_decode(                            \
      const EVP_PKEY_ALG *alg, EvpPkey *out, CBS *params, CBS *key) {      \
    CBS inner;                                                             \
    if (CBS_len(params) != 0 ||                                            \
        !CBS_get_asn1(key, &inner, CBS_ASN1_OCTETSTRING) ||                \
        CBS_len(key) != 0) {                                               \
      OPENSSL_PUT_ERROR(EVP, EVP_R_DECODE_ERROR);                          \
      return evp_decode_error;                                             \
    }                                                                      \
                                                                           \
    if (ALG##_set_priv_raw(out, CBS_data(&inner), CBS_len(&inner)) != 1) { \
      return evp_decode_error;                                             \
    }                                                                      \
    return evp_decode_ok;                                                  \
  }

#define DEFINE_OQS_SET_PUB_RAW(ALG, OQS_METH)                                \
  static int ALG##_set_pub_raw(EvpPkey *pkey, const uint8_t *in,             \
                               size_t len) {                                 \
    OQS_KEY *key =                                                           \
        reinterpret_cast<OQS_KEY *>(OPENSSL_malloc(sizeof(OQS_KEY)));        \
    if (!key) {                                                              \
      OPENSSL_PUT_ERROR(EVP, ERR_R_MALLOC_FAILURE);                          \
      goto err;                                                              \
    }                                                                        \
                                                                             \
    key->ctx = OQS_SIG_new(OQS_METH);                                        \
    if (!key->ctx) {                                                         \
      OPENSSL_PUT_ERROR(EVP, ERR_R_MALLOC_FAILURE);                          \
      goto err;                                                              \
    }                                                                        \
                                                                             \
    {                                                                        \
      unsigned int max_pubkey_len = key->ctx->length_public_key;             \
      int id = NID_##ALG;                                                    \
      int index = 0;                                                         \
      int is_hybrid = is_oqs_hybrid_alg(id);                                 \
      key->nid = id;                                                         \
      if (is_hybrid) {                                                       \
        max_pubkey_len +=                                                    \
            (SIZE_OF_UINT32 +                                                \
             get_classical_key_len(KEY_TYPE_PUBLIC, get_classical_nid(id))); \
        int classical_id = get_classical_nid(id);                            \
        int actual_classical_pubkey_len;                                     \
        DECODE_UINT32(actual_classical_pubkey_len, in);                      \
        if (is_EC_nid(classical_id)) {                                       \
          decode_EC_pub(classical_id, in + SIZE_OF_UINT32,                   \
                        actual_classical_pubkey_len, key);                   \
        } else {                                                             \
          const unsigned char *pubkey_temp = in + SIZE_OF_UINT32;            \
          key->classical_pkey =                                              \
              decode_RSA_pub(&key->classical_pkey, &pubkey_temp,             \
                             actual_classical_pubkey_len);                   \
        }                                                                    \
        if (key->classical_pkey == NULL) {                                   \
          OPENSSL_PUT_ERROR(EVP, EVP_R_DECODE_ERROR);                        \
          goto err;                                                          \
        }                                                                    \
        index += (SIZE_OF_UINT32 + actual_classical_pubkey_len);             \
      }                                                                      \
                                                                             \
      if (len != max_pubkey_len) {                                           \
        OPENSSL_PUT_ERROR(EVP, EVP_R_DECODE_ERROR);                          \
        goto err;                                                            \
      }                                                                      \
                                                                             \
      max_pubkey_len = key->ctx->length_public_key;                          \
      key->pub = (uint8_t *)(malloc(max_pubkey_len));                        \
      OPENSSL_memcpy(key->pub, index + in, max_pubkey_len);                  \
      key->has_private = 0;                                                  \
    }                                                                        \
    oqs_free(pkey);                                                          \
    evp_pkey_set0(pkey, &ALG##_asn1_meth, key);                              \
    return 1;                                                                \
  err:                                                                       \
    oqs_pkey_ctx_free(key);                                                  \
    return 0;                                                                \
  }

#define DEFINE_OQS_PUB_DECODE(ALG)                                     \
  static evp_decode_result_t ALG##_pub_decode(                         \
      const EVP_PKEY_ALG *alg, EvpPkey *out, CBS *params, CBS *key) {  \
    if (CBS_len(params) != 0) {                                        \
      OPENSSL_PUT_ERROR(EVP, EVP_R_DECODE_ERROR);                      \
      return evp_decode_error;                                         \
    }                                                                  \
                                                                       \
    if (ALG##_set_pub_raw(out, CBS_data(key), CBS_len(key)) != 1) {    \
      return evp_decode_error;                                         \
    }                                                                  \
    return evp_decode_ok;                                              \
  }

#define DEFINE_OQS_PUB_ENCODE(ALG)                                           \
  static int ALG##_pub_encode(CBB *out, const EvpPkey *pkey) {               \
    const OQS_KEY *key = reinterpret_cast<const OQS_KEY *>(pkey->pkey);      \
    {                                                                        \
      uint32_t pubkey_len = 0, max_classical_pubkey_len = 0,                 \
               classical_pubkey_len = 0, index = 0;                          \
                                                                             \
      int is_hybrid = (key->classical_pkey != NULL);                         \
      pubkey_len = key->ctx->length_public_key;                              \
      if (is_hybrid) {                                                       \
        max_classical_pubkey_len = get_classical_key_len(                    \
            KEY_TYPE_PUBLIC, get_classical_nid(NID_##ALG));                  \
        pubkey_len += (SIZE_OF_UINT32 + max_classical_pubkey_len);           \
      }                                                                      \
      unsigned char *penc =                                                  \
          reinterpret_cast<unsigned char *>(OPENSSL_malloc(pubkey_len));     \
      unsigned char *classical_pubkey = penc + SIZE_OF_UINT32;               \
      if (is_hybrid) {                                                       \
        uint32_t actual_classical_pubkey_len =                               \
            i2d_PublicKey(key->classical_pkey, &classical_pubkey);           \
        if (actual_classical_pubkey_len > max_classical_pubkey_len) {        \
          OPENSSL_free(classical_pubkey);                                    \
          OPENSSL_free(penc);                                                \
          OPENSSL_PUT_ERROR(EVP, EVP_R_ENCODE_ERROR);                        \
          return 0;                                                          \
        }                                                                    \
        ENCODE_UINT32(penc, actual_classical_pubkey_len);                    \
        classical_pubkey_len = SIZE_OF_UINT32 + actual_classical_pubkey_len; \
        index += classical_pubkey_len;                                       \
      }                                                                      \
      OPENSSL_memcpy(penc + index, key->pub, key->ctx->length_public_key);   \
      pubkey_len = classical_pubkey_len + key->ctx->length_public_key;       \
                                                                             \
      /* See RFC 8410, section 4. */                                         \
      CBB spki, algorithm, oid, key_bitstring;                               \
      if (!CBB_add_asn1(out, &spki, CBS_ASN1_SEQUENCE) ||                    \
          !CBB_add_asn1(&spki, &algorithm, CBS_ASN1_SEQUENCE) ||             \
          !CBB_add_asn1(&algorithm, &oid, CBS_ASN1_OBJECT) ||                \
          !CBB_add_bytes(&oid, ALG##_asn1_meth.oid,                          \
                         ALG##_asn1_meth.oid_len) ||                         \
          !CBB_add_asn1(&spki, &key_bitstring, CBS_ASN1_BITSTRING) ||        \
          !CBB_add_u8(&key_bitstring, 0 /* padding */) ||                    \
          !CBB_add_bytes(&key_bitstring, penc, pubkey_len) ||                \
          !CBB_flush(out)) {                                                 \
        OPENSSL_PUT_ERROR(EVP, EVP_R_ENCODE_ERROR);                          \
        OPENSSL_free(classical_pubkey);                                      \
        OPENSSL_free(penc);                                                  \
        return 0;                                                            \
      }                                                                      \
    }                                                                        \
    return 1;                                                                \
  }

static bool oqs_pub_cmp(const EvpPkey *a, const EvpPkey *b) {
  const OQS_KEY *a_key = reinterpret_cast<OQS_KEY *>(a->pkey);
  const OQS_KEY *b_key = reinterpret_cast<OQS_KEY *>(b->pkey);
  if (is_oqs_hybrid_alg(a->ameth->pkey_id)) {
    if (!EVP_PKEY_cmp(a_key->classical_pkey, b_key->classical_pkey)) {
      return 0;
    }
  }
  return OPENSSL_memcmp(a_key->pub, b_key->pub,
                        a_key->ctx->length_public_key) == 0;
}

static size_t oqs_sig_size(const EvpPkey *pkey) {
  const OQS_KEY *key = reinterpret_cast<const OQS_KEY *>(pkey->pkey);
  unsigned int sig_len = key->ctx->length_signature;
  if (is_oqs_hybrid_alg(pkey->ameth->pkey_id)) {
    int classical_nid = get_classical_nid(pkey->ameth->pkey_id);
    sig_len += (SIZE_OF_UINT32 + get_classical_sig_len(classical_nid));
  }
  return sig_len;
}

static int get_classical_key_len(oqs_key_type_t keytype, int classical_id) {
  switch (classical_id) {
    case NID_rsaEncryption:
      return (keytype == KEY_TYPE_PRIVATE) ? 1770 : 398;
    case NID_X9_62_prime256v1:
      return (keytype == KEY_TYPE_PRIVATE) ? 121 : 65;
    case NID_secp384r1:
      return (keytype == KEY_TYPE_PRIVATE) ? 167 : 97;
    case NID_secp521r1:
      return (keytype == KEY_TYPE_PRIVATE) ? 223 : 133;
    default:
      return 0;
  }
}

BSSL_NAMESPACE_END

///// OQS_TEMPLATE_FRAGMENT_DEF_EVP_PKEY_ALGS_START
const EVP_PKEY_ALG *EVP_pkey_CROSSrsdp128balanced(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::CROSSrsdp128balanced_asn1_meth, &bssl::CROSSrsdp128balanced_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_OV_Ip_pkc(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::OV_Ip_pkc_asn1_meth, &bssl::OV_Ip_pkc_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_OV_Ip_pkc_skc(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::OV_Ip_pkc_skc_asn1_meth, &bssl::OV_Ip_pkc_skc_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_falcon1024(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::falcon1024_asn1_meth, &bssl::falcon1024_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_falcon512(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::falcon512_asn1_meth, &bssl::falcon512_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_rsa3072_falcon512(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::rsa3072_falcon512_asn1_meth, &bssl::rsa3072_falcon512_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_falconpadded1024(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::falconpadded1024_asn1_meth, &bssl::falconpadded1024_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_falconpadded512(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::falconpadded512_asn1_meth, &bssl::falconpadded512_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_mayo1(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::mayo1_asn1_meth, &bssl::mayo1_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_mayo2(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::mayo2_asn1_meth, &bssl::mayo2_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_mayo3(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::mayo3_asn1_meth, &bssl::mayo3_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_mayo5(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::mayo5_asn1_meth, &bssl::mayo5_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_p256_mayo2(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::p256_mayo2_asn1_meth, &bssl::p256_mayo2_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_p384_mayo3(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::p384_mayo3_asn1_meth, &bssl::p384_mayo3_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_p521_mayo5(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::p521_mayo5_asn1_meth, &bssl::p521_mayo5_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_snova2454(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::snova2454_asn1_meth, &bssl::snova2454_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_snova2454esk(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::snova2454esk_asn1_meth, &bssl::snova2454esk_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_snova37172(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::snova37172_asn1_meth, &bssl::snova37172_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_snova2455(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::snova2455_asn1_meth, &bssl::snova2455_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_snova2965(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::snova2965_asn1_meth, &bssl::snova2965_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_slhdsasha2128s(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::slhdsasha2128s_asn1_meth, &bssl::slhdsasha2128s_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_slhdsasha2128f(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::slhdsasha2128f_asn1_meth, &bssl::slhdsasha2128f_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_slhdsasha2192s(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::slhdsasha2192s_asn1_meth, &bssl::slhdsasha2192s_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_slhdsasha2192f(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::slhdsasha2192f_asn1_meth, &bssl::slhdsasha2192f_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_slhdsasha2256s(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::slhdsasha2256s_asn1_meth, &bssl::slhdsasha2256s_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_slhdsasha2256f(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::slhdsasha2256f_asn1_meth, &bssl::slhdsasha2256f_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_slhdsashake128s(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::slhdsashake128s_asn1_meth, &bssl::slhdsashake128s_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_slhdsashake128f(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::slhdsashake128f_asn1_meth, &bssl::slhdsashake128f_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_slhdsashake192s(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::slhdsashake192s_asn1_meth, &bssl::slhdsashake192s_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_slhdsashake192f(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::slhdsashake192f_asn1_meth, &bssl::slhdsashake192f_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_slhdsashake256s(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::slhdsashake256s_asn1_meth, &bssl::slhdsashake256s_pkey_meth };
  return &kAlg;
}
const EVP_PKEY_ALG *EVP_pkey_slhdsashake256f(void) {
  static const EVP_PKEY_ALG kAlg = { &bssl::slhdsashake256f_asn1_meth, &bssl::slhdsashake256f_pkey_meth };
  return &kAlg;
}
///// OQS_TEMPLATE_FRAGMENT_DEF_EVP_PKEY_ALGS_END

BSSL_NAMESPACE_BEGIN

static EVP_PKEY *decode_RSA_pub(EVP_PKEY **out, const uint8_t **inp, long len) {
  EVP_PKEY *ret = EVP_PKEY_new();
  if (ret == NULL) {
    EVP_PKEY_free(ret);
    return NULL;
  }

  CBS cbs;
  CBS_init(&cbs, *inp, len < 0 ? 0 : (size_t)len);
  bssl::UniquePtr<RSA> rsa(
      RSA_public_key_from_bytes(CBS_data(&cbs), CBS_len(&cbs)));

  if (rsa == nullptr || !EVP_PKEY_assign_RSA(ret, rsa.release())) {
    EVP_PKEY_free(ret);
    return NULL;
  }

  *inp = CBS_data(&cbs);
  if (out != NULL) {
    *out = ret;
  }
  return ret;
}

static int decode_EC_pub(int nid, const unsigned char *encoded_key, int key_len,
                         OQS_KEY *oqs_key) {
  EC_GROUP *ecgroup = NULL;
  EC_KEY *ec_key = NULL;
  const unsigned char *p_encoded_key = encoded_key;
  int rv = 0;

  if ((ecgroup = EC_GROUP_new_by_curve_name(nid)) == NULL) {
    goto end;
  }

  if ((ec_key = EC_KEY_new()) == NULL || !EC_KEY_set_group(ec_key, ecgroup)) {
    goto end;
  }

  if (o2i_ECPublicKey(&ec_key, &p_encoded_key, key_len) == NULL) {
    goto end;
  }

  if ((oqs_key->classical_pkey = EVP_PKEY_new()) == NULL ||
      !EVP_PKEY_assign_EC_KEY(oqs_key->classical_pkey, ec_key)) {
    ;
    goto end;
  }

  rv = 1;

end:
  if (rv == 0) {
    EC_GROUP_free(ecgroup);
    EC_KEY_free(ec_key);
  }
  return rv;
}

// Dummy wrapper to improve readability
#define OID(...) __VA_ARGS__

#define OID_LEN(...) (sizeof((int[]){__VA_ARGS__}) / sizeof(int))

#define DEFINE_OQS_ASN1_METHODS(ALG, OQS_METH, ALG_PKEY) \
  DEFINE_OQS_SET_PRIV_RAW(ALG, OQS_METH)                 \
  DEFINE_OQS_PRIV_DECODE(ALG)                            \
  DEFINE_OQS_SET_PUB_RAW(ALG, OQS_METH)                  \
  DEFINE_OQS_PUB_DECODE(ALG)                             \
  DEFINE_OQS_PUB_ENCODE(ALG)

#define DEFINE_OQS_PKEY_ASN1_METHOD(ALG, ALG_PKEY, ...) \
  const EVP_PKEY_ASN1_METHOD ALG##_asn1_meth = {        \
      ALG_PKEY,                                         \
      {__VA_ARGS__},                                    \
      OID_LEN(__VA_ARGS__),                             \
      &ALG##_pkey_meth,                                 \
      ALG##_pub_decode,                                 \
      ALG##_pub_encode,                                 \
      oqs_pub_cmp,                                      \
      NULL /* pub_present */,                           \
      NULL /* pub_copy */,                              \
      ALG##_priv_decode,                                \
      NULL /* priv_encode */,                           \
      NULL /* priv_present */,                          \
      ALG##_set_priv_raw,                               \
      NULL /* set_priv_seed */,                         \
      ALG##_set_pub_raw,                                \
      NULL /* get_priv_raw */,                          \
      NULL /* get_priv_seed */,                         \
      NULL /* get_pub_raw */,                           \
      NULL /* int set1_tls_encodedpoint */,             \
      NULL /* size_t set1_tls_encodedpoint */,          \
      NULL /* pkey_opaque */,                           \
      oqs_sig_size,                                     \
      NULL /* pkey_bits */,                             \
      NULL /* param_missing */,                         \
      NULL /* param_copy */,                            \
      NULL /* param_cmp */,                             \
      oqs_free,                                         \
  };

// the OIDs can also be found in the kObjectData array in crypto/obj/obj_dat.h
///// OQS_TEMPLATE_FRAGMENT_DEF_ASN1_METHODS_START
DEFINE_OQS_ASN1_METHODS(CROSSrsdp128balanced, OQS_SIG_alg_cross_rsdp_128_balanced, EVP_PKEY_CROSSRSDP128BALANCED)
DEFINE_OQS_PKEY_ASN1_METHOD(CROSSrsdp128balanced, EVP_PKEY_CROSSRSDP128BALANCED, OID(0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xE6, 0x25, 0x02, 0x01, 0x01, 0x02, 0x02))

DEFINE_OQS_ASN1_METHODS(OV_Ip_pkc, OQS_SIG_alg_uov_ov_Ip_pkc, EVP_PKEY_OV_IP_PKC)
DEFINE_OQS_PKEY_ASN1_METHOD(OV_Ip_pkc, EVP_PKEY_OV_IP_PKC, OID(0x2B, 0xCE, 0x0F, 0x09, 0x06, 0x01))

DEFINE_OQS_ASN1_METHODS(OV_Ip_pkc_skc, OQS_SIG_alg_uov_ov_Ip_pkc_skc, EVP_PKEY_OV_IP_PKC_SKC)
DEFINE_OQS_PKEY_ASN1_METHOD(OV_Ip_pkc_skc, EVP_PKEY_OV_IP_PKC_SKC, OID(0x2B, 0xCE, 0x0F, 0x09, 0x0A, 0x01))

DEFINE_OQS_ASN1_METHODS(falcon1024, OQS_SIG_alg_falcon_1024, EVP_PKEY_FALCON1024)
DEFINE_OQS_PKEY_ASN1_METHOD(falcon1024, EVP_PKEY_FALCON1024, OID(0x2B, 0xCE, 0x0F, 0x03, 0x0E))

DEFINE_OQS_ASN1_METHODS(falcon512, OQS_SIG_alg_falcon_512, EVP_PKEY_FALCON512)
DEFINE_OQS_PKEY_ASN1_METHOD(falcon512, EVP_PKEY_FALCON512, OID(0x2B, 0xCE, 0x0F, 0x03, 0x0B))

DEFINE_OQS_ASN1_METHODS(rsa3072_falcon512, OQS_SIG_alg_falcon_512, EVP_PKEY_RSA3072_FALCON512)
DEFINE_OQS_PKEY_ASN1_METHOD(rsa3072_falcon512, EVP_PKEY_RSA3072_FALCON512, OID(0x2B, 0xCE, 0x0F, 0x03, 0x0D))

DEFINE_OQS_ASN1_METHODS(falconpadded1024, OQS_SIG_alg_falcon_padded_1024, EVP_PKEY_FALCONPADDED1024)
DEFINE_OQS_PKEY_ASN1_METHOD(falconpadded1024, EVP_PKEY_FALCONPADDED1024, OID(0x2B, 0xCE, 0x0F, 0x03, 0x13))

DEFINE_OQS_ASN1_METHODS(falconpadded512, OQS_SIG_alg_falcon_padded_512, EVP_PKEY_FALCONPADDED512)
DEFINE_OQS_PKEY_ASN1_METHOD(falconpadded512, EVP_PKEY_FALCONPADDED512, OID(0x2B, 0xCE, 0x0F, 0x03, 0x10))

DEFINE_OQS_ASN1_METHODS(mayo1, OQS_SIG_alg_mayo_1, EVP_PKEY_MAYO1)
DEFINE_OQS_PKEY_ASN1_METHOD(mayo1, EVP_PKEY_MAYO1, OID(0x2B, 0xCE, 0x0F, 0x08, 0x01, 0x03))

DEFINE_OQS_ASN1_METHODS(mayo2, OQS_SIG_alg_mayo_2, EVP_PKEY_MAYO2)
DEFINE_OQS_PKEY_ASN1_METHOD(mayo2, EVP_PKEY_MAYO2, OID(0x2B, 0xCE, 0x0F, 0x08, 0x02, 0x03))

DEFINE_OQS_ASN1_METHODS(mayo3, OQS_SIG_alg_mayo_3, EVP_PKEY_MAYO3)
DEFINE_OQS_PKEY_ASN1_METHOD(mayo3, EVP_PKEY_MAYO3, OID(0x2B, 0xCE, 0x0F, 0x08, 0x03, 0x03))

DEFINE_OQS_ASN1_METHODS(mayo5, OQS_SIG_alg_mayo_5, EVP_PKEY_MAYO5)
DEFINE_OQS_PKEY_ASN1_METHOD(mayo5, EVP_PKEY_MAYO5, OID(0x2B, 0xCE, 0x0F, 0x08, 0x05, 0x03))

DEFINE_OQS_ASN1_METHODS(p256_mayo2, OQS_SIG_alg_mayo_2, EVP_PKEY_P256_MAYO2)
DEFINE_OQS_PKEY_ASN1_METHOD(p256_mayo2, EVP_PKEY_P256_MAYO2, OID(0x2B, 0xCE, 0x0F, 0x08, 0x02, 0x04))

DEFINE_OQS_ASN1_METHODS(p384_mayo3, OQS_SIG_alg_mayo_3, EVP_PKEY_P384_MAYO3)
DEFINE_OQS_PKEY_ASN1_METHOD(p384_mayo3, EVP_PKEY_P384_MAYO3, OID(0x2B, 0xCE, 0x0F, 0x08, 0x03, 0x04))

DEFINE_OQS_ASN1_METHODS(p521_mayo5, OQS_SIG_alg_mayo_5, EVP_PKEY_P521_MAYO5)
DEFINE_OQS_PKEY_ASN1_METHOD(p521_mayo5, EVP_PKEY_P521_MAYO5, OID(0x2B, 0xCE, 0x0F, 0x08, 0x05, 0x04))

DEFINE_OQS_ASN1_METHODS(snova2454, OQS_SIG_alg_snova_SNOVA_24_5_4, EVP_PKEY_SNOVA2454)
DEFINE_OQS_PKEY_ASN1_METHOD(snova2454, EVP_PKEY_SNOVA2454, OID(0x2B, 0xCE, 0x0F, 0x0A, 0x01, 0x01))

DEFINE_OQS_ASN1_METHODS(snova2454esk, OQS_SIG_alg_snova_SNOVA_24_5_4_esk, EVP_PKEY_SNOVA2454ESK)
DEFINE_OQS_PKEY_ASN1_METHOD(snova2454esk, EVP_PKEY_SNOVA2454ESK, OID(0x2B, 0xCE, 0x0F, 0x0A, 0x03, 0x01))

DEFINE_OQS_ASN1_METHODS(snova37172, OQS_SIG_alg_snova_SNOVA_37_17_2, EVP_PKEY_SNOVA37172)
DEFINE_OQS_PKEY_ASN1_METHOD(snova37172, EVP_PKEY_SNOVA37172, OID(0x2B, 0xCE, 0x0F, 0x0A, 0x05, 0x01))

DEFINE_OQS_ASN1_METHODS(snova2455, OQS_SIG_alg_snova_SNOVA_24_5_5, EVP_PKEY_SNOVA2455)
DEFINE_OQS_PKEY_ASN1_METHOD(snova2455, EVP_PKEY_SNOVA2455, OID(0x2B, 0xCE, 0x0F, 0x0A, 0x0A, 0x01))

DEFINE_OQS_ASN1_METHODS(snova2965, OQS_SIG_alg_snova_SNOVA_29_6_5, EVP_PKEY_SNOVA2965)
DEFINE_OQS_PKEY_ASN1_METHOD(snova2965, EVP_PKEY_SNOVA2965, OID(0x2B, 0xCE, 0x0F, 0x0A, 0x0C, 0x01))

DEFINE_OQS_ASN1_METHODS(slhdsasha2128s, OQS_SIG_alg_slh_dsa_pure_sha2_128s, EVP_PKEY_SLHDSASHA2128S)
DEFINE_OQS_PKEY_ASN1_METHOD(slhdsasha2128s, EVP_PKEY_SLHDSASHA2128S, OID(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14))

DEFINE_OQS_ASN1_METHODS(slhdsasha2128f, OQS_SIG_alg_slh_dsa_pure_sha2_128f, EVP_PKEY_SLHDSASHA2128F)
DEFINE_OQS_PKEY_ASN1_METHOD(slhdsasha2128f, EVP_PKEY_SLHDSASHA2128F, OID(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x15))

DEFINE_OQS_ASN1_METHODS(slhdsasha2192s, OQS_SIG_alg_slh_dsa_pure_sha2_192s, EVP_PKEY_SLHDSASHA2192S)
DEFINE_OQS_PKEY_ASN1_METHOD(slhdsasha2192s, EVP_PKEY_SLHDSASHA2192S, OID(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x16))

DEFINE_OQS_ASN1_METHODS(slhdsasha2192f, OQS_SIG_alg_slh_dsa_pure_sha2_192f, EVP_PKEY_SLHDSASHA2192F)
DEFINE_OQS_PKEY_ASN1_METHOD(slhdsasha2192f, EVP_PKEY_SLHDSASHA2192F, OID(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x17))

DEFINE_OQS_ASN1_METHODS(slhdsasha2256s, OQS_SIG_alg_slh_dsa_pure_sha2_256s, EVP_PKEY_SLHDSASHA2256S)
DEFINE_OQS_PKEY_ASN1_METHOD(slhdsasha2256s, EVP_PKEY_SLHDSASHA2256S, OID(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x18))

DEFINE_OQS_ASN1_METHODS(slhdsasha2256f, OQS_SIG_alg_slh_dsa_pure_sha2_256f, EVP_PKEY_SLHDSASHA2256F)
DEFINE_OQS_PKEY_ASN1_METHOD(slhdsasha2256f, EVP_PKEY_SLHDSASHA2256F, OID(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x19))

DEFINE_OQS_ASN1_METHODS(slhdsashake128s, OQS_SIG_alg_slh_dsa_pure_shake_128s, EVP_PKEY_SLHDSASHAKE128S)
DEFINE_OQS_PKEY_ASN1_METHOD(slhdsashake128s, EVP_PKEY_SLHDSASHAKE128S, OID(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1A))

DEFINE_OQS_ASN1_METHODS(slhdsashake128f, OQS_SIG_alg_slh_dsa_pure_shake_128f, EVP_PKEY_SLHDSASHAKE128F)
DEFINE_OQS_PKEY_ASN1_METHOD(slhdsashake128f, EVP_PKEY_SLHDSASHAKE128F, OID(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1B))

DEFINE_OQS_ASN1_METHODS(slhdsashake192s, OQS_SIG_alg_slh_dsa_pure_shake_192s, EVP_PKEY_SLHDSASHAKE192S)
DEFINE_OQS_PKEY_ASN1_METHOD(slhdsashake192s, EVP_PKEY_SLHDSASHAKE192S, OID(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1C))

DEFINE_OQS_ASN1_METHODS(slhdsashake192f, OQS_SIG_alg_slh_dsa_pure_shake_192f, EVP_PKEY_SLHDSASHAKE192F)
DEFINE_OQS_PKEY_ASN1_METHOD(slhdsashake192f, EVP_PKEY_SLHDSASHAKE192F, OID(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1D))

DEFINE_OQS_ASN1_METHODS(slhdsashake256s, OQS_SIG_alg_slh_dsa_pure_shake_256s, EVP_PKEY_SLHDSASHAKE256S)
DEFINE_OQS_PKEY_ASN1_METHOD(slhdsashake256s, EVP_PKEY_SLHDSASHAKE256S, OID(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1E))

DEFINE_OQS_ASN1_METHODS(slhdsashake256f, OQS_SIG_alg_slh_dsa_pure_shake_256f, EVP_PKEY_SLHDSASHAKE256F)
DEFINE_OQS_PKEY_ASN1_METHOD(slhdsashake256f, EVP_PKEY_SLHDSASHAKE256F, OID(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1F))

///// OQS_TEMPLATE_FRAGMENT_DEF_ASN1_METHODS_END

BSSL_NAMESPACE_END

// OQS EVP_PKEY_CTX_METHOD implementations.

BSSL_NAMESPACE_BEGIN

// oqs has no parameters to copy.
static int pkey_oqs_copy(EvpPkeyCtx *dst, EvpPkeyCtx *src) { return 1; }

#define DEFINE_PKEY_KEYGEN(ALG, OQS_METH, ALG_PKEY)                         \
  static int ALG##_pkey_keygen(EvpPkeyCtx *ctx, EvpPkey *pkey) {            \
    OQS_KEY *key = (OQS_KEY *)(OPENSSL_malloc(sizeof(OQS_KEY)));            \
    EVP_PKEY_CTX *param_ctx = NULL, *keygen_ctx = NULL;                     \
    short int rv = 0;                                                       \
    if (!key) {                                                             \
      OPENSSL_PUT_ERROR(EVP, ERR_R_MALLOC_FAILURE);                         \
      goto end;                                                             \
    }                                                                       \
                                                                            \
    key->ctx = OQS_SIG_new(OQS_METH);                                       \
    if (!key->ctx) {                                                        \
      OPENSSL_PUT_ERROR(EVP, EVP_R_UNSUPPORTED_ALGORITHM);                  \
      goto end;                                                             \
    }                                                                       \
                                                                            \
    {                                                                       \
      int id = ctx->pmeth->pkey_id;                                         \
      int is_hybrid = is_oqs_hybrid_alg(id);                                \
      if (is_hybrid) {                                                      \
        int rsa_size = 3072;                                                \
        int classical_id = get_classical_nid(id);                           \
        EVP_PKEY *param_pkey = NULL;                                        \
        if (is_EC_nid(classical_id)) {                                      \
          if (!(param_ctx =                                                 \
                    EVP_PKEY_CTX_new_id(NID_X9_62_id_ecPublicKey, NULL)) || \
              !EVP_PKEY_paramgen_init(param_ctx) ||                         \
              !EVP_PKEY_CTX_set_ec_paramgen_curve_nid(param_ctx,            \
                                                      classical_id) ||      \
              !EVP_PKEY_paramgen(param_ctx, &param_pkey)) {                 \
            OPENSSL_PUT_ERROR(EVP, EVP_R_KEYS_NOT_SET);                     \
            EVP_PKEY_free(param_pkey);                                      \
            goto end;                                                       \
          }                                                                 \
        }                                                                   \
        if (param_pkey != NULL) {                                           \
          keygen_ctx = EVP_PKEY_CTX_new(param_pkey, NULL);                  \
        } else {                                                            \
          keygen_ctx = EVP_PKEY_CTX_new_id(classical_id, NULL);             \
        }                                                                   \
        EVP_PKEY_free(param_pkey);                                          \
        if (!keygen_ctx || !EVP_PKEY_keygen_init(keygen_ctx)) {             \
          OPENSSL_PUT_ERROR(EVP, ERR_R_MALLOC_FAILURE);                     \
          goto end;                                                         \
        }                                                                   \
        if (classical_id == EVP_PKEY_RSA) {                                 \
          if (!EVP_PKEY_CTX_set_rsa_keygen_bits(keygen_ctx, rsa_size)) {    \
            OPENSSL_PUT_ERROR(EVP, EVP_R_KEYS_NOT_SET);                     \
            goto end;                                                       \
          }                                                                 \
        }                                                                   \
        if (!EVP_PKEY_keygen(keygen_ctx, &key->classical_pkey)) {           \
          OPENSSL_PUT_ERROR(EVP, EVP_R_KEYS_NOT_SET);                       \
          goto end;                                                         \
        }                                                                   \
      }                                                                     \
    }                                                                       \
                                                                            \
    key->priv = (uint8_t *)(malloc(key->ctx->length_secret_key));           \
    if (!key->priv) {                                                       \
      OPENSSL_PUT_ERROR(EVP, ERR_R_MALLOC_FAILURE);                         \
      goto end;                                                             \
    }                                                                       \
                                                                            \
    key->pub = (uint8_t *)(malloc(key->ctx->length_public_key));            \
    if (!key->pub) {                                                        \
      OPENSSL_PUT_ERROR(EVP, ERR_R_MALLOC_FAILURE);                         \
      goto end;                                                             \
    }                                                                       \
                                                                            \
    if (OQS_SIG_keypair(key->ctx, key->pub, key->priv) != OQS_SUCCESS) {    \
      OPENSSL_PUT_ERROR(EVP, EVP_R_KEYS_NOT_SET);                           \
      goto end;                                                             \
    }                                                                       \
    key->has_private = 1;                                                   \
                                                                            \
    evp_pkey_set0(pkey, &ALG##_asn1_meth, key);                             \
    rv = 1;                                                                 \
                                                                            \
  end:                                                                      \
    EVP_PKEY_CTX_free(keygen_ctx);                                          \
    EVP_PKEY_CTX_free(param_ctx);                                           \
    if (rv == 0)                                                            \
      oqs_pkey_ctx_free(key);                                               \
    return rv;                                                              \
  }

static int pkey_oqs_sign_message(EvpPkeyCtx *ctx, uint8_t *sig,
                                 size_t *siglen, const uint8_t *tbs,
                                 size_t tbslen) {
  OQS_KEY *key = (OQS_KEY *)(ctx->pkey->pkey);
  int key_nid = ctx->pmeth->pkey_id;
  int is_hybrid = is_oqs_hybrid_alg(key_nid);
  int classical_id = 0;
  size_t actual_classical_sig_len = 0;
  size_t max_sig_len = key->ctx->length_signature;
  EVP_PKEY_CTX *classical_ctx_sign = NULL;

  if (!key->has_private) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_NOT_A_PRIVATE_KEY);
    goto err;
  }

  if (is_hybrid) {
    classical_id = get_classical_nid(key_nid);
    actual_classical_sig_len = get_classical_sig_len(classical_id);
    max_sig_len += (SIZE_OF_UINT32 + actual_classical_sig_len);
  }

  if (sig == NULL) {
    *siglen = max_sig_len;
    EVP_PKEY_CTX_free(classical_ctx_sign);
    return 1;
  }
  if (*siglen != max_sig_len) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_BUFFER_TOO_SMALL);
    goto err;
  }

  {
    size_t index = 0, classical_sig_len = 0;
    if (is_hybrid) {
      const EVP_MD *classical_md;
      int digest_len;
      unsigned char digest[64]; /* SHA512_DIGEST_LENGTH */

      if ((classical_ctx_sign = EVP_PKEY_CTX_new(key->classical_pkey, NULL)) ==
              NULL ||
          EVP_PKEY_sign_init(classical_ctx_sign) <= 0) {
        goto err;
      }
      if ((classical_id == EVP_PKEY_RSA) &&
          (EVP_PKEY_CTX_set_rsa_padding(classical_ctx_sign,
                                        /* RSA_PKCS1_PADDING */ 1) <= 0)) {
        goto err;
      }

      switch (key->ctx->claimed_nist_level) {
        case 1:
          classical_md = EVP_sha256();
          digest_len = 32;
          SHA256(tbs, tbslen, (unsigned char *)&digest);
          break;
        case 2:
        case 3:
          classical_md = EVP_sha384();
          digest_len = 48;
          SHA384(tbs, tbslen, (unsigned char *)&digest);
          break;
        default:
          classical_md = EVP_sha512();
          digest_len = 64;
          SHA512(tbs, tbslen, (unsigned char *)&digest);
          break;
      }

      if ((EVP_PKEY_CTX_set_signature_md(classical_ctx_sign, classical_md) <=
           0) ||
          (EVP_PKEY_sign(classical_ctx_sign, sig + SIZE_OF_UINT32,
                         &actual_classical_sig_len, digest, digest_len) <= 0) ||
          (actual_classical_sig_len >
           (size_t)get_classical_sig_len(classical_id))) {
        goto err;
      }

      ENCODE_UINT32(sig, actual_classical_sig_len);
      classical_sig_len = SIZE_OF_UINT32 + actual_classical_sig_len;
      index += classical_sig_len;
    }

    size_t oqs_sig_len = 0;
    if (OQS_SIG_sign_with_ctx_str(key->ctx, sig + index, &oqs_sig_len, tbs,
                                  tbslen, NULL, 0, key->priv) != OQS_SUCCESS) {
      goto err;
    }
    *siglen = classical_sig_len + oqs_sig_len;
  }
  EVP_PKEY_CTX_free(classical_ctx_sign);
  return 1;
err:
  EVP_PKEY_CTX_free(classical_ctx_sign);
  return 0;
}

static int oqs_verify_sig_impl(EvpPkey *bssl_oqs_pkey, const uint8_t *sig, size_t siglen,
                   const uint8_t *tbs, size_t tbslen) {
  OQS_KEY *key = (OQS_KEY *)(bssl_oqs_pkey->pkey);
  size_t index = 0, classical_sig_len = 0;

  if (is_oqs_hybrid_alg(bssl_oqs_pkey->ameth->pkey_id)) {
    int classical_id = get_classical_nid(bssl_oqs_pkey->ameth->pkey_id);
    EVP_PKEY_CTX *ctx_verify = NULL;
    const EVP_MD *classical_md;
    size_t actual_classical_sig_len = 0;
    int digest_len;
    unsigned char digest[64]; /* SHA512_DIGEST_LENGTH */

    if ((ctx_verify = EVP_PKEY_CTX_new(key->classical_pkey, NULL)) == NULL ||
        EVP_PKEY_verify_init(ctx_verify) <= 0) {
      EVP_PKEY_CTX_free(ctx_verify);
      return 0;
    }
    if ((classical_id == EVP_PKEY_RSA) &&
        (EVP_PKEY_CTX_set_rsa_padding(ctx_verify,
                                      /* RSA_PKCS1_PADDING */ 1) <= 0)) {
      EVP_PKEY_CTX_free(ctx_verify);
      return 0;
    }
    DECODE_UINT32(actual_classical_sig_len, sig);

    switch (key->ctx->claimed_nist_level) {
      case 1:
        classical_md = EVP_sha256();
        digest_len = 32;
        SHA256(tbs, tbslen, (unsigned char *)&digest);
        break;
      case 2:
      case 3:
        classical_md = EVP_sha384();
        digest_len = 48;
        SHA384(tbs, tbslen, (unsigned char *)&digest);
        break;
      default:
        classical_md = EVP_sha512();
        digest_len = 64;
        SHA512(tbs, tbslen, (unsigned char *)&digest);
        break;
    }

    if ((EVP_PKEY_CTX_set_signature_md(ctx_verify, classical_md) <= 0) ||
        (EVP_PKEY_verify(ctx_verify, sig + SIZE_OF_UINT32,
                         actual_classical_sig_len, digest, digest_len) <= 0)) {
      EVP_PKEY_CTX_free(ctx_verify);
      return 0;
    }

    classical_sig_len = SIZE_OF_UINT32 + actual_classical_sig_len;
    index += classical_sig_len;
    EVP_PKEY_CTX_free(ctx_verify);
  }

  if (OQS_SIG_verify_with_ctx_str(key->ctx, tbs, tbslen, sig + index,
                                  siglen - classical_sig_len, NULL, 0,
                                  key->pub) != OQS_SUCCESS) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_INVALID_SIGNATURE);
    return 0;
  }
  return 1;
}

static int pkey_oqs_verify_message(EvpPkeyCtx *ctx, const uint8_t *sig,
                                   size_t siglen, const uint8_t *tbs,
                                   size_t tbslen) {
  return oqs_verify_sig_impl(ctx->pkey.get(), sig, siglen, tbs, tbslen);
}

static int pkey_oqs_ctrl(EvpPkeyCtx *ctx, int type, int p1, void *p2) {
  return 1;
}

#define DEFINE_OQS_PKEY_METHOD(ALG, ALG_PKEY)   \
  const EVP_PKEY_CTX_METHOD ALG##_pkey_meth = { \
      ALG_PKEY,                                 \
      NULL /* init */,                          \
      pkey_oqs_copy,                            \
      NULL /* cleanup */,                       \
      ALG##_pkey_keygen,                        \
      NULL /* sign */,                          \
      pkey_oqs_sign_message,                    \
      NULL /* verify */,                        \
      pkey_oqs_verify_message,                  \
      NULL /* verify_recover */,                \
      NULL /* encrypt */,                       \
      NULL /* decrypt */,                       \
      NULL /* derive */,                        \
      NULL /* paramgen */,                      \
      NULL /* encap*/,                          \
      NULL /* decap*/,                          \
      pkey_oqs_ctrl,                            \
  };

#define DEFINE_OQS_PKEY_METHODS(ALG, OQS_METH, ALG_PKEY) \
  DEFINE_PKEY_KEYGEN(ALG, OQS_METH, ALG_PKEY)            \
  DEFINE_OQS_PKEY_METHOD(ALG, ALG_PKEY)

///// OQS_TEMPLATE_FRAGMENT_DEF_PKEY_METHODS_START
DEFINE_OQS_PKEY_METHODS(CROSSrsdp128balanced, OQS_SIG_alg_cross_rsdp_128_balanced, EVP_PKEY_CROSSRSDP128BALANCED)
DEFINE_OQS_PKEY_METHODS(OV_Ip_pkc, OQS_SIG_alg_uov_ov_Ip_pkc, EVP_PKEY_OV_IP_PKC)
DEFINE_OQS_PKEY_METHODS(OV_Ip_pkc_skc, OQS_SIG_alg_uov_ov_Ip_pkc_skc, EVP_PKEY_OV_IP_PKC_SKC)
DEFINE_OQS_PKEY_METHODS(falcon1024, OQS_SIG_alg_falcon_1024, EVP_PKEY_FALCON1024)
DEFINE_OQS_PKEY_METHODS(falcon512, OQS_SIG_alg_falcon_512, EVP_PKEY_FALCON512)
DEFINE_OQS_PKEY_METHODS(rsa3072_falcon512, OQS_SIG_alg_falcon_512, EVP_PKEY_RSA3072_FALCON512)
DEFINE_OQS_PKEY_METHODS(falconpadded1024, OQS_SIG_alg_falcon_padded_1024, EVP_PKEY_FALCONPADDED1024)
DEFINE_OQS_PKEY_METHODS(falconpadded512, OQS_SIG_alg_falcon_padded_512, EVP_PKEY_FALCONPADDED512)
DEFINE_OQS_PKEY_METHODS(mayo1, OQS_SIG_alg_mayo_1, EVP_PKEY_MAYO1)
DEFINE_OQS_PKEY_METHODS(mayo2, OQS_SIG_alg_mayo_2, EVP_PKEY_MAYO2)
DEFINE_OQS_PKEY_METHODS(mayo3, OQS_SIG_alg_mayo_3, EVP_PKEY_MAYO3)
DEFINE_OQS_PKEY_METHODS(mayo5, OQS_SIG_alg_mayo_5, EVP_PKEY_MAYO5)
DEFINE_OQS_PKEY_METHODS(p256_mayo2, OQS_SIG_alg_mayo_2, EVP_PKEY_P256_MAYO2)
DEFINE_OQS_PKEY_METHODS(p384_mayo3, OQS_SIG_alg_mayo_3, EVP_PKEY_P384_MAYO3)
DEFINE_OQS_PKEY_METHODS(p521_mayo5, OQS_SIG_alg_mayo_5, EVP_PKEY_P521_MAYO5)
DEFINE_OQS_PKEY_METHODS(snova2454, OQS_SIG_alg_snova_SNOVA_24_5_4, EVP_PKEY_SNOVA2454)
DEFINE_OQS_PKEY_METHODS(snova2454esk, OQS_SIG_alg_snova_SNOVA_24_5_4_esk, EVP_PKEY_SNOVA2454ESK)
DEFINE_OQS_PKEY_METHODS(snova37172, OQS_SIG_alg_snova_SNOVA_37_17_2, EVP_PKEY_SNOVA37172)
DEFINE_OQS_PKEY_METHODS(snova2455, OQS_SIG_alg_snova_SNOVA_24_5_5, EVP_PKEY_SNOVA2455)
DEFINE_OQS_PKEY_METHODS(snova2965, OQS_SIG_alg_snova_SNOVA_29_6_5, EVP_PKEY_SNOVA2965)
DEFINE_OQS_PKEY_METHODS(slhdsasha2128s, OQS_SIG_alg_slh_dsa_pure_sha2_128s, EVP_PKEY_SLHDSASHA2128S)
DEFINE_OQS_PKEY_METHODS(slhdsasha2128f, OQS_SIG_alg_slh_dsa_pure_sha2_128f, EVP_PKEY_SLHDSASHA2128F)
DEFINE_OQS_PKEY_METHODS(slhdsasha2192s, OQS_SIG_alg_slh_dsa_pure_sha2_192s, EVP_PKEY_SLHDSASHA2192S)
DEFINE_OQS_PKEY_METHODS(slhdsasha2192f, OQS_SIG_alg_slh_dsa_pure_sha2_192f, EVP_PKEY_SLHDSASHA2192F)
DEFINE_OQS_PKEY_METHODS(slhdsasha2256s, OQS_SIG_alg_slh_dsa_pure_sha2_256s, EVP_PKEY_SLHDSASHA2256S)
DEFINE_OQS_PKEY_METHODS(slhdsasha2256f, OQS_SIG_alg_slh_dsa_pure_sha2_256f, EVP_PKEY_SLHDSASHA2256F)
DEFINE_OQS_PKEY_METHODS(slhdsashake128s, OQS_SIG_alg_slh_dsa_pure_shake_128s, EVP_PKEY_SLHDSASHAKE128S)
DEFINE_OQS_PKEY_METHODS(slhdsashake128f, OQS_SIG_alg_slh_dsa_pure_shake_128f, EVP_PKEY_SLHDSASHAKE128F)
DEFINE_OQS_PKEY_METHODS(slhdsashake192s, OQS_SIG_alg_slh_dsa_pure_shake_192s, EVP_PKEY_SLHDSASHAKE192S)
DEFINE_OQS_PKEY_METHODS(slhdsashake192f, OQS_SIG_alg_slh_dsa_pure_shake_192f, EVP_PKEY_SLHDSASHAKE192F)
DEFINE_OQS_PKEY_METHODS(slhdsashake256s, OQS_SIG_alg_slh_dsa_pure_shake_256s, EVP_PKEY_SLHDSASHAKE256S)
DEFINE_OQS_PKEY_METHODS(slhdsashake256f, OQS_SIG_alg_slh_dsa_pure_shake_256f, EVP_PKEY_SLHDSASHAKE256F)
///// OQS_TEMPLATE_FRAGMENT_DEF_PKEY_METHODS_END

BSSL_NAMESPACE_END

int oqs_verify_sig(EVP_PKEY *bssl_oqs_pkey, const uint8_t *sig,
                   size_t siglen, const uint8_t *tbs, size_t tbslen) {
  return bssl::oqs_verify_sig_impl(bssl::FromOpaque(bssl_oqs_pkey), sig,
                                   siglen, tbs, tbslen);
}
