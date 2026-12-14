#ifndef SMARTCARD_GO_PKCS11_CLIENT_BRIDGE_H
#define SMARTCARD_GO_PKCS11_CLIENT_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#define CK_PTR *
#ifdef _WIN32
#define CK_DECLARE_FUNCTION(returnType, name) __declspec(dllimport) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (* name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (* name)
#pragma pack(push, cryptoki, 1)
#else
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (* name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (* name)
#endif

#ifndef NULL_PTR
#define NULL_PTR 0
#endif

#include "pkcs11.h"

#ifdef _WIN32
#pragma pack(pop, cryptoki)
#endif

typedef struct p11_client_ctx {
    void                    *dl;
    CK_FUNCTION_LIST_PTR     v2;
    CK_FUNCTION_LIST_3_2_PTR v32;
    int                      has_v32;
    int                      initialized_by_us;
} p11_client_ctx;

int p11_open(const char *path, p11_client_ctx **out, CK_RV *init_rv, char *errbuf, size_t errlen);
CK_RV p11_close(p11_client_ctx *ctx);

CK_RV p11_get_info(p11_client_ctx *ctx, CK_INFO *info);
CK_RV p11_get_slot_list(p11_client_ctx *ctx, CK_BBOOL token_present, CK_SLOT_ID *slots, CK_ULONG *count);
CK_RV p11_get_slot_info(p11_client_ctx *ctx, CK_SLOT_ID slot_id, CK_SLOT_INFO *info);
CK_RV p11_get_token_info(p11_client_ctx *ctx, CK_SLOT_ID slot_id, CK_TOKEN_INFO *info);
CK_RV p11_get_mechanism_list(p11_client_ctx *ctx, CK_SLOT_ID slot_id, CK_MECHANISM_TYPE *mechs, CK_ULONG *count);
CK_RV p11_get_mechanism_info(p11_client_ctx *ctx, CK_SLOT_ID slot_id, CK_MECHANISM_TYPE mech, CK_MECHANISM_INFO *info);

CK_RV p11_open_session(p11_client_ctx *ctx, CK_SLOT_ID slot_id, CK_FLAGS flags, CK_SESSION_HANDLE *sess);
CK_RV p11_close_session(p11_client_ctx *ctx, CK_SESSION_HANDLE sess);
CK_RV p11_get_session_info(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_SESSION_INFO *info);

CK_RV p11_login(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_USER_TYPE user, CK_UTF8CHAR_PTR pin, CK_ULONG pin_len);
CK_RV p11_logout(p11_client_ctx *ctx, CK_SESSION_HANDLE sess);
CK_RV p11_set_pin(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_UTF8CHAR_PTR old_pin, CK_ULONG old_len, CK_UTF8CHAR_PTR new_pin, CK_ULONG new_len);

CK_RV p11_find_objects_init(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_ATTRIBUTE_PTR tmpl, CK_ULONG count);
CK_RV p11_find_objects(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_OBJECT_HANDLE_PTR objs, CK_ULONG max_count, CK_ULONG_PTR found);
CK_RV p11_find_objects_final(p11_client_ctx *ctx, CK_SESSION_HANDLE sess);

CK_RV p11_get_attribute_value(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_OBJECT_HANDLE obj, CK_ATTRIBUTE_PTR tmpl, CK_ULONG count);
CK_RV p11_set_attribute_value(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_OBJECT_HANDLE obj, CK_ATTRIBUTE_PTR tmpl, CK_ULONG count);
CK_RV p11_create_object(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_ATTRIBUTE_PTR tmpl, CK_ULONG count, CK_OBJECT_HANDLE_PTR obj);
CK_RV p11_destroy_object(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_OBJECT_HANDLE obj);
CK_RV p11_generate_key_pair(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_MECHANISM_PTR mech,
                            CK_ATTRIBUTE_PTR pub_tmpl, CK_ULONG pub_count,
                            CK_ATTRIBUTE_PTR priv_tmpl, CK_ULONG priv_count,
                            CK_OBJECT_HANDLE_PTR pub_key, CK_OBJECT_HANDLE_PTR priv_key);

CK_RV p11_sign_init(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE key);
CK_RV p11_sign(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_BYTE_PTR data, CK_ULONG data_len, CK_BYTE_PTR sig, CK_ULONG_PTR sig_len);
CK_RV p11_verify_init(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE key);
CK_RV p11_verify(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_BYTE_PTR data, CK_ULONG data_len, CK_BYTE_PTR sig, CK_ULONG sig_len);

CK_RV p11_encrypt_init(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE key);
CK_RV p11_encrypt(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_BYTE_PTR data, CK_ULONG data_len, CK_BYTE_PTR out, CK_ULONG_PTR out_len);
CK_RV p11_decrypt_init(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE key);
CK_RV p11_decrypt(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_BYTE_PTR data, CK_ULONG data_len, CK_BYTE_PTR out, CK_ULONG_PTR out_len);

CK_RV p11_derive_key(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE base_key,
                     CK_ATTRIBUTE_PTR tmpl, CK_ULONG count, CK_OBJECT_HANDLE_PTR derived);

CK_RV p11_encapsulate_key(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE pub_key,
                          CK_ATTRIBUTE_PTR tmpl, CK_ULONG count,
                          CK_BYTE_PTR ciphertext, CK_ULONG_PTR ct_len, CK_OBJECT_HANDLE_PTR secret_key);
CK_RV p11_decapsulate_key(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE priv_key,
                          CK_ATTRIBUTE_PTR tmpl, CK_ULONG count,
                          CK_BYTE_PTR ciphertext, CK_ULONG ct_len, CK_OBJECT_HANDLE_PTR secret_key);

CK_RV p11_generate_random(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_BYTE_PTR buf, CK_ULONG len);

/* Attribute array helpers allocated in C memory to satisfy cgo pointer rules. */
CK_ATTRIBUTE_PTR p11_attrs_alloc(size_t count);
void p11_attr_set(CK_ATTRIBUTE_PTR attrs, size_t idx, CK_ATTRIBUTE_TYPE typ, const void *val, size_t val_len);
void p11_attr_set_query(CK_ATTRIBUTE_PTR attrs, size_t idx, CK_ATTRIBUTE_TYPE typ);
int p11_attr_alloc_buf(CK_ATTRIBUTE_PTR attrs, size_t idx);
CK_ULONG p11_attr_len(CK_ATTRIBUTE_PTR attrs, size_t idx);
void *p11_attr_ptr(CK_ATTRIBUTE_PTR attrs, size_t idx);
void p11_attrs_free(CK_ATTRIBUTE_PTR attrs, size_t count);

/* Mechanism parameter helpers allocated in C memory to satisfy cgo pointer rules. */
void p11_mech_init_empty(CK_MECHANISM *m, CK_MECHANISM_TYPE typ);
int p11_mech_init_raw(CK_MECHANISM *m, CK_MECHANISM_TYPE typ, const void *param, size_t param_len);
int p11_mech_init_pss(CK_MECHANISM *m, CK_MECHANISM_TYPE typ, CK_MECHANISM_TYPE hash_alg, CK_RSA_PKCS_MGF_TYPE mgf, CK_ULONG salt_len);
int p11_mech_init_oaep(CK_MECHANISM *m, CK_MECHANISM_TYPE typ, CK_MECHANISM_TYPE hash_alg, CK_RSA_PKCS_MGF_TYPE mgf, CK_RSA_PKCS_OAEP_SOURCE_TYPE src, const void *label, size_t label_len);
int p11_mech_init_ecdh(CK_MECHANISM *m, CK_MECHANISM_TYPE typ, CK_EC_KDF_TYPE kdf, const void *shared, size_t shared_len, const void *pub, size_t pub_len);
int p11_mech_init_sign_ctx(CK_MECHANISM *m, CK_MECHANISM_TYPE typ, CK_HEDGE_TYPE hedge, const void *ctx_data, size_t ctx_len);
void p11_mech_free(CK_MECHANISM *m, int kind);

#define P11_MECH_KIND_EMPTY    0
#define P11_MECH_KIND_RAW      1
#define P11_MECH_KIND_PSS      2
#define P11_MECH_KIND_OAEP     3
#define P11_MECH_KIND_ECDH     4
#define P11_MECH_KIND_SIGN_CTX 5

#endif /* SMARTCARD_GO_PKCS11_CLIENT_BRIDGE_H */
