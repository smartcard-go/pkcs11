#include "client_bridge.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
static void *os_dlopen(const char *path, char *errbuf, size_t errlen) {
    HMODULE h = LoadLibraryA(path);
    if (!h && errbuf && errlen > 0) {
        snprintf(errbuf, errlen, "LoadLibraryA failed (error %lu)", (unsigned long)GetLastError());
    }
    return (void *)h;
}
static void *os_dlsym(void *dl, const char *sym) {
    return (void *)GetProcAddress((HMODULE)dl, sym);
}
static void os_dlclose(void *dl) {
    if (dl) FreeLibrary((HMODULE)dl);
}
#else
#include <dlfcn.h>
static void *os_dlopen(const char *path, char *errbuf, size_t errlen) {
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h && errbuf && errlen > 0) {
        const char *e = dlerror();
        snprintf(errbuf, errlen, "%s", e ? e : "dlopen failed");
    }
    return h;
}
static void *os_dlsym(void *dl, const char *sym) {
    return dlsym(dl, sym);
}
static void os_dlclose(void *dl) {
    if (dl) dlclose(dl);
}
#endif

int p11_open(const char *path, p11_client_ctx **out, CK_RV *init_rv, char *errbuf, size_t errlen) {
    *out = NULL;
    if (init_rv) *init_rv = CKR_OK;

    void *dl = os_dlopen(path, errbuf, errlen);
    if (!dl) {
        return -1;
    }

    p11_client_ctx *ctx = (p11_client_ctx *)calloc(1, sizeof(p11_client_ctx));
    if (!ctx) {
        os_dlclose(dl);
        if (errbuf && errlen > 0) snprintf(errbuf, errlen, "out of memory");
        return -1;
    }
    ctx->dl = dl;

    /* Prefer PKCS#11 v3.2 via C_GetInterface, falling back to C_GetFunctionList (v2.40). */
    CK_C_GetInterface get_if = (CK_C_GetInterface)os_dlsym(dl, "C_GetInterface");
    if (get_if) {
        CK_VERSION v32 = {3, 2};
        CK_INTERFACE_PTR iface = NULL_PTR;
        if (get_if((CK_UTF8CHAR_PTR)"PKCS 11", &v32, &iface, 0) == CKR_OK && iface && iface->pFunctionList) {
            ctx->v32 = (CK_FUNCTION_LIST_3_2_PTR)iface->pFunctionList;
            ctx->v2  = (CK_FUNCTION_LIST_PTR)iface->pFunctionList;
            ctx->has_v32 = 1;
        }
    }

    if (!ctx->v2) {
        CK_C_GetFunctionList get_fl = (CK_C_GetFunctionList)os_dlsym(dl, "C_GetFunctionList");
        if (!get_fl) {
            free(ctx);
            os_dlclose(dl);
            if (errbuf && errlen > 0) snprintf(errbuf, errlen, "symbol C_GetFunctionList not found");
            return -1;
        }
        CK_RV rv = get_fl(&ctx->v2);
        if (rv != CKR_OK || !ctx->v2) {
            free(ctx);
            os_dlclose(dl);
            if (init_rv) *init_rv = rv ? rv : CKR_GENERAL_ERROR;
            return -2;
        }
    }

    CK_RV rv = ctx->v2->C_Initialize(NULL_PTR);
    if (rv == CKR_OK) {
        ctx->initialized_by_us = 1;
    } else if (rv != CKR_CRYPTOKI_ALREADY_INITIALIZED) {
        free(ctx);
        os_dlclose(dl);
        if (init_rv) *init_rv = rv;
        return -2;
    }

    *out = ctx;
    return 0;
}

CK_RV p11_close(p11_client_ctx *ctx) {
    if (!ctx) return CKR_OK;
    CK_RV rv = CKR_OK;
    if (ctx->initialized_by_us && ctx->v2 && ctx->v2->C_Finalize) {
        rv = ctx->v2->C_Finalize(NULL_PTR);
    }
    os_dlclose(ctx->dl);
    free(ctx);
    return rv;
}

CK_RV p11_get_info(p11_client_ctx *ctx, CK_INFO *info) {
    return ctx->v2->C_GetInfo(info);
}

CK_RV p11_get_slot_list(p11_client_ctx *ctx, CK_BBOOL token_present, CK_SLOT_ID *slots, CK_ULONG *count) {
    return ctx->v2->C_GetSlotList(token_present, slots, count);
}

CK_RV p11_get_slot_info(p11_client_ctx *ctx, CK_SLOT_ID slot_id, CK_SLOT_INFO *info) {
    return ctx->v2->C_GetSlotInfo(slot_id, info);
}

CK_RV p11_get_token_info(p11_client_ctx *ctx, CK_SLOT_ID slot_id, CK_TOKEN_INFO *info) {
    return ctx->v2->C_GetTokenInfo(slot_id, info);
}

CK_RV p11_get_mechanism_list(p11_client_ctx *ctx, CK_SLOT_ID slot_id, CK_MECHANISM_TYPE *mechs, CK_ULONG *count) {
    return ctx->v2->C_GetMechanismList(slot_id, mechs, count);
}

CK_RV p11_get_mechanism_info(p11_client_ctx *ctx, CK_SLOT_ID slot_id, CK_MECHANISM_TYPE mech, CK_MECHANISM_INFO *info) {
    return ctx->v2->C_GetMechanismInfo(slot_id, mech, info);
}

CK_RV p11_open_session(p11_client_ctx *ctx, CK_SLOT_ID slot_id, CK_FLAGS flags, CK_SESSION_HANDLE *sess) {
    return ctx->v2->C_OpenSession(slot_id, flags, NULL_PTR, NULL_PTR, sess);
}

CK_RV p11_close_session(p11_client_ctx *ctx, CK_SESSION_HANDLE sess) {
    return ctx->v2->C_CloseSession(sess);
}

CK_RV p11_get_session_info(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_SESSION_INFO *info) {
    return ctx->v2->C_GetSessionInfo(sess, info);
}

CK_RV p11_login(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_USER_TYPE user, CK_UTF8CHAR_PTR pin, CK_ULONG pin_len) {
    return ctx->v2->C_Login(sess, user, pin, pin_len);
}

CK_RV p11_logout(p11_client_ctx *ctx, CK_SESSION_HANDLE sess) {
    return ctx->v2->C_Logout(sess);
}

CK_RV p11_set_pin(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_UTF8CHAR_PTR old_pin, CK_ULONG old_len, CK_UTF8CHAR_PTR new_pin, CK_ULONG new_len) {
    return ctx->v2->C_SetPIN(sess, old_pin, old_len, new_pin, new_len);
}

CK_RV p11_find_objects_init(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_ATTRIBUTE_PTR tmpl, CK_ULONG count) {
    return ctx->v2->C_FindObjectsInit(sess, tmpl, count);
}

CK_RV p11_find_objects(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_OBJECT_HANDLE_PTR objs, CK_ULONG max_count, CK_ULONG_PTR found) {
    return ctx->v2->C_FindObjects(sess, objs, max_count, found);
}

CK_RV p11_find_objects_final(p11_client_ctx *ctx, CK_SESSION_HANDLE sess) {
    return ctx->v2->C_FindObjectsFinal(sess);
}

CK_RV p11_get_attribute_value(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_OBJECT_HANDLE obj, CK_ATTRIBUTE_PTR tmpl, CK_ULONG count) {
    return ctx->v2->C_GetAttributeValue(sess, obj, tmpl, count);
}

CK_RV p11_set_attribute_value(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_OBJECT_HANDLE obj, CK_ATTRIBUTE_PTR tmpl, CK_ULONG count) {
    return ctx->v2->C_SetAttributeValue(sess, obj, tmpl, count);
}

CK_RV p11_create_object(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_ATTRIBUTE_PTR tmpl, CK_ULONG count, CK_OBJECT_HANDLE_PTR obj) {
    return ctx->v2->C_CreateObject(sess, tmpl, count, obj);
}

CK_RV p11_destroy_object(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_OBJECT_HANDLE obj) {
    return ctx->v2->C_DestroyObject(sess, obj);
}

CK_RV p11_generate_key_pair(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_MECHANISM_PTR mech,
                            CK_ATTRIBUTE_PTR pub_tmpl, CK_ULONG pub_count,
                            CK_ATTRIBUTE_PTR priv_tmpl, CK_ULONG priv_count,
                            CK_OBJECT_HANDLE_PTR pub_key, CK_OBJECT_HANDLE_PTR priv_key) {
    return ctx->v2->C_GenerateKeyPair(sess, mech, pub_tmpl, pub_count, priv_tmpl, priv_count, pub_key, priv_key);
}

CK_RV p11_sign_init(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE key) {
    return ctx->v2->C_SignInit(sess, mech, key);
}

CK_RV p11_sign(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_BYTE_PTR data, CK_ULONG data_len, CK_BYTE_PTR sig, CK_ULONG_PTR sig_len) {
    return ctx->v2->C_Sign(sess, data, data_len, sig, sig_len);
}

CK_RV p11_verify_init(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE key) {
    return ctx->v2->C_VerifyInit(sess, mech, key);
}

CK_RV p11_verify(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_BYTE_PTR data, CK_ULONG data_len, CK_BYTE_PTR sig, CK_ULONG sig_len) {
    return ctx->v2->C_Verify(sess, data, data_len, sig, sig_len);
}

CK_RV p11_encrypt_init(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE key) {
    return ctx->v2->C_EncryptInit(sess, mech, key);
}

CK_RV p11_encrypt(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_BYTE_PTR data, CK_ULONG data_len, CK_BYTE_PTR out, CK_ULONG_PTR out_len) {
    return ctx->v2->C_Encrypt(sess, data, data_len, out, out_len);
}

CK_RV p11_decrypt_init(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE key) {
    return ctx->v2->C_DecryptInit(sess, mech, key);
}

CK_RV p11_decrypt(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_BYTE_PTR data, CK_ULONG data_len, CK_BYTE_PTR out, CK_ULONG_PTR out_len) {
    return ctx->v2->C_Decrypt(sess, data, data_len, out, out_len);
}

CK_RV p11_derive_key(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE base_key,
                     CK_ATTRIBUTE_PTR tmpl, CK_ULONG count, CK_OBJECT_HANDLE_PTR derived) {
    return ctx->v2->C_DeriveKey(sess, mech, base_key, tmpl, count, derived);
}

CK_RV p11_encapsulate_key(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE pub_key,
                          CK_ATTRIBUTE_PTR tmpl, CK_ULONG count,
                          CK_BYTE_PTR ciphertext, CK_ULONG_PTR ct_len, CK_OBJECT_HANDLE_PTR secret_key) {
    if (!ctx->has_v32 || !ctx->v32 || !ctx->v32->C_EncapsulateKey) {
        return CKR_FUNCTION_NOT_SUPPORTED;
    }
    return ctx->v32->C_EncapsulateKey(sess, mech, pub_key, tmpl, count, ciphertext, ct_len, secret_key);
}

CK_RV p11_decapsulate_key(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE priv_key,
                          CK_ATTRIBUTE_PTR tmpl, CK_ULONG count,
                          CK_BYTE_PTR ciphertext, CK_ULONG ct_len, CK_OBJECT_HANDLE_PTR secret_key) {
    if (!ctx->has_v32 || !ctx->v32 || !ctx->v32->C_DecapsulateKey) {
        return CKR_FUNCTION_NOT_SUPPORTED;
    }
    return ctx->v32->C_DecapsulateKey(sess, mech, priv_key, tmpl, count, ciphertext, ct_len, secret_key);
}

CK_RV p11_generate_random(p11_client_ctx *ctx, CK_SESSION_HANDLE sess, CK_BYTE_PTR buf, CK_ULONG len) {
    return ctx->v2->C_GenerateRandom(sess, buf, len);
}

CK_ATTRIBUTE_PTR p11_attrs_alloc(size_t count) {
    if (count == 0) return NULL_PTR;
    return (CK_ATTRIBUTE_PTR)calloc(count, sizeof(CK_ATTRIBUTE));
}

void p11_attr_set(CK_ATTRIBUTE_PTR attrs, size_t idx, CK_ATTRIBUTE_TYPE typ, const void *val, size_t val_len) {
    attrs[idx].type = typ;
    attrs[idx].ulValueLen = (CK_ULONG)val_len;
    if (val && val_len > 0) {
        void *cp = malloc(val_len);
        if (cp) memcpy(cp, val, val_len);
        attrs[idx].pValue = cp;
    } else {
        attrs[idx].pValue = NULL_PTR;
    }
}

void p11_attr_set_query(CK_ATTRIBUTE_PTR attrs, size_t idx, CK_ATTRIBUTE_TYPE typ) {
    attrs[idx].type = typ;
    attrs[idx].pValue = NULL_PTR;
    attrs[idx].ulValueLen = 0;
}

int p11_attr_alloc_buf(CK_ATTRIBUTE_PTR attrs, size_t idx) {
    CK_ULONG n = attrs[idx].ulValueLen;
    if (n == CK_UNAVAILABLE_INFORMATION || n == 0) {
        attrs[idx].pValue = NULL_PTR;
        return 0;
    }
    void *buf = calloc(1, (size_t)n);
    if (!buf) return -1;
    attrs[idx].pValue = buf;
    return 0;
}

CK_ULONG p11_attr_len(CK_ATTRIBUTE_PTR attrs, size_t idx) {
    return attrs[idx].ulValueLen;
}

void *p11_attr_ptr(CK_ATTRIBUTE_PTR attrs, size_t idx) {
    return attrs[idx].pValue;
}

void p11_attrs_free(CK_ATTRIBUTE_PTR attrs, size_t count) {
    if (!attrs) return;
    for (size_t i = 0; i < count; i++) {
        if (attrs[i].pValue) {
            if (attrs[i].ulValueLen > 0 && attrs[i].ulValueLen != CK_UNAVAILABLE_INFORMATION) {
                memset(attrs[i].pValue, 0, (size_t)attrs[i].ulValueLen);
            }
            free(attrs[i].pValue);
        }
    }
    free(attrs);
}

void p11_mech_init_empty(CK_MECHANISM *m, CK_MECHANISM_TYPE typ) {
    m->mechanism = typ;
    m->pParameter = NULL_PTR;
    m->ulParameterLen = 0;
}

int p11_mech_init_raw(CK_MECHANISM *m, CK_MECHANISM_TYPE typ, const void *param, size_t param_len) {
    m->mechanism = typ;
    if (!param || param_len == 0) {
        m->pParameter = NULL_PTR;
        m->ulParameterLen = 0;
        return 0;
    }
    void *cp = malloc(param_len);
    if (!cp) return -1;
    memcpy(cp, param, param_len);
    m->pParameter = cp;
    m->ulParameterLen = (CK_ULONG)param_len;
    return 0;
}

int p11_mech_init_pss(CK_MECHANISM *m, CK_MECHANISM_TYPE typ, CK_MECHANISM_TYPE hash_alg, CK_RSA_PKCS_MGF_TYPE mgf, CK_ULONG salt_len) {
    CK_RSA_PKCS_PSS_PARAMS *p = (CK_RSA_PKCS_PSS_PARAMS *)calloc(1, sizeof(*p));
    if (!p) return -1;
    p->hashAlg = hash_alg;
    p->mgf = mgf;
    p->sLen = salt_len;
    m->mechanism = typ;
    m->pParameter = p;
    m->ulParameterLen = sizeof(*p);
    return 0;
}

int p11_mech_init_oaep(CK_MECHANISM *m, CK_MECHANISM_TYPE typ, CK_MECHANISM_TYPE hash_alg, CK_RSA_PKCS_MGF_TYPE mgf, CK_RSA_PKCS_OAEP_SOURCE_TYPE src, const void *label, size_t label_len) {
    CK_RSA_PKCS_OAEP_PARAMS *p = (CK_RSA_PKCS_OAEP_PARAMS *)calloc(1, sizeof(*p));
    if (!p) return -1;
    p->hashAlg = hash_alg;
    p->mgf = mgf;
    p->source = src;
    if (label && label_len > 0) {
        void *cp = malloc(label_len);
        if (!cp) {
            free(p);
            return -1;
        }
        memcpy(cp, label, label_len);
        p->pSourceData = cp;
        p->ulSourceDataLen = (CK_ULONG)label_len;
    }
    m->mechanism = typ;
    m->pParameter = p;
    m->ulParameterLen = sizeof(*p);
    return 0;
}

int p11_mech_init_ecdh(CK_MECHANISM *m, CK_MECHANISM_TYPE typ, CK_EC_KDF_TYPE kdf, const void *shared, size_t shared_len, const void *pub, size_t pub_len) {
    CK_ECDH1_DERIVE_PARAMS *p = (CK_ECDH1_DERIVE_PARAMS *)calloc(1, sizeof(*p));
    if (!p) return -1;
    p->kdf = kdf;
    if (shared && shared_len > 0) {
        void *cp = malloc(shared_len);
        if (!cp) { free(p); return -1; }
        memcpy(cp, shared, shared_len);
        p->pSharedData = (CK_BYTE_PTR)cp;
        p->ulSharedDataLen = (CK_ULONG)shared_len;
    }
    if (pub && pub_len > 0) {
        void *cp = malloc(pub_len);
        if (!cp) {
            free(p->pSharedData);
            free(p);
            return -1;
        }
        memcpy(cp, pub, pub_len);
        p->pPublicData = (CK_BYTE_PTR)cp;
        p->ulPublicDataLen = (CK_ULONG)pub_len;
    }
    m->mechanism = typ;
    m->pParameter = p;
    m->ulParameterLen = sizeof(*p);
    return 0;
}

int p11_mech_init_sign_ctx(CK_MECHANISM *m, CK_MECHANISM_TYPE typ, CK_HEDGE_TYPE hedge, const void *ctx_data, size_t ctx_len) {
    CK_SIGN_ADDITIONAL_CONTEXT *p = (CK_SIGN_ADDITIONAL_CONTEXT *)calloc(1, sizeof(*p));
    if (!p) return -1;
    p->hedgeVariant = hedge;
    if (ctx_data && ctx_len > 0) {
        void *cp = malloc(ctx_len);
        if (!cp) { free(p); return -1; }
        memcpy(cp, ctx_data, ctx_len);
        p->pContext = (CK_BYTE_PTR)cp;
        p->ulContextLen = (CK_ULONG)ctx_len;
    }
    m->mechanism = typ;
    m->pParameter = p;
    m->ulParameterLen = sizeof(*p);
    return 0;
}

void p11_mech_free(CK_MECHANISM *m, int kind) {
    if (!m || !m->pParameter) return;
    switch (kind) {
    case P11_MECH_KIND_OAEP: {
        CK_RSA_PKCS_OAEP_PARAMS *p = (CK_RSA_PKCS_OAEP_PARAMS *)m->pParameter;
        free(p->pSourceData);
        free(p);
        break;
    }
    case P11_MECH_KIND_ECDH: {
        CK_ECDH1_DERIVE_PARAMS *p = (CK_ECDH1_DERIVE_PARAMS *)m->pParameter;
        free(p->pSharedData);
        free(p->pPublicData);
        free(p);
        break;
    }
    case P11_MECH_KIND_SIGN_CTX: {
        CK_SIGN_ADDITIONAL_CONTEXT *p = (CK_SIGN_ADDITIONAL_CONTEXT *)m->pParameter;
        free(p->pContext);
        free(p);
        break;
    }
    default:
        free(m->pParameter);
        break;
    }
    m->pParameter = NULL_PTR;
    m->ulParameterLen = 0;
}
