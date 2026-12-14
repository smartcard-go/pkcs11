//go:build cgo && unix

package cabi_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

const cHarness = `
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (* name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (* name)
#ifndef NULL_PTR
#define NULL_PTR 0
#endif

#include "pkcs11.h"

#define CHECK(expr) do { \
    CK_RV _rv = (expr); \
    if (_rv != CKR_OK) { \
        fprintf(stderr, "FAIL %s:%d: %s returned 0x%08lx\n", __FILE__, __LINE__, #expr, (unsigned long)_rv); \
        return 1; \
    } \
} while (0)

#define CHECK_EQ(a, b) do { \
    if ((a) != (b)) { \
        fprintf(stderr, "FAIL %s:%d: %s (%lu) != %s (%lu)\n", __FILE__, __LINE__, #a, (unsigned long)(a), #b, (unsigned long)(b)); \
        return 1; \
    } \
} while (0)

static int find_one(CK_FUNCTION_LIST_3_2_PTR f, CK_SESSION_HANDLE sess, CK_OBJECT_CLASS cls, const char *label, CK_OBJECT_HANDLE *out) {
    CK_ATTRIBUTE tmpl[2];
    tmpl[0].type = CKA_CLASS;
    tmpl[0].pValue = &cls;
    tmpl[0].ulValueLen = sizeof(cls);
    tmpl[1].type = CKA_LABEL;
    tmpl[1].pValue = (void *)label;
    tmpl[1].ulValueLen = (CK_ULONG)strlen(label);

    CHECK(f->C_FindObjectsInit(sess, tmpl, 2));
    CK_ULONG count = 0;
    CHECK(f->C_FindObjects(sess, out, 1, &count));
    CHECK(f->C_FindObjectsFinal(sess));
    CHECK_EQ(count, 1);
    return 0;
}

static int verify_persisted(CK_FUNCTION_LIST_3_2_PTR f) {
    CK_C_INITIALIZE_ARGS initArgs;
    memset(&initArgs, 0, sizeof(initArgs));
    initArgs.flags = CKF_OS_LOCKING_OK;
    CHECK(f->C_Initialize(&initArgs));

    CK_ULONG slotCount = 0;
    CHECK(f->C_GetSlotList(CK_TRUE, NULL_PTR, &slotCount));
    CHECK_EQ(slotCount, 1);
    CK_SLOT_ID slotID = 99;
    CHECK(f->C_GetSlotList(CK_TRUE, &slotID, &slotCount));
    CHECK_EQ(slotID, 0);

    CK_SESSION_HANDLE sess = 0;
    CHECK(f->C_OpenSession(slotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &sess));
    const char *pin = "123456";
    CHECK(f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR)pin, (CK_ULONG)strlen(pin)));

    CK_OBJECT_HANDLE genPub = 0, genPriv = 0;
    if (find_one(f, sess, CKO_PUBLIC_KEY, "c-generated-ec", &genPub)) return 1;
    if (find_one(f, sess, CKO_PRIVATE_KEY, "c-generated-ec", &genPriv)) return 1;

    const CK_BYTE msg[] = "cross-process persisted key check";
    CK_ULONG msgLen = (CK_ULONG)(sizeof(msg) - 1);
    CK_MECHANISM ecMech = { CKM_ECDSA_SHA256, NULL_PTR, 0 };
    CK_BYTE ecSig[64];
    CK_ULONG ecSigLen = sizeof(ecSig);
    CHECK(f->C_SignInit(sess, &ecMech, genPriv));
    CHECK(f->C_Sign(sess, (CK_BYTE_PTR)msg, msgLen, ecSig, &ecSigLen));
    CHECK(f->C_VerifyInit(sess, &ecMech, genPub));
    CHECK(f->C_Verify(sess, (CK_BYTE_PTR)msg, msgLen, ecSig, ecSigLen));

    CHECK(f->C_Logout(sess));
    CHECK(f->C_CloseSession(sess));
    CHECK(f->C_Finalize(NULL_PTR));
    printf("PKCS#11 v3.2 cross-process persistence E2E OK\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2 || argc > 3) {
        fprintf(stderr, "usage: %s <lib.so> [--verify-persisted]\n", argv[0]);
        return 2;
    }
    void *dl = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!dl) {
        fprintf(stderr, "dlopen(%s): %s\n", argv[1], dlerror());
        return 1;
    }

    if (argc == 3 && strcmp(argv[2], "--verify-persisted") == 0) {
        CK_C_GetInterface get_if = (CK_C_GetInterface)dlsym(dl, "C_GetInterface");
        if (!get_if) { fprintf(stderr, "missing C_GetInterface\n"); return 1; }
        CK_INTERFACE_PTR iface = NULL_PTR;
        CHECK(get_if(NULL_PTR, NULL_PTR, &iface, 0));
        return verify_persisted((CK_FUNCTION_LIST_3_2_PTR)iface->pFunctionList);
    }

    /* ---- 1. Test PKCS#11 v2.40 C_GetFunctionList ---- */
    CK_C_GetFunctionList get_fl = (CK_C_GetFunctionList)dlsym(dl, "C_GetFunctionList");
    if (!get_fl) { fprintf(stderr, "missing C_GetFunctionList\n"); return 1; }
    CK_FUNCTION_LIST_PTR fl240 = NULL_PTR;
    CHECK(get_fl(&fl240));
    CHECK_EQ(fl240->version.major, 2);
    CHECK_EQ(fl240->version.minor, 40);

    CHECK(fl240->C_Initialize(NULL_PTR));
    CK_INFO info;
    memset(&info, 0, sizeof(info));
    CHECK(fl240->C_GetInfo(&info));
    CHECK_EQ(info.cryptokiVersion.major, 3);
    CHECK_EQ(info.cryptokiVersion.minor, 2);
    if (memcmp(info.manufacturerID, "smartcard-go                    ", 32) != 0) {
        fprintf(stderr, "unexpected space-padded manufacturerID: '%.32s'\n", info.manufacturerID);
        return 1;
    }
    CHECK(fl240->C_Finalize(NULL_PTR));

    /* ---- 2. Test PKCS#11 v3.2 C_GetInterfaceList & C_GetInterface ---- */
    CK_C_GetInterfaceList get_il = (CK_C_GetInterfaceList)dlsym(dl, "C_GetInterfaceList");
    CK_C_GetInterface get_if = (CK_C_GetInterface)dlsym(dl, "C_GetInterface");
    if (!get_il || !get_if) { fprintf(stderr, "missing v3.x interface functions\n"); return 1; }

    CK_ULONG ifCount = 0;
    CHECK(get_il(NULL_PTR, &ifCount));
    CHECK_EQ(ifCount, 3);

    CK_INTERFACE ifaces[3];
    CHECK(get_il(ifaces, &ifCount));
    CHECK_EQ(ifCount, 3);

    CK_INTERFACE_PTR iface = NULL_PTR;
    CHECK(get_if(NULL_PTR, NULL_PTR, &iface, 0));
    CK_FUNCTION_LIST_3_2_PTR f = (CK_FUNCTION_LIST_3_2_PTR)iface->pFunctionList;
    CHECK_EQ(f->version.major, 3);
    CHECK_EQ(f->version.minor, 2);

    /* Unknown interface must fail cleanly. */
    CK_INTERFACE_PTR badIface = NULL_PTR;
    CHECK_EQ(get_if((CK_UTF8CHAR_PTR)"NoSuchInterface", NULL_PTR, &badIface, 0), CKR_ARGUMENTS_BAD);

    /* Initialize with CK_C_INITIALIZE_ARGS */
    CK_C_INITIALIZE_ARGS initArgs;
    memset(&initArgs, 0, sizeof(initArgs));
    initArgs.flags = CKF_OS_LOCKING_OK;
    CHECK(f->C_Initialize(&initArgs));

    /* Two-pass C_GetSlotList */
    CK_ULONG slotCount = 0;
    CHECK(f->C_GetSlotList(CK_TRUE, NULL_PTR, &slotCount));
    CHECK_EQ(slotCount, 1);
    CK_SLOT_ID slotID = 99;
    CHECK(f->C_GetSlotList(CK_TRUE, &slotID, &slotCount));
    CHECK_EQ(slotID, 0);

    CK_SLOT_INFO sInfo;
    CHECK(f->C_GetSlotInfo(slotID, &sInfo));
    CHECK_EQ(sInfo.flags & CKF_TOKEN_PRESENT, CKF_TOKEN_PRESENT);

    CK_TOKEN_INFO tInfo;
    CHECK(f->C_GetTokenInfo(slotID, &tInfo));
    if (memcmp(tInfo.label, "smartcard-go filetoken          ", 32) != 0) {
        fprintf(stderr, "unexpected token label: '%.32s'\n", tInfo.label);
        return 1;
    }

    /* Open RW session & login */
    CK_SESSION_HANDLE sess = 0;
    CHECK(f->C_OpenSession(slotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &sess));
    const char *pin = "123456";
    CHECK(f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR)pin, (CK_ULONG)strlen(pin)));

    /* Two-pass C_Digest (SHA-256) + C_SessionCancel */
    CK_MECHANISM sha256Mech = { CKM_SHA256, NULL_PTR, 0 };
    const CK_BYTE msg[] = "hello from C dlopen test";
    CK_ULONG msgLen = (CK_ULONG)(sizeof(msg) - 1);
    CHECK(f->C_DigestInit(sess, &sha256Mech));
    CK_ULONG digLen = 0;
    CHECK(f->C_Digest(sess, (CK_BYTE_PTR)msg, msgLen, NULL_PTR, &digLen));
    CHECK_EQ(digLen, 32);
    CK_BYTE dig[32];
    CHECK(f->C_Digest(sess, (CK_BYTE_PTR)msg, msgLen, dig, &digLen));
    CHECK_EQ(digLen, 32);

    CHECK(f->C_DigestInit(sess, &sha256Mech));
    CHECK(f->C_SessionCancel(sess, CKF_DIGEST));
    CHECK_EQ(f->C_DigestFinal(sess, dig, &digLen), CKR_OPERATION_NOT_INITIALIZED);

    /* ---- 3. RSA-2048 Sign/Verify (PKCS#1 v1.5, PSS) & OAEP Encrypt/Decrypt ---- */
    CK_OBJECT_HANDLE rsaPub = 0, rsaPriv = 0;
    if (find_one(f, sess, CKO_PUBLIC_KEY, "RSA-2048", &rsaPub)) return 1;
    if (find_one(f, sess, CKO_PRIVATE_KEY, "RSA-2048", &rsaPriv)) return 1;

    /* Sensitive attribute check on private key */
    char labelBuf[32];
    CK_BYTE valBuf[32];
    CK_ATTRIBUTE getAttr[2] = {
        { CKA_LABEL, labelBuf, sizeof(labelBuf) },
        { CKA_VALUE, valBuf, sizeof(valBuf) }
    };
    CHECK_EQ(f->C_GetAttributeValue(sess, rsaPriv, getAttr, 2), CKR_ATTRIBUTE_SENSITIVE);
    CHECK_EQ(getAttr[0].ulValueLen, 8);
    CHECK_EQ(getAttr[1].ulValueLen, CK_UNAVAILABLE_INFORMATION);

    /* CKM_SHA256_RSA_PKCS two-pass C_Sign + C_Verify */
    CK_MECHANISM rsaSigMech = { CKM_SHA256_RSA_PKCS, NULL_PTR, 0 };
    CHECK(f->C_SignInit(sess, &rsaSigMech, rsaPriv));
    CK_ULONG sigLen = 0;
    CHECK(f->C_Sign(sess, (CK_BYTE_PTR)msg, msgLen, NULL_PTR, &sigLen));
    CHECK_EQ(sigLen, 256);
    CK_BYTE sig[256];
    CHECK(f->C_Sign(sess, (CK_BYTE_PTR)msg, msgLen, sig, &sigLen));
    CHECK(f->C_VerifyInit(sess, &rsaSigMech, rsaPub));
    CHECK(f->C_Verify(sess, (CK_BYTE_PTR)msg, msgLen, sig, sigLen));
    /* Corrupt signature must fail */
    sig[0] ^= 0xff;
    CHECK(f->C_VerifyInit(sess, &rsaSigMech, rsaPub));
    CHECK_EQ(f->C_Verify(sess, (CK_BYTE_PTR)msg, msgLen, sig, sigLen), CKR_SIGNATURE_INVALID);

    /* CKM_SHA256_RSA_PKCS_PSS */
    CK_RSA_PKCS_PSS_PARAMS pssParams = { CKM_SHA256, CKG_MGF1_SHA256, 32 };
    CK_MECHANISM pssMech = { CKM_SHA256_RSA_PKCS_PSS, &pssParams, sizeof(pssParams) };
    CHECK(f->C_SignInit(sess, &pssMech, rsaPriv));
    sigLen = sizeof(sig);
    CHECK(f->C_Sign(sess, (CK_BYTE_PTR)msg, msgLen, sig, &sigLen));
    CHECK(f->C_VerifyInit(sess, &pssMech, rsaPub));
    CHECK(f->C_Verify(sess, (CK_BYTE_PTR)msg, msgLen, sig, sigLen));

    /* CKM_RSA_PKCS_OAEP encrypt + decrypt round-trip */
    const CK_BYTE label[] = "cabi-oaep";
    CK_RSA_PKCS_OAEP_PARAMS oaepParams = {
        CKM_SHA256, CKG_MGF1_SHA256, CKZ_DATA_SPECIFIED, (CK_VOID_PTR)label, (CK_ULONG)(sizeof(label) - 1)
    };
    CK_MECHANISM oaepMech = { CKM_RSA_PKCS_OAEP, &oaepParams, sizeof(oaepParams) };
    CK_BYTE ct[256];
    CK_ULONG ctLen = sizeof(ct);
    CHECK(f->C_EncryptInit(sess, &oaepMech, rsaPub));
    CHECK(f->C_Encrypt(sess, (CK_BYTE_PTR)msg, msgLen, ct, &ctLen));
    CHECK_EQ(ctLen, 256);

    CK_BYTE pt[256];
    CK_ULONG ptLen = sizeof(pt);
    CHECK(f->C_DecryptInit(sess, &oaepMech, rsaPriv));
    CHECK(f->C_Decrypt(sess, ct, ctLen, pt, &ptLen));
    CHECK_EQ(ptLen, msgLen);
    if (memcmp(pt, msg, msgLen) != 0) { fprintf(stderr, "OAEP plaintext mismatch\n"); return 1; }

    /* ---- 4. ECDSA P-256 multi-part Sign + Verify ---- */
    CK_OBJECT_HANDLE ecPub = 0, ecPriv = 0;
    if (find_one(f, sess, CKO_PUBLIC_KEY, "EC-P256", &ecPub)) return 1;
    if (find_one(f, sess, CKO_PRIVATE_KEY, "EC-P256", &ecPriv)) return 1;

    CK_MECHANISM ecMech = { CKM_ECDSA_SHA256, NULL_PTR, 0 };
    CHECK(f->C_SignInit(sess, &ecMech, ecPriv));
    CHECK(f->C_SignUpdate(sess, (CK_BYTE_PTR)msg, 10));
    CHECK(f->C_SignUpdate(sess, (CK_BYTE_PTR)(msg + 10), msgLen - 10));
    CK_ULONG ecSigLen = 0;
    CHECK(f->C_SignFinal(sess, NULL_PTR, &ecSigLen));
    CHECK_EQ(ecSigLen, 64);
    CK_BYTE ecSig[64];
    CHECK(f->C_SignFinal(sess, ecSig, &ecSigLen));
    CHECK(f->C_VerifyInit(sess, &ecMech, ecPub));
    CHECK(f->C_Verify(sess, (CK_BYTE_PTR)msg, msgLen, ecSig, ecSigLen));

    /* ---- 5. Ed25519 (CKM_EDDSA) ---- */
    CK_OBJECT_HANDLE edPub = 0, edPriv = 0;
    if (find_one(f, sess, CKO_PUBLIC_KEY, "Ed25519", &edPub)) return 1;
    if (find_one(f, sess, CKO_PRIVATE_KEY, "Ed25519", &edPriv)) return 1;

    CK_MECHANISM edMech = { CKM_EDDSA, NULL_PTR, 0 };
    CK_BYTE edSig[64];
    CK_ULONG edSigLen = sizeof(edSig);
    CHECK(f->C_SignInit(sess, &edMech, edPriv));
    CHECK(f->C_Sign(sess, (CK_BYTE_PTR)msg, msgLen, edSig, &edSigLen));
    CHECK_EQ(edSigLen, 64);
    CHECK(f->C_VerifyInit(sess, &edMech, edPub));
    CHECK(f->C_Verify(sess, (CK_BYTE_PTR)msg, msgLen, edSig, edSigLen));

    /* ---- 6. PKCS#11 v3.2 ML-KEM-768 C_EncapsulateKey + C_DecapsulateKey ---- */
    CK_OBJECT_HANDLE kemPub = 0, kemPriv = 0;
    if (find_one(f, sess, CKO_PUBLIC_KEY, "ML-KEM-768", &kemPub)) return 1;
    if (find_one(f, sess, CKO_PRIVATE_KEY, "ML-KEM-768", &kemPriv)) return 1;

    CK_MECHANISM kemMech = { CKM_ML_KEM, NULL_PTR, 0 };
    CK_BBOOL bTrue = CK_TRUE, bFalse = CK_FALSE;
    CK_ATTRIBUTE secTmpl[2] = {
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_SENSITIVE, &bFalse, sizeof(bFalse) }
    };
    CK_ULONG kemCTLen = 0;
    CK_OBJECT_HANDLE hEncapKey = 0, hDecapKey = 0;
    /* Two-pass size query */
    CHECK(f->C_EncapsulateKey(sess, &kemMech, kemPub, secTmpl, 2, NULL_PTR, &kemCTLen, &hEncapKey));
    CHECK_EQ(kemCTLen, 1088);

    CK_BYTE kemCT[1088];
    CHECK(f->C_EncapsulateKey(sess, &kemMech, kemPub, secTmpl, 2, kemCT, &kemCTLen, &hEncapKey));
    CHECK_EQ(kemCTLen, 1088);
    CHECK(f->C_DecapsulateKey(sess, &kemMech, kemPriv, secTmpl, 2, kemCT, kemCTLen, &hDecapKey));

    CK_BYTE ss1[32], ss2[32];
    CK_ATTRIBUTE a1 = { CKA_VALUE, ss1, sizeof(ss1) };
    CK_ATTRIBUTE a2 = { CKA_VALUE, ss2, sizeof(ss2) };
    CHECK(f->C_GetAttributeValue(sess, hEncapKey, &a1, 1));
    CHECK(f->C_GetAttributeValue(sess, hDecapKey, &a2, 1));
    CHECK_EQ(a1.ulValueLen, 32);
    CHECK_EQ(a2.ulValueLen, 32);
    if (memcmp(ss1, ss2, 32) != 0) {
        fprintf(stderr, "ML-KEM-768 shared secret mismatch\n");
        return 1;
    }

    /* ---- 6b. X25519 C_DeriveKey (CKM_ECDH1_DERIVE) ---- */
    CK_OBJECT_HANDLE xPriv = 0;
    if (find_one(f, sess, CKO_PRIVATE_KEY, "X25519", &xPriv)) return 1;
    /* Standard RFC 7748 X25519 basepoint u=9 as peer public key */
    CK_BYTE xPeerPub[32];
    memset(xPeerPub, 0, sizeof(xPeerPub));
    xPeerPub[0] = 9;
    CK_ECDH1_DERIVE_PARAMS ecdhParams = {
        CKD_NULL, 0, NULL_PTR, sizeof(xPeerPub), xPeerPub
    };
    CK_MECHANISM ecdhMech = { CKM_ECDH1_DERIVE, &ecdhParams, sizeof(ecdhParams) };
    CK_OBJECT_HANDLE hDerived = 0;
    CHECK(f->C_DeriveKey(sess, &ecdhMech, xPriv, secTmpl, 2, &hDerived));
    CK_BYTE derivedSecret[32];
    CK_ATTRIBUTE aDerived = { CKA_VALUE, derivedSecret, sizeof(derivedSecret) };
    CHECK(f->C_GetAttributeValue(sess, hDerived, &aDerived, 1));
    CHECK_EQ(aDerived.ulValueLen, 32);

    /* ---- 7. C_GenerateKeyPair (EC P-256) + Sign/Verify ---- */
    CK_BYTE oidP256[] = { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
    const char *genLabel = "c-generated-ec";
    CK_ATTRIBUTE genPubTmpl[2] = {
        { CKA_EC_PARAMS, oidP256, sizeof(oidP256) },
        { CKA_LABEL, (void *)genLabel, (CK_ULONG)strlen(genLabel) }
    };
    CK_ATTRIBUTE genPrivTmpl[1] = {
        { CKA_LABEL, (void *)genLabel, (CK_ULONG)strlen(genLabel) }
    };
    CK_MECHANISM genMech = { CKM_EC_KEY_PAIR_GEN, NULL_PTR, 0 };
    CK_OBJECT_HANDLE genPub = 0, genPriv = 0;
    CHECK(f->C_GenerateKeyPair(sess, &genMech, genPubTmpl, 2, genPrivTmpl, 1, &genPub, &genPriv));
    CHECK(f->C_SignInit(sess, &ecMech, genPriv));
    ecSigLen = sizeof(ecSig);
    CHECK(f->C_Sign(sess, (CK_BYTE_PTR)msg, msgLen, ecSig, &ecSigLen));
    CHECK(f->C_VerifyInit(sess, &ecMech, genPub));
    CHECK(f->C_Verify(sess, (CK_BYTE_PTR)msg, msgLen, ecSig, ecSigLen));

    /* ---- 8. Verify pkcs11-tool -O attribute suite, C_GetObjectSize, C_WaitForSlotEvent ---- */
    CK_BBOOL bVerRec = 0, bWrap = 0, bDerive = 0, bLocal = 0, bEncrypt = 0, bVerify = 0, bEncap = 0;
    CK_ATTRIBUTE pkcs11ToolAttrs[7] = {
        { CKA_VERIFY_RECOVER, &bVerRec, sizeof(bVerRec) },
        { CKA_WRAP, &bWrap, sizeof(bWrap) },
        { CKA_DERIVE, &bDerive, sizeof(bDerive) },
        { CKA_LOCAL, &bLocal, sizeof(bLocal) },
        { CKA_ENCRYPT, &bEncrypt, sizeof(bEncrypt) },
        { CKA_VERIFY, &bVerify, sizeof(bVerify) },
        { CKA_ENCAPSULATE, &bEncap, sizeof(bEncap) }
    };
    CHECK(f->C_GetAttributeValue(sess, rsaPub, pkcs11ToolAttrs, 7));
    CHECK(f->C_GetAttributeValue(sess, kemPub, pkcs11ToolAttrs, 7));
    CHECK_EQ(bEncap, CK_TRUE);

    CK_ULONG objSize = 0;
    CHECK(f->C_GetObjectSize(sess, rsaPub, &objSize));
    if (objSize == 0) { fprintf(stderr, "C_GetObjectSize returned 0\n"); return 1; }

    CK_SLOT_ID evSlot = 0;
    CHECK_EQ(f->C_WaitForSlotEvent(CKF_DONT_BLOCK, &evSlot, NULL_PTR), CKR_NO_EVENT);

    /* ---- 9. C_GenerateRandom + Cleanup ---- */
    CK_BYTE rnd[32];
    memset(rnd, 0, sizeof(rnd));
    CHECK(f->C_GenerateRandom(sess, rnd, sizeof(rnd)));
    int nonzero = 0;
    for (int i = 0; i < 32; i++) nonzero |= rnd[i];
    if (!nonzero) { fprintf(stderr, "C_GenerateRandom returned all zeros\n"); return 1; }

    CHECK(f->C_Logout(sess));
    CHECK(f->C_CloseSession(sess));
    CHECK(f->C_Finalize(NULL_PTR));

    /* Note: Go c-shared libraries do not support dlclose safely on all platforms; exit cleanly. */
    printf("PKCS#11 v2.40 + v3.2 C dlopen E2E OK\n");
    return 0;
}
`

func buildFileModule(t *testing.T, dir string) string {
	t.Helper()
	ext := ".so"
	if runtime.GOOS == "darwin" {
		ext = ".dylib"
	}
	soPath := filepath.Join(dir, "libfiletoken_pkcs11"+ext)
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	buildCmd := exec.Command("go", "build", "-buildmode=c-shared", "-o", soPath, "./example/filemodule")
	buildCmd.Dir = repoRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build -buildmode=c-shared failed: %v\n%s", err, out)
	}
	return soPath
}

func TestCSharedModuleDlopenE2E(t *testing.T) {
	cc, err := exec.LookPath("gcc")
	if err != nil {
		cc, err = exec.LookPath("cc")
		if err != nil {
			t.Skip("C compiler (gcc/cc) not available")
		}
	}

	tmp := t.TempDir()
	soPath := buildFileModule(t, tmp)
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}

	// Compile the C dlopen harness against our upstream OASIS PKCS#11 v3.20 headers.
	cSrc := filepath.Join(tmp, "harness.c")
	if err := os.WriteFile(cSrc, []byte(cHarness), 0o600); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(tmp, "harness")
	includeDir := filepath.Join(repoRoot, "cabi", "include")
	ccArgs := []string{"-Wall", "-Wextra", "-Werror", "-I", includeDir, cSrc, "-o", binPath}
	if runtime.GOOS == "linux" {
		ccArgs = append(ccArgs, "-ldl")
	}
	if out, err := exec.Command(cc, ccArgs...).CombinedOutput(); err != nil {
		t.Fatalf("compile C harness failed: %v\n%s", err, out)
	}

	storeDir := filepath.Join(tmp, "store")
	env := append(os.Environ(), "PKCS11_FILETOKEN_DIR="+storeDir)

	// Process 1: full Cryptoki v2.40 + v3.2 suite + generate c-generated-ec keypair.
	run1 := exec.Command(binPath, soPath)
	run1.Env = env
	out1, err := run1.CombinedOutput()
	if err != nil {
		t.Fatalf("C dlopen harness (run 1) failed: %v\n%s", err, out1)
	}
	t.Logf("run 1: %s", out1)

	if _, err := os.Stat(filepath.Join(storeDir, "token.json")); err != nil {
		t.Fatalf("expected persisted token.json in %s: %v", storeDir, err)
	}

	// Process 2: fresh OS process against the same PKCS11_FILETOKEN_DIR verifies persisted key works.
	run2 := exec.Command(binPath, soPath, "--verify-persisted")
	run2.Env = env
	out2, err := run2.CombinedOutput()
	if err != nil {
		t.Fatalf("C dlopen harness (run 2 --verify-persisted) failed: %v\n%s", err, out2)
	}
	t.Logf("run 2: %s", out2)
}

func TestPKCS11ToolPersistenceE2E(t *testing.T) {
	tool, err := exec.LookPath("pkcs11-tool")
	if err != nil {
		t.Skip("pkcs11-tool not installed")
	}

	tmp := t.TempDir()
	soPath := buildFileModule(t, tmp)
	storeDir := filepath.Join(tmp, "store")
	env := append(os.Environ(), "PKCS11_FILETOKEN_DIR="+storeDir)

	runTool := func(args ...string) string {
		t.Helper()
		fullArgs := append([]string{"--module", soPath}, args...)
		cmd := exec.Command(tool, fullArgs...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("pkcs11-tool %v failed: %v\n%s", args, err, out)
		}
		if stringsContainsWarning(string(out)) {
			t.Fatalf("pkcs11-tool %v emitted warning/attribute error:\n%s", args, out)
		}
		return string(out)
	}

	// 1. Seeded objects appear with zero attribute warnings.
	listOut := runTool("-O")
	if !stringsContainsAll(listOut, "RSA-2048", "EC-P256", "Ed25519", "X25519", "ML-KEM-768") {
		t.Fatalf("unexpected pkcs11-tool -O output:\n%s", listOut)
	}

	// 2. Generate EC P-256 keypair in one pkcs11-tool invocation.
	runTool("--login", "--pin", "123456", "--keypairgen", "--key-type", "EC:prime256v1", "--id", "42", "--label", "persistent-ec")

	// 3. Separate pkcs11-tool process observes the generated keypair.
	listAfterGen := runTool("--login", "--pin", "123456", "-O")
	if !stringsContainsAll(listAfterGen, "persistent-ec") {
		t.Fatalf("generated key missing in subsequent pkcs11-tool process:\n%s", listAfterGen)
	}

	// 4. Sign in one process and verify in another using the persisted keypair.
	inFile := filepath.Join(tmp, "msg.bin")
	sigFile := filepath.Join(tmp, "msg.sig")
	if err := os.WriteFile(inFile, []byte("pkcs11-tool persistence message"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTool("--login", "--pin", "123456", "--sign", "--mechanism", "ECDSA-SHA256", "--id", "42", "--input-file", inFile, "--output-file", sigFile)
	runTool("--verify", "--mechanism", "ECDSA-SHA256", "--id", "42", "--input-file", inFile, "--signature-file", sigFile)

	// 5. Write and read back a CKO_DATA object across processes.
	dataFile := filepath.Join(tmp, "note.bin")
	readFile := filepath.Join(tmp, "read.bin")
	if err := os.WriteFile(dataFile, []byte("saved-data-value"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTool("--login", "--pin", "123456", "--write-object", dataFile, "--type", "data", "--label", "tool-note", "--application-label", "smartcard-go")
	runTool("--read-object", "--type", "data", "--label", "tool-note", "--output-file", readFile)
	gotData, err := os.ReadFile(readFile)
	if err != nil || string(gotData) != "saved-data-value" {
		t.Fatalf("read back data = %q, err=%v", gotData, err)
	}

	// 6. Change PIN across processes, delete data object using new PIN, verify deletion persists.
	runTool("--change-pin", "--login", "--pin", "123456", "--new-pin", "654321")
	runTool("--login", "--pin", "654321", "--delete-object", "--type", "data", "--label", "tool-note")
	if afterDel := runTool("-O"); stringsContainsAll(afterDel, "tool-note") {
		t.Fatalf("deleted object tool-note still listed:\n%s", afterDel)
	}

	// 7. Re-initialize token + User PIN across processes.
	runTool("--init-token", "--so-pin", "12345678", "--label", "fresh-filetoken")
	runTool("--init-pin", "--login", "--so-pin", "12345678", "--pin", "112233")
	slotsOut := runTool("-T")
	if !stringsContainsAll(slotsOut, "fresh-filetoken") {
		t.Fatalf("pkcs11-tool -T missing updated label:\n%s", slotsOut)
	}
	runTool("--login", "--pin", "112233", "-O")
}

func stringsContainsWarning(s string) bool {
	return stringsContainsAny(s, "warning:", "CKR_ATTRIBUTE_TYPE_INVALID")
}

func stringsContainsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		if !containsFoldExact(s, sub) {
			return false
		}
	}
	return true
}

func stringsContainsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if containsFoldExact(s, sub) {
			return true
		}
	}
	return false
}

func containsFoldExact(s, sub string) bool {
	return len(sub) == 0 || bytes.Contains([]byte(s), []byte(sub))
}

