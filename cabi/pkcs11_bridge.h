#ifndef SMARTCARD_GO_PKCS11_BRIDGE_H
#define SMARTCARD_GO_PKCS11_BRIDGE_H

/* Platform macros required by the upstream OASIS PKCS#11 v3.20 headers. */
#define CK_PTR *

#ifdef _WIN32
#define CK_DECLARE_FUNCTION(returnType, name) \
    __declspec(dllexport) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) \
    returnType (* name)
#define CK_CALLBACK_FUNCTION(returnType, name) \
    returnType (* name)
#pragma pack(push, cryptoki, 1)
#else
#define CK_DECLARE_FUNCTION(returnType, name) \
    __attribute__((visibility("default"))) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) \
    returnType (* name)
#define CK_CALLBACK_FUNCTION(returnType, name) \
    returnType (* name)
#endif

#ifndef NULL_PTR
#define NULL_PTR 0
#endif

#include "include/pkcs11.h"

#ifdef _WIN32
#pragma pack(pop, cryptoki)
#endif

#endif /* SMARTCARD_GO_PKCS11_BRIDGE_H */
