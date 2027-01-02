/* A provider that adds what the one in REGRESSION_PROVIDER does not have: generation of
 * DSA domain parameters with a seed. It only checks the seed it gets, or writes one, and
 * makes an AES key instead of the parameters. */
#include <dlfcn.h>
#include <pkcs11.h>
#include <stdlib.h>

static CK_FUNCTION_LIST_3_2 list;
static CK_FUNCTION_LIST_3_2 *provider;
static CK_INTERFACE interface = {(CK_CHAR *)"PKCS 11", &list, 0};

static CK_RV generate_key(CK_SESSION_HANDLE session, CK_MECHANISM *mechanism,
                          CK_ATTRIBUTE *template, CK_ULONG count, CK_OBJECT_HANDLE *key)
{
    CK_DSA_PARAMETER_GEN_PARAM *params = mechanism->pParameter;
    CK_MECHANISM aes = {CKM_AES_KEY_GEN, 0, 0};
    CK_ULONG len = 32;
    CK_ATTRIBUTE size = {CKA_VALUE_LEN, &len, sizeof len};

    switch (mechanism->mechanism) {
    case CKM_DSA_PROBABILISTIC_PARAMETER_GEN:
    case CKM_DSA_SHAWE_TAYLOR_PARAMETER_GEN:
    case CKM_DSA_FIPS_G_GEN:
        break;
    default:
        return provider->C_GenerateKey(session, mechanism, template, count, key);
    }
    if (mechanism->ulParameterLen != sizeof *params || params->hash != CKM_SHA256 ||
        params->ulIndex != 7)
        return CKR_MECHANISM_PARAM_INVALID;
    for (CK_ULONG i = 0; i < params->ulSeedLen; i++) {
        if (mechanism->mechanism != CKM_DSA_FIPS_G_GEN)
            params->pSeed[i] = (CK_BYTE)(0xa0 + i);
        else if (params->pSeed[i] != 0x42)
            return CKR_DATA_INVALID;
    }
    return provider->C_GenerateKey(session, &aes, &size, 1, key);
}

static CK_RV load(void)
{
    CK_INTERFACE *found = 0;
    CK_VERSION version = {3, 2};
    if (provider)
        return CKR_OK;
    const char *path = getenv("REGRESSION_PROVIDER");
    void *module = path ? dlopen(path, RTLD_NOW | RTLD_LOCAL) : 0;
    CK_C_GetInterface get = module ? (CK_C_GetInterface)dlsym(module, "C_GetInterface") : 0;
    if (!get || get((CK_UTF8CHAR *)"PKCS 11", &version, &found, 0) != CKR_OK)
        return CKR_GENERAL_ERROR;
    list = *(CK_FUNCTION_LIST_3_2 *)found->pFunctionList;
    list.C_GenerateKey = generate_key;
    list.C_GetInterface = C_GetInterface;
    list.C_GetInterfaceList = C_GetInterfaceList;
    list.C_GetFunctionList = C_GetFunctionList;
    provider = found->pFunctionList;
    return CKR_OK;
}

CK_RV C_GetInterface(CK_UTF8CHAR *name, CK_VERSION *version, CK_INTERFACE **out, CK_FLAGS flags)
{
    (void)name, (void)flags;
    CK_RV rv = load();
    if (rv == CKR_OK && version && (version->major != 3 || version->minor != 2))
        return CKR_FUNCTION_FAILED;
    *out = &interface;
    return rv;
}

CK_RV C_GetInterfaceList(CK_INTERFACE *out, CK_ULONG *count)
{
    CK_RV rv = load();
    if (rv == CKR_OK && out && *count < 1)
        rv = CKR_BUFFER_TOO_SMALL;
    else if (rv == CKR_OK && out)
        *out = interface;
    *count = 1;
    return rv;
}

/* The loader asks for it. It is the legacy list of the provider, with its own functions. */
CK_RV C_GetFunctionList(CK_FUNCTION_LIST **out)
{
    static CK_FUNCTION_LIST legacy;
    CK_FUNCTION_LIST *original;
    CK_RV rv = load();
    if (rv == CKR_OK)
        rv = provider->C_GetFunctionList(&original);
    if (rv != CKR_OK)
        return rv;
    legacy = *original;
    legacy.C_GenerateKey = generate_key;
    legacy.C_GetFunctionList = C_GetFunctionList;
    *out = &legacy;
    return CKR_OK;
}
