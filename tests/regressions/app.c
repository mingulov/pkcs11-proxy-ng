/* An application for faults that were reported in this proxy.
 *
 * scripts/ci-direct-vs-proxy.py runs it with a provider directly and through the
 * proxy. Both outputs must be the same, so it prints nothing that changes from run
 * to run. Usage: app MODULE */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pkcs11.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define PIN "1234"
/* PKCS#11 3.3 working draft; the numbers can change. */
#define DRAFT_KMAC128 0x1eUL
#define DRAFT_KMAC256 0x22UL
#define DRAFT_IKE2_PRF_MULTI_KEY_DERIVE 0x54UL
#define DRAFT_ML_DSA_EXTERNAL_MU_GEN 0x403bUL

static CK_FUNCTION_LIST_3_2 *f;
static CK_SLOT_ID slot;
static CK_SESSION_HANDLE session;
static CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
static CK_BYTE key_bytes[33] = "0123456789abcdef0123456789abcdef";

static void hex(const char *name, const CK_BYTE *bytes, CK_ULONG len)
{
    printf(" %s=", name);
    for (CK_ULONG i = 0; i < len; i++)
        printf("%02x", bytes[i]);
}

/* The result of a call, and its output if it succeeded. */
static void result(const char *name, CK_RV rv, const CK_BYTE *bytes, CK_ULONG len)
{
    printf(" %s rv=%lx", name, rv);
    if (rv == CKR_OK)
        hex("out", bytes, len);
}

static CK_SESSION_HANDLE open_session(CK_FLAGS more)
{
    CK_SESSION_HANDLE s = 0;
    CK_RV rv = f->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION | more, 0, 0, &s);
    if (rv != CKR_OK) {
        printf("C_OpenSession rv=%lx\n", rv);
        exit(2);
    }
    return s;
}

/* A new session, so that an operation that is still active disturbs nothing. */
static void begin(const char *name)
{
    if (session)
        f->C_CloseSession(session);
    session = open_session(0);
    printf("%s:", name);
}

static CK_OBJECT_HANDLE secret(CK_KEY_TYPE type, const void *value, CK_ULONG len)
{
    CK_OBJECT_CLASS class = CKO_SECRET_KEY;
    CK_OBJECT_HANDLE key = 0;
    CK_ATTRIBUTE template[] = {
        {CKA_CLASS, &class, sizeof class},  {CKA_KEY_TYPE, &type, sizeof type},
        {CKA_VALUE, (void *)value, len},    {CKA_ENCRYPT, &yes, sizeof yes},
        {CKA_DECRYPT, &yes, sizeof yes},    {CKA_SIGN, &yes, sizeof yes},
        {CKA_VERIFY, &yes, sizeof yes},     {CKA_DERIVE, &yes, sizeof yes},
        {CKA_SENSITIVE, &no, sizeof no},    {CKA_EXTRACTABLE, &yes, sizeof yes},
    };
    CK_RV rv = f->C_CreateObject(session, template, sizeof template / sizeof *template, &key);
    if (rv != CKR_OK)
        printf(" C_CreateObject rv=%lx", rv);
    return key;
}

static CK_RV derive(CK_MECHANISM *mechanism, CK_OBJECT_HANDLE base, CK_ULONG len,
                    CK_OBJECT_HANDLE *key)
{
    CK_OBJECT_CLASS class = CKO_SECRET_KEY;
    CK_KEY_TYPE type = CKK_GENERIC_SECRET;
    CK_ATTRIBUTE template[] = {
        {CKA_CLASS, &class, sizeof class},  {CKA_KEY_TYPE, &type, sizeof type},
        {CKA_SENSITIVE, &no, sizeof no},    {CKA_EXTRACTABLE, &yes, sizeof yes},
        {CKA_VALUE_LEN, &len, sizeof len},
    };
    return f->C_DeriveKey(session, mechanism, base, template, len ? 5 : 4, key);
}

static void print_key(CK_OBJECT_HANDLE key)
{
    CK_BYTE value[256];
    CK_ATTRIBUTE attribute = {CKA_VALUE, value, sizeof value};
    CK_RV rv = f->C_GetAttributeValue(session, key, &attribute, 1);
    result("value", rv, value, attribute.ulValueLen);
}

/* #87: the signature of a one-time password has pointers into the buffer. */
static void one_time_password(void)
{
    CK_BYTE counter[8] = {0}, *buffer;
    CK_OTP_PARAM param = {CK_OTP_COUNTER, counter, sizeof counter};
    CK_OTP_PARAMS params = {&param, 1};
    CK_MECHANISM mechanism = {CKM_HOTP, &params, sizeof params};
    CK_ULONG len = 0;

    begin("one-time password");
    CK_OBJECT_HANDLE key = secret(CKK_HOTP, "12345678901234567890", 20);
    printf(" init rv=%lx", f->C_SignInit(session, &mechanism, key));
    CK_RV rv = f->C_Sign(session, 0, 0, 0, &len);
    printf(" length rv=%lx", rv);
    if (rv != CKR_OK) {
        puts("");
        return;
    }
    buffer = malloc(len);
    CK_ULONG written = len;
    rv = f->C_Sign(session, 0, 0, buffer, &written);
    printf(" sign rv=%lx", rv);
    if (rv == CKR_OK) {
        CK_OTP_SIGNATURE_INFO *info = (void *)buffer;
        for (CK_ULONG i = 0; i < info->ulCount; i++) {
            CK_BYTE *value = info->pParams[i].pValue;
            CK_ULONG size = info->pParams[i].ulValueLen;
            printf(" type=%lx", info->pParams[i].type);
            if (value >= buffer && value + size <= buffer + len)
                hex("value", value, size);
            else
                printf(" OUTSIDE");
        }
    }
    free(buffer);
    puts("");
}

/* #88: the derivation returns the protocol version. */
static void tls_version(void)
{
    CK_BYTE premaster[48] = {3, 3}, hash[32] = {2};
    CK_VERSION version = {9, 9};
    CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS params = {CKM_SHA256, hash, sizeof hash, &version};
    CK_MECHANISM mechanism = {CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE, &params, sizeof params};
    CK_OBJECT_HANDLE key = 0;

    begin("extended master secret");
    CK_RV rv = derive(&mechanism, secret(CKK_GENERIC_SECRET, premaster, 48), 0, &key);
    printf(" rv=%lx version=%d.%d\n", rv, version.major, version.minor);
}

/* #89: message calls with the structures of the classic calls. */
static void messages(void)
{
    CK_BYTE out[256], counter[4] = {1}, nonce[12] = {2};
    CK_AES_CTR_PARAMS aes = {128, {1}};
    CK_CAMELLIA_CTR_PARAMS camellia = {128, {1}};
    CK_RC2_CBC_PARAMS rc2 = {128, {1}};
    CK_CHACHA20_PARAMS chacha = {counter, 32, nonce, 96};
    struct {
        const char *name;
        CK_KEY_TYPE type;
        CK_ULONG key_len;
        CK_MECHANISM mechanism;
    } cases[] = {
        {"message AES-CTR", CKK_AES, 32, {CKM_AES_CTR, &aes, sizeof aes}},
        {"message Camellia-CTR", CKK_CAMELLIA, 32, {CKM_CAMELLIA_CTR, &camellia, sizeof camellia}},
        {"message RC2-CBC", CKK_RC2, 16, {CKM_RC2_CBC, &rc2, sizeof rc2}},
        {"message ChaCha20", CKK_CHACHA20, 32, {CKM_CHACHA20, &chacha, sizeof chacha}},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        CK_ULONG len = sizeof out;
        begin(cases[i].name);
        CK_OBJECT_HANDLE key = secret(cases[i].type, key_bytes, cases[i].key_len);
        printf(" init rv=%lx", f->C_MessageEncryptInit(session, &cases[i].mechanism, key));
        CK_RV rv = f->C_EncryptMessage(session, 0, 0, 0, 0, key_bytes, 32, out, &len);
        result("message", rv, out, len);
        f->C_MessageEncryptFinal(session);
        printf(" decrypt init rv=%lx\n",
               f->C_MessageDecryptInit(session, &cases[i].mechanism, key));
    }

    CK_ULONG mac_len = 16, len = sizeof out;
    CK_MECHANISM hmac = {CKM_SHA256_HMAC_GENERAL, &mac_len, sizeof mac_len};
    begin("message HMAC");
    CK_OBJECT_HANDLE key = secret(CKK_GENERIC_SECRET, key_bytes, 32);
    printf(" init rv=%lx", f->C_MessageSignInit(session, &hmac, key));
    CK_RV rv = f->C_SignMessage(session, &mac_len, sizeof mac_len, key_bytes, 32, out, &len);
    result("message", rv, out, len);
    puts("");
}

/* #89: one buffer for ciphertext and tag, the IV in the additional data, and values
 * that only encryption uses. */
static void messages_gcm(void)
{
    CK_BYTE aad[] = "header-and-the-nonce", *iv = aad + 8, out[48], plain[32];
    CK_GCM_MESSAGE_PARAMS params = {iv, 12, 0, CKG_NO_GENERATE, out + 32, 128};
    CK_MECHANISM mechanism = {CKM_AES_GCM, 0, 0};
    CK_ULONG len = sizeof out;

    memset(out, 0xee, sizeof out);
    begin("message GCM");
    CK_OBJECT_HANDLE key = secret(CKK_AES, key_bytes, 32);
    printf(" init rv=%lx", f->C_MessageEncryptInit(session, &mechanism, key));
    CK_RV rv = f->C_EncryptMessage(session, &params, sizeof params, aad, sizeof aad - 1, key_bytes,
                                   32, out, &len);
    printf(" encrypt rv=%lx len=%lu", rv, len);
    hex("out", out, sizeof out);
    params.ulIvFixedBits = 12345;
    params.ivGenerator = 99;
    len = sizeof plain;
    printf(" init rv=%lx", f->C_MessageDecryptInit(session, &mechanism, key));
    rv = f->C_DecryptMessage(session, &params, sizeof params, aad, sizeof aad - 1, out, 32, plain,
                             &len);
    result("decrypt", rv, plain, len);
    puts("");
}

/* #90 */
static void older_ciphers(void)
{
    struct {
        const char *name;
        CK_MECHANISM_TYPE type;
    } cases[] = {
        {"Blowfish-CBC", CKM_BLOWFISH_CBC},
        {"Blowfish-CBC-PAD", CKM_BLOWFISH_CBC_PAD},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        CK_BYTE iv[8] = {5}, out[64];
        CK_ULONG len = sizeof out;
        CK_MECHANISM mechanism = {cases[i].type, iv, sizeof iv};
        begin(cases[i].name);
        CK_RV rv = f->C_EncryptInit(session, &mechanism, secret(CKK_BLOWFISH, key_bytes, 16));
        printf(" init rv=%lx", rv);
        if (rv == CKR_OK) {
            rv = f->C_Encrypt(session, key_bytes, 32, out, &len);
            result("encrypt", rv, out, len);
        }
        puts("");
    }
}

/* #91: the length of the nonce is in bits. A read behind the nonce ends the program. */
static void nonce_length(void)
{
    static const CK_ULONG lengths[] = {12, 24, 8};
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    CK_BYTE *memory = mmap(0, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED || mprotect(memory + page, page, PROT_NONE) != 0) {
        puts("no guard page");
        exit(2);
    }
    for (size_t i = 0; i < sizeof lengths / sizeof *lengths; i++) {
        CK_BYTE *nonce = memory + page - lengths[i], aad[3] = {1, 2, 3}, out[64];
        CK_ULONG len = sizeof out;
        CK_SALSA20_CHACHA20_POLY1305_PARAMS params = {nonce, lengths[i] * 8, aad, sizeof aad};
        CK_MECHANISM mechanism = {CKM_CHACHA20_POLY1305, &params, sizeof params};
        memset(nonce, 0x11, lengths[i]);
        begin("ChaCha20-Poly1305");
        CK_RV rv = f->C_EncryptInit(session, &mechanism, secret(CKK_CHACHA20, key_bytes, 32));
        printf(" nonce=%lu init rv=%lx", lengths[i], rv);
        if (rv == CKR_OK) {
            rv = f->C_Encrypt(session, key_bytes, 16, out, &len);
            result("encrypt", rv, out, len);
        }
        puts("");
    }
}

/* #92: the result of a pending call comes into its own buffer. */
static void asynchronous(void)
{
    CK_BYTE out[64];
    CK_ULONG len = sizeof out;
    CK_MECHANISM mechanism = {CKM_SHA256, 0, 0};
    CK_ASYNC_DATA data = {0};
    CK_RV rv;

    memset(out, 0xee, sizeof out);
    begin("asynchronous digest");
    CK_SESSION_HANDLE s = open_session(CKF_ASYNC_SESSION);
    printf(" init rv=%lx", f->C_DigestInit(s, &mechanism));
    printf(" call rv=%lx", f->C_Digest(s, (CK_BYTE *)"abc", 3, out, &len));
    for (int i = 0; i < 1000; i++) {
        rv = f->C_AsyncComplete(s, (CK_UTF8CHAR *)"C_Digest", &data);
        if (rv != CKR_PENDING)
            break;
        usleep(10000);
    }
    printf(" complete rv=%lx same buffer=%d len=%lu", rv, data.pValue == out, data.ulValue);
    hex("out", out, 33);
    printf(" close rv=%lx\n", f->C_CloseSession(s));
}

/* #93: a key handle in a parameter that names no object. Providers give several codes,
 * but that of an object is wrong for a key. */
static void unknown_key(void)
{
    CK_OBJECT_HANDLE unknown = 0xdead, key = 0;
    CK_HKDF_PARAMS hkdf = {CK_TRUE, CK_TRUE, CKM_SHA256, CKF_HKDF_SALT_KEY, 0, 0, unknown, 0, 0};
    CK_IKE2_PRF_PLUS_DERIVE_PARAMS ike = {CKM_SHA256_HMAC, CK_TRUE, unknown, key_bytes, 16};
    CK_MECHANISM mechanisms[] = {
        {CKM_HKDF_DERIVE, &hkdf, sizeof hkdf},
        {CKM_CONCATENATE_BASE_AND_KEY, &unknown, sizeof unknown},
        {CKM_IKE2_PRF_PLUS_DERIVE, &ike, sizeof ike},
    };
    for (size_t i = 0; i < sizeof mechanisms / sizeof *mechanisms; i++) {
        begin("unknown key");
        CK_RV rv = derive(&mechanisms[i], secret(CKK_GENERIC_SECRET, key_bytes, 32), 32, &key);
        printf(" mechanism=%lx refused=%d code of an object=%d\n", mechanisms[i].mechanism,
               rv != CKR_OK, rv == CKR_OBJECT_HANDLE_INVALID);
    }
}

/* #94: mechanisms of the PKCS#11 3.3 working draft, which the header does not have. */
static void draft(void)
{
    struct {
        CK_OBJECT_HANDLE key;
        CK_ULONG mac_len;
        void *custom;
        CK_ULONG custom_len;
    } kmac = {0, 32, "custom", 6};
    CK_BYTE out[128], ni[16] = {1}, nr[16] = {2}, tr[64] = {9};
    const CK_MECHANISM_TYPE types[] = {DRAFT_KMAC128, DRAFT_KMAC256};
    CK_ULONG len;
    CK_RV rv;

    for (int i = 0; i < 2; i++) {
        CK_MECHANISM mechanism = {types[i], &kmac, sizeof kmac};
        len = sizeof out;
        begin("KMAC");
        kmac.key = secret(CKK_GENERIC_SECRET, key_bytes, 32);
        rv = f->C_SignInit(session, &mechanism, kmac.key);
        printf(" init rv=%lx", rv);
        if (rv == CKR_OK) {
            rv = f->C_Sign(session, key_bytes, 16, out, &len);
            result("sign", rv, out, len);
        }
        puts("");
    }

    begin("IKEv2 with several keys");
    CK_OBJECT_HANDLE keys[2] = {secret(CKK_GENERIC_SECRET, key_bytes + 1, 31),
                                secret(CKK_GENERIC_SECRET, key_bytes + 2, 24)};
    struct {
        CK_MECHANISM_TYPE prf;
        CK_BBOOL plus;
        CK_BYTE *ni;
        CK_ULONG ni_len;
        CK_BYTE *nr;
        CK_ULONG nr_len;
        CK_OBJECT_HANDLE *keys;
        CK_ULONG count;
    } ike = {CKM_SHA256_HMAC, CK_FALSE, ni, sizeof ni, nr, sizeof nr, keys, 2};
    CK_MECHANISM multi = {DRAFT_IKE2_PRF_MULTI_KEY_DERIVE, &ike, sizeof ike};
    CK_OBJECT_HANDLE key = 0;
    rv = derive(&multi, secret(CKK_GENERIC_SECRET, key_bytes, 32), 0, &key);
    printf(" rv=%lx", rv);
    if (rv == CKR_OK)
        print_key(key);
    puts("");

    begin("external mu");
    struct {
        CK_OBJECT_HANDLE key;
        CK_BYTE *tr;
        CK_ULONG tr_len;
        void *context;
        CK_ULONG context_len;
    } mu = {0, tr, sizeof tr, "ctx", 3};
    CK_MECHANISM digest = {DRAFT_ML_DSA_EXTERNAL_MU_GEN, &mu, sizeof mu};
    len = sizeof out;
    rv = f->C_DigestInit(session, &digest);
    printf(" init rv=%lx", rv);
    if (rv == CKR_OK) {
        rv = f->C_Digest(session, key_bytes, 32, out, &len);
        result("digest", rv, out, len);
    }
    puts("");
}

/* The seed goes to the provider, or comes back. See provider.c. */
static void dsa_seed(void)
{
    const CK_MECHANISM_TYPE types[] = {CKM_DSA_PROBABILISTIC_PARAMETER_GEN,
                                       CKM_DSA_SHAWE_TAYLOR_PARAMETER_GEN, CKM_DSA_FIPS_G_GEN};
    for (int i = 0; i < 3; i++) {
        CK_BYTE seed[24];
        CK_OBJECT_HANDLE key = 0;
        memset(seed, 0x42, sizeof seed);
        CK_DSA_PARAMETER_GEN_PARAM params = {CKM_SHA256, seed, 20, 7};
        CK_MECHANISM mechanism = {types[i], &params, sizeof params};
        begin("DSA seed");
        CK_RV rv = f->C_GenerateKey(session, &mechanism, 0, 0, &key);
        printf(" mechanism=%lx rv=%lx key=%d len=%lu", types[i], rv, key != 0, params.ulSeedLen);
        hex("seed", seed, sizeof seed);
        puts("");
    }
}

int main(int argc, char **argv)
{
    CK_INTERFACE *interface = 0;
    CK_VERSION version = {3, 2};
    CK_ULONG count = 1;

    /* What was printed before a crash must be in the output. */
    setvbuf(stdout, 0, _IONBF, 0);
    void *module = argc == 2 ? dlopen(argv[1], RTLD_NOW) : 0;
    if (!module) {
        printf("no module: %s\n", argc == 2 ? dlerror() : "usage: app MODULE");
        return 2;
    }
    CK_C_GetInterface get = (CK_C_GetInterface)dlsym(module, "C_GetInterface");
    if (!get || get((CK_UTF8CHAR *)"PKCS 11", &version, &interface, 0) != CKR_OK) {
        puts("no PKCS#11 3.2 interface");
        return 2;
    }
    f = interface->pFunctionList;
    CK_RV rv = f->C_Initialize(0);
    if (rv == CKR_OK)
        rv = f->C_GetSlotList(CK_TRUE, &slot, &count);
    if (rv != CKR_OK) {
        printf("start rv=%lx\n", rv);
        return 2;
    }
    /* Stays open, so that the login does. */
    rv = f->C_Login(open_session(0), CKU_USER, (CK_UTF8CHAR *)PIN, sizeof PIN - 1);
    if (rv != CKR_OK) {
        printf("C_Login rv=%lx\n", rv);
        return 2;
    }
    one_time_password();
    tls_version();
    messages();
    messages_gcm();
    older_ciphers();
    nonce_length();
    asynchronous();
    unknown_key();
    draft();
    dsa_seed();
    printf("end rv=%lx\n", f->C_Finalize(0));
    return 0;
}
