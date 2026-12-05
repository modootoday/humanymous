/*
 * Minimal Tier 2A C11 Demo Surface consumer for humanymous_native_abi_v1.
 * Thin consumer only: zero duplicated scoring or policy logic.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
typedef HMODULE lib_handle_t;
#define LIB_OPEN(p) LoadLibraryA(p)
#define LIB_SYM(h, s) ((abi_fn_t)(void *)GetProcAddress((h), (s)))
#define LIB_CLOSE(h) FreeLibrary(h)
#else
#include <dlfcn.h>
typedef void *lib_handle_t;
#define LIB_OPEN(p) dlopen((p), RTLD_NOW)
#define LIB_SYM(h, s) ((abi_fn_t)dlsym((h), (s)))
#define LIB_CLOSE(h) dlclose(h)
#endif

typedef struct {
    uint32_t major;
    uint32_t minor;
    uint32_t struct_size;
    uint32_t reserved;
} HmnVersion;

typedef struct {
    HmnVersion version;
    uint32_t operation;
    uint32_t flags;
    uint64_t context;
    uint64_t buffer;
    uint64_t offset;
    uint64_t length;
    uint8_t data[32];
} HmnCommand;

typedef struct {
    uint32_t status;
    uint32_t reserved;
    uint64_t value;
} HmnReply;

typedef struct {
    HmnReply reply;
    uint8_t data[32];
} HmnResponse;

typedef HmnResponse (*abi_fn_t)(HmnCommand);

enum {
    OP_OPEN = 1,
    OP_CLOSE = 2,
    OP_ALLOCATE = 3,
    OP_FREE = 4,
    OP_WRITE = 6,
    OP_VALIDATE_ENVELOPE = 8
};

static HmnCommand make_cmd(uint32_t op, uint64_t ctx, uint64_t buf) {
    HmnCommand c;
    memset(&c, 0, sizeof(c));
    c.version.major = 1;
    c.version.minor = 0;
    c.version.struct_size = 16;
    c.version.reserved = 0;
    c.operation = op;
    c.context = ctx;
    c.buffer = buf;
    return c;
}

static HmnResponse run_envelope(abi_fn_t abi, uint64_t ctx, const char *payload) {
    size_t len = strlen(payload);
    HmnCommand alloc = make_cmd(OP_ALLOCATE, ctx, 0);
    alloc.length = (uint64_t)len;
    HmnResponse r_alloc = abi(alloc);
    if (r_alloc.reply.status != 0) {
        return r_alloc;
    }
    uint64_t buf = r_alloc.reply.value;
    size_t off = 0;
    while (off < len) {
        size_t chunk = (len - off > 32) ? 32 : (len - off);
        HmnCommand w = make_cmd(OP_WRITE, ctx, buf);
        w.offset = (uint64_t)off;
        w.length = (uint64_t)chunk;
        memcpy(w.data, payload + off, chunk);
        HmnResponse rw = abi(w);
        if (rw.reply.status != 0) {
            abi(make_cmd(OP_FREE, ctx, buf));
            return rw;
        }
        off += chunk;
    }
    HmnResponse rv = abi(make_cmd(OP_VALIDATE_ENVELOPE, ctx, buf));
    abi(make_cmd(OP_FREE, ctx, buf));
    return rv;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <path-to-humanymous-native-abi-export-lib>\n", argv[0]);
        return 2;
    }
    if (sizeof(HmnCommand) != 88 || sizeof(HmnResponse) != 48) {
        fprintf(stderr, "layout mismatch: Command=%zu Response=%zu\n",
                sizeof(HmnCommand), sizeof(HmnResponse));
        return 3;
    }
    lib_handle_t lib = LIB_OPEN(argv[1]);
    if (!lib) {
        fprintf(stderr, "failed to load native abi library: %s\n", argv[1]);
        return 4;
    }
    abi_fn_t abi = LIB_SYM(lib, "humanymous_native_abi_v1");
    if (!abi) {
        fprintf(stderr, "missing symbol humanymous_native_abi_v1\n");
        LIB_CLOSE(lib);
        return 5;
    }

    /* 1. Negative: invalid version must fail closed with status=1 */
    HmnCommand bad_ver = make_cmd(OP_OPEN, 0, 0);
    bad_ver.version.major = 99;
    HmnResponse r_bad_ver = abi(bad_ver);
    if (r_bad_ver.reply.status != 1 || r_bad_ver.reply.value != 0) {
        fprintf(stderr, "bad version check failed: status=%u\n", r_bad_ver.reply.status);
        LIB_CLOSE(lib);
        return 6;
    }

    /* 2. Open context */
    HmnResponse r_open = abi(make_cmd(OP_OPEN, 0, 0));
    if (r_open.reply.status != 0 || r_open.reply.value == 0) {
        fprintf(stderr, "open failed: status=%u\n", r_open.reply.status);
        LIB_CLOSE(lib);
        return 7;
    }
    uint64_t ctx = r_open.reply.value;

    /* 3. Positive control: valid desktop envelope */
    const char *valid_desktop =
        "v=1\n"
        "surface=desktop\n"
        "app_id=demo.cpp.surface\n"
        "nonce=nonce_cpp_00000001\n"
        "attest_kind=none\n"
        "accessibility_active=0\n"
        "sensor_samples=12\n";
    HmnResponse r_ok = run_envelope(abi, ctx, valid_desktop);
    if (r_ok.reply.status != 0 || ((r_ok.reply.value >> 8) & 0xff) != 2) {
        fprintf(stderr, "valid desktop envelope failed: status=%u value=%llu\n",
                r_ok.reply.status, (unsigned long long)r_ok.reply.value);
        abi(make_cmd(OP_CLOSE, ctx, 0));
        LIB_CLOSE(lib);
        return 8;
    }

    /* 4. A11y non-blocking: accessibility_active=1 must still succeed */
    const char *a11y_desktop =
        "v=1\n"
        "surface=desktop\n"
        "app_id=demo.cpp.surface\n"
        "nonce=nonce_cpp_a11y0001\n"
        "attest_kind=none\n"
        "accessibility_active=1\n"
        "sensor_samples=0\n";
    HmnResponse r_a11y = run_envelope(abi, ctx, a11y_desktop);
    if (r_a11y.reply.status != 0 || ((r_a11y.reply.value >> 16) & 1) != 1) {
        fprintf(stderr, "a11y non-blocking check failed: status=%u\n", r_a11y.reply.status);
        abi(make_cmd(OP_CLOSE, ctx, 0));
        LIB_CLOSE(lib);
        return 9;
    }

    /* 5. Negative: tampered surface kind must fail closed */
    const char *tampered =
        "v=1\n"
        "surface=forged\n"
        "app_id=demo.cpp.surface\n"
        "nonce=nonce_cpp_bad00001\n"
        "attest_kind=none\n";
    HmnResponse r_tamper = run_envelope(abi, ctx, tampered);
    if (r_tamper.reply.status != 2 || r_tamper.reply.value != 0) {
        fprintf(stderr, "tamper rejection failed: status=%u\n", r_tamper.reply.status);
        abi(make_cmd(OP_CLOSE, ctx, 0));
        LIB_CLOSE(lib);
        return 10;
    }

    /* 6. Close context and verify use-after-close fails closed with status=3 */
    HmnResponse r_close = abi(make_cmd(OP_CLOSE, ctx, 0));
    HmnResponse r_stale = abi(make_cmd(OP_ALLOCATE, ctx, 0));
    if (r_close.reply.status != 0 || r_stale.reply.status != 3) {
        fprintf(stderr, "close/use-after-close failed: close=%u stale=%u\n",
                r_close.reply.status, r_stale.reply.status);
        LIB_CLOSE(lib);
        return 11;
    }

    LIB_CLOSE(lib);
    printf("{\"surface\":\"c-cpp\",\"status\":\"passed\",\"cases\":6,\"a11y_preserved\":true}\n");
    return 0;
}
