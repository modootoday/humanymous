// Clean-room C++17 consumer dynamically linked against libhumanymous_native_abi_export.so.
// Thin boundary test only: zero duplicated scoring or policy logic.
#include "native-abi-v1.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string_view>

static_assert(sizeof(HumanymousNativeVersionV1) == 16, "Version size mismatch");
static_assert(sizeof(HumanymousNativeReplyV1) == 16, "Reply size mismatch");
static_assert(sizeof(HumanymousNativeCommandV1) == 88, "Command size mismatch");
static_assert(sizeof(HumanymousNativeResponseV1) == 48, "Response size mismatch");
static_assert(offsetof(HumanymousNativeCommandV1, context) == 24, "Command.context offset mismatch");
static_assert(offsetof(HumanymousNativeCommandV1, data) == 56, "Command.data offset mismatch");
static_assert(offsetof(HumanymousNativeResponseV1, data) == 16, "Response.data offset mismatch");

namespace {

constexpr uint32_t OP_OPEN = 1;
constexpr uint32_t OP_CLOSE = 2;
constexpr uint32_t OP_ALLOCATE = 3;
constexpr uint32_t OP_FREE = 4;
constexpr uint32_t OP_WRITE = 6;
constexpr uint32_t OP_READ = 7;
constexpr uint32_t OP_VALIDATE_ENVELOPE = 8;

constexpr uint64_t MAX_BUFFER_BYTES = 1048576ULL;

HumanymousNativeCommandV1 make_cmd(uint32_t op, uint64_t ctx, uint64_t buf) {
    HumanymousNativeCommandV1 c{};
    c.version.major = 1;
    c.version.minor = 0;
    c.version.struct_size = 16;
    c.version.reserved = 0;
    c.operation = op;
    c.context = ctx;
    c.buffer = buf;
    return c;
}

bool all_zero_data(const HumanymousNativeResponseV1 &resp) {
    for (uint8_t b : resp.data) {
        if (b != 0) {
            return false;
        }
    }
    return true;
}

HumanymousNativeResponseV1 run_envelope(uint64_t ctx, std::string_view payload) {
    auto alloc = make_cmd(OP_ALLOCATE, ctx, 0);
    alloc.length = static_cast<uint64_t>(payload.size());
    HumanymousNativeResponseV1 r_alloc = humanymous_native_abi_v1(alloc);
    if (r_alloc.reply.status != 0) {
        return r_alloc;
    }
    const uint64_t buf = r_alloc.reply.value;
    size_t off = 0;
    while (off < payload.size()) {
        const size_t chunk = (payload.size() - off > 32) ? 32 : (payload.size() - off);
        auto w = make_cmd(OP_WRITE, ctx, buf);
        w.offset = static_cast<uint64_t>(off);
        w.length = static_cast<uint64_t>(chunk);
        std::memcpy(w.data, payload.data() + off, chunk);
        HumanymousNativeResponseV1 rw = humanymous_native_abi_v1(w);
        if (rw.reply.status != 0) {
            humanymous_native_abi_v1(make_cmd(OP_FREE, ctx, buf));
            return rw;
        }
        off += chunk;
    }
    HumanymousNativeResponseV1 rv = humanymous_native_abi_v1(make_cmd(OP_VALIDATE_ENVELOPE, ctx, buf));
    humanymous_native_abi_v1(make_cmd(OP_FREE, ctx, buf));
    return rv;
}

}  // namespace

int main() {
    // 1. Version negotiation fail-closed (major mismatch & struct_size mismatch)
    {
        auto bad_ver = make_cmd(OP_OPEN, 0, 0);
        bad_ver.version.major = 99;
        auto r1 = humanymous_native_abi_v1(bad_ver);
        if (r1.reply.status != 1 || r1.reply.value != 0 || !all_zero_data(r1)) {
            std::fprintf(stderr, "version major fail-closed check failed: %u\n", r1.reply.status);
            return 10;
        }
        auto bad_sz = make_cmd(OP_OPEN, 0, 0);
        bad_sz.version.struct_size = 12;
        auto r2 = humanymous_native_abi_v1(bad_sz);
        if (r2.reply.status != 2 || r2.reply.value != 0 || !all_zero_data(r2)) {
            std::fprintf(stderr, "version struct_size fail-closed check failed: %u\n", r2.reply.status);
            return 11;
        }
    }

    // 2. Nonzero flags fail-closed
    {
        auto bad_flags = make_cmd(OP_OPEN, 0, 0);
        bad_flags.flags = 1;
        auto rf = humanymous_native_abi_v1(bad_flags);
        if (rf.reply.status != 2 || rf.reply.value != 0 || !all_zero_data(rf)) {
            std::fprintf(stderr, "flags fail-closed check failed: %u\n", rf.reply.status);
            return 12;
        }
    }

    // 3. Open context
    auto r_open = humanymous_native_abi_v1(make_cmd(OP_OPEN, 0, 0));
    if (r_open.reply.status != 0 || r_open.reply.value == 0) {
        std::fprintf(stderr, "open failed: %u\n", r_open.reply.status);
        return 13;
    }
    const uint64_t ctx = r_open.reply.value;

    // 4. Buffer bounds: oversized allocate, zero-init read, out-of-bounds write, nonzero tail padding, double-free
    {
        auto too_big = make_cmd(OP_ALLOCATE, ctx, 0);
        too_big.length = MAX_BUFFER_BYTES + 1ULL;
        auto r_big = humanymous_native_abi_v1(too_big);
        if (r_big.reply.status != 2 || r_big.reply.value != 0 || !all_zero_data(r_big)) {
            std::fprintf(stderr, "oversized allocate check failed: %u\n", r_big.reply.status);
            humanymous_native_abi_v1(make_cmd(OP_CLOSE, ctx, 0));
            return 14;
        }

        auto alloc = make_cmd(OP_ALLOCATE, ctx, 0);
        alloc.length = 16;
        auto r_buf = humanymous_native_abi_v1(alloc);
        if (r_buf.reply.status != 0 || r_buf.reply.value == 0) {
            std::fprintf(stderr, "bounded allocate failed: %u\n", r_buf.reply.status);
            humanymous_native_abi_v1(make_cmd(OP_CLOSE, ctx, 0));
            return 15;
        }
        const uint64_t buf = r_buf.reply.value;

        auto read_init = make_cmd(OP_READ, ctx, buf);
        read_init.length = 16;
        auto r_init = humanymous_native_abi_v1(read_init);
        if (r_init.reply.status != 0 || !all_zero_data(r_init)) {
            std::fprintf(stderr, "zero-initialized read check failed: %u\n", r_init.reply.status);
            humanymous_native_abi_v1(make_cmd(OP_CLOSE, ctx, 0));
            return 16;
        }

        auto oob_write = make_cmd(OP_WRITE, ctx, buf);
        oob_write.offset = 12;
        oob_write.length = 8;
        oob_write.data[0] = 0xAA;
        auto r_oob = humanymous_native_abi_v1(oob_write);
        if (r_oob.reply.status != 2 || r_oob.reply.value != 0) {
            std::fprintf(stderr, "oob write check failed: %u\n", r_oob.reply.status);
            humanymous_native_abi_v1(make_cmd(OP_CLOSE, ctx, 0));
            return 17;
        }

        auto chunk_oob = make_cmd(OP_WRITE, ctx, buf);
        chunk_oob.length = 33;
        auto r_chunk = humanymous_native_abi_v1(chunk_oob);
        if (r_chunk.reply.status != 2) {
            std::fprintf(stderr, "33-byte write chunk check failed: %u\n", r_chunk.reply.status);
            humanymous_native_abi_v1(make_cmd(OP_CLOSE, ctx, 0));
            return 18;
        }

        auto tail_pad = make_cmd(OP_WRITE, ctx, buf);
        tail_pad.length = 2;
        tail_pad.data[0] = 'o';
        tail_pad.data[1] = 'k';
        tail_pad.data[2] = 0x42;
        auto r_pad = humanymous_native_abi_v1(tail_pad);
        if (r_pad.reply.status != 2) {
            std::fprintf(stderr, "nonzero tail padding check failed: %u\n", r_pad.reply.status);
            humanymous_native_abi_v1(make_cmd(OP_CLOSE, ctx, 0));
            return 19;
        }

        auto r_free1 = humanymous_native_abi_v1(make_cmd(OP_FREE, ctx, buf));
        auto r_free2 = humanymous_native_abi_v1(make_cmd(OP_FREE, ctx, buf));
        if (r_free1.reply.status != 0 || r_free2.reply.status != 3) {
            std::fprintf(stderr, "free/double-free check failed: %u %u\n",
                         r_free1.reply.status, r_free2.reply.status);
            humanymous_native_abi_v1(make_cmd(OP_CLOSE, ctx, 0));
            return 20;
        }
    }

    // 5. Positive control: valid desktop envelope
    constexpr std::string_view valid_desktop =
        "v=1\n"
        "surface=desktop\n"
        "app_id=demo.cpp17.surface\n"
        "nonce=nonce_cpp17_000001\n"
        "attest_kind=none\n"
        "accessibility_active=0\n"
        "sensor_samples=12\n";
    auto r_ok = run_envelope(ctx, valid_desktop);
    if (r_ok.reply.status != 0 || ((r_ok.reply.value >> 8) & 0xff) != 2) {
        std::fprintf(stderr, "valid desktop envelope failed: %u\n", r_ok.reply.status);
        humanymous_native_abi_v1(make_cmd(OP_CLOSE, ctx, 0));
        return 21;
    }

    // 6. A11y non-blocking: accessibility_active=1 with zero motor samples must succeed
    constexpr std::string_view a11y_desktop =
        "v=1\n"
        "surface=desktop\n"
        "app_id=demo.cpp17.surface\n"
        "nonce=nonce_cpp17_a11y01\n"
        "attest_kind=none\n"
        "accessibility_active=1\n"
        "sensor_samples=0\n";
    auto r_a11y = run_envelope(ctx, a11y_desktop);
    if (r_a11y.reply.status != 0 || ((r_a11y.reply.value >> 16) & 1) != 1) {
        std::fprintf(stderr, "a11y non-blocking check failed: %u\n", r_a11y.reply.status);
        humanymous_native_abi_v1(make_cmd(OP_CLOSE, ctx, 0));
        return 22;
    }

    // 7. Negative: forged surface & missing attest_token must fail closed
    constexpr std::string_view forged =
        "v=1\n"
        "surface=forged\n"
        "app_id=demo.cpp17.surface\n"
        "nonce=nonce_cpp17_bad001\n"
        "attest_kind=none\n";
    auto r_forged = run_envelope(ctx, forged);
    if (r_forged.reply.status != 2 || r_forged.reply.value != 0) {
        std::fprintf(stderr, "forged surface check failed: %u\n", r_forged.reply.status);
        humanymous_native_abi_v1(make_cmd(OP_CLOSE, ctx, 0));
        return 23;
    }
    constexpr std::string_view missing_token =
        "v=1\n"
        "surface=mobile\n"
        "app_id=demo.cpp17.surface\n"
        "nonce=nonce_cpp17_bad002\n"
        "attest_kind=play_integrity\n";
    auto r_missing_tok = run_envelope(ctx, missing_token);
    if (r_missing_tok.reply.status != 2 || r_missing_tok.reply.value != 0) {
        std::fprintf(stderr, "missing attest_token check failed: %u\n", r_missing_tok.reply.status);
        humanymous_native_abi_v1(make_cmd(OP_CLOSE, ctx, 0));
        return 24;
    }

    // 8. Close and use-after-close fail closed with status=3
    auto r_close = humanymous_native_abi_v1(make_cmd(OP_CLOSE, ctx, 0));
    auto r_stale = humanymous_native_abi_v1(make_cmd(OP_ALLOCATE, ctx, 0));
    if (r_close.reply.status != 0 || r_stale.reply.status != 3) {
        std::fprintf(stderr, "close/use-after-close failed: close=%u stale=%u\n",
                     r_close.reply.status, r_stale.reply.status);
        return 25;
    }

    std::printf("{\"surface\":\"c-cpp17\",\"status\":\"passed\",\"cases\":8,\"a11y_preserved\":true,\"bounds_verified\":true}\n");
    return 0;
}
