// Minimal Tier 2A Go cgo Demo Surface for humanymous_native_abi_v1.
// Thin consumer only: zero duplicated scoring or policy logic.
package main

/*
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#ifdef _WIN32
#include <windows.h>
static void* hmn_open(const char* p) { return (void*)LoadLibraryA(p); }
static void* hmn_sym(void* h, const char* s) { return (void*)GetProcAddress((HMODULE)h, s); }
static void  hmn_close(void* h) { FreeLibrary((HMODULE)h); }
#else
#include <dlfcn.h>
static void* hmn_open(const char* p) { return dlopen(p, RTLD_NOW); }
static void* hmn_sym(void* h, const char* s) { return dlsym(h, s); }
static void  hmn_close(void* h) { dlclose(h); }
#endif

typedef struct { uint32_t major, minor, struct_size, reserved; } HmnVersion;
typedef struct {
    HmnVersion version;
    uint32_t operation, flags;
    uint64_t context, buffer, offset, length;
    uint8_t data[32];
} HmnCommand;
typedef struct { uint32_t status, reserved; uint64_t value; } HmnReply;
typedef struct { HmnReply reply; uint8_t data[32]; } HmnResponse;
typedef HmnResponse (*abi_fn_t)(HmnCommand);

static HmnResponse hmn_call(void* fn, HmnCommand cmd) {
    return ((abi_fn_t)fn)(cmd);
}
*/
import "C"
import (
	"fmt"
	"os"
	"unsafe"
)

func makeCmd(op uint32, ctx, buf uint64) C.HmnCommand {
	var c C.HmnCommand
	c.version.major = 1
	c.version.minor = 0
	c.version.struct_size = 16
	c.operation = C.uint32_t(op)
	c.context = C.uint64_t(ctx)
	c.buffer = C.uint64_t(buf)
	return c
}

func runEnvelope(fn unsafe.Pointer, ctx uint64, payload string) C.HmnResponse {
	raw := []byte(payload)
	alloc := makeCmd(3, ctx, 0)
	alloc.length = C.uint64_t(len(raw))
	rAlloc := C.hmn_call(fn, alloc)
	if rAlloc.reply.status != 0 {
		return rAlloc
	}
	buf := uint64(rAlloc.reply.value)
	defer C.hmn_call(fn, makeCmd(4, ctx, buf))
	for off := 0; off < len(raw); {
		chunk := len(raw) - off
		if chunk > 32 {
			chunk = 32
		}
		w := makeCmd(6, ctx, buf)
		w.offset = C.uint64_t(off)
		w.length = C.uint64_t(chunk)
		for i := 0; i < chunk; i++ {
			w.data[i] = C.uint8_t(raw[off+i])
		}
		rw := C.hmn_call(fn, w)
		if rw.reply.status != 0 {
			return rw
		}
		off += chunk
	}
	return C.hmn_call(fn, makeCmd(8, ctx, buf))
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go-demo <path-to-humanymous-native-abi-export-lib>")
		os.Exit(2)
	}
	cPath := C.CString(os.Args[1])
	defer C.free(unsafe.Pointer(cPath))
	lib := C.hmn_open(cPath)
	if lib == nil {
		fmt.Fprintln(os.Stderr, "failed to load native abi library")
		os.Exit(3)
	}
	defer C.hmn_close(lib)
	cSym := C.CString("humanymous_native_abi_v1")
	defer C.free(unsafe.Pointer(cSym))
	fn := C.hmn_sym(lib, cSym)
	if fn == nil {
		fmt.Fprintln(os.Stderr, "missing symbol humanymous_native_abi_v1")
		os.Exit(4)
	}

	rOpen := C.hmn_call(fn, makeCmd(1, 0, 0))
	if rOpen.reply.status != 0 || rOpen.reply.value == 0 {
		fmt.Fprintf(os.Stderr, "open failed: %d\n", rOpen.reply.status)
		os.Exit(5)
	}
	ctx := uint64(rOpen.reply.value)

	rOk := runEnvelope(fn, ctx, "v=1\nsurface=desktop\napp_id=demo.go.surface\nnonce=nonce_go_00000001\nattest_kind=none\naccessibility_active=0\nsensor_samples=8\n")
	if rOk.reply.status != 0 || ((uint64(rOk.reply.value)>>8)&0xff) != 2 {
		fmt.Fprintf(os.Stderr, "valid desktop failed: status=%d\n", rOk.reply.status)
		os.Exit(6)
	}
	rA11y := runEnvelope(fn, ctx, "v=1\nsurface=desktop\napp_id=demo.go.surface\nnonce=nonce_go_a11y0001\nattest_kind=none\naccessibility_active=1\nsensor_samples=0\n")
	if rA11y.reply.status != 0 || ((uint64(rA11y.reply.value)>>16)&1) != 1 {
		fmt.Fprintf(os.Stderr, "a11y check failed: status=%d\n", rA11y.reply.status)
		os.Exit(7)
	}
	rBad := runEnvelope(fn, ctx, "v=1\nsurface=desktop\napp_id=demo.go.surface\nnonce=nonce_go_bad00001\nattest_kind=electron_dual\n")
	if rBad.reply.status != 2 || rBad.reply.value != 0 {
		fmt.Fprintf(os.Stderr, "missing attest_token rejection failed: status=%d\n", rBad.reply.status)
		os.Exit(8)
	}
	rClose := C.hmn_call(fn, makeCmd(2, ctx, 0))
	rStale := C.hmn_call(fn, makeCmd(3, ctx, 0))
	if rClose.reply.status != 0 || rStale.reply.status != 3 {
		fmt.Fprintf(os.Stderr, "close/use-after-close failed: close=%d stale=%d\n", rClose.reply.status, rStale.reply.status)
		os.Exit(9)
	}
	fmt.Println(`{"surface":"go","status":"passed","cases":5,"a11y_preserved":true}`)
}
