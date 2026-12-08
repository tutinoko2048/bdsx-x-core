#include "bdsx_core.h"
#include "handle_table.h"

#include <intrin.h>
#include <malloc.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <limits>
#include <string>
#include <vector>

namespace bdsx {

namespace {

constexpr size_t kMaxByteCopy = 0x7FFFFFFFu;
constexpr size_t kStackStrBytes = 512;
constexpr size_t kStackU16Chars = 256;

// RAII malloc buffer that never calls std::abort() on OOM under _HAS_EXCEPTIONS=0.
template <typename T>
class MallocBuf {
public:
    MallocBuf() noexcept = default;
    ~MallocBuf() noexcept {
        if (ptr_) std::free(ptr_);
    }
    MallocBuf(const MallocBuf&) = delete;
    MallocBuf& operator=(const MallocBuf&) = delete;

    bool alloc(size_t count) noexcept {
        if (ptr_) {
            std::free(ptr_);
            ptr_ = nullptr;
            count_ = 0;
        }
        if (count == 0) return true;
        if (count > (std::numeric_limits<size_t>::max)() / sizeof(T)) return false;
        void* p = std::malloc(count * sizeof(T));
        if (!p) return false;
        ptr_ = static_cast<T*>(p);
        count_ = count;
        return true;
    }

    T* data() noexcept { return ptr_; }
    const T* data() const noexcept { return ptr_; }
    size_t size() const noexcept { return count_; }

private:
    T* ptr_ = nullptr;
    size_t count_ = 0;
};

// ============================================================================
// Pure-POD SEH memory helpers (no C++ objects with destructors in __try frames)
// ============================================================================

template <typename T>
static bool seh_read_pod(const uint8_t* ptr, T* out) noexcept {
    __try {
        std::memcpy(out, ptr, sizeof(T));
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

template <typename T>
static bool seh_write_pod(uint8_t* ptr, T value) noexcept {
    __try {
        std::memcpy(ptr, &value, sizeof(T));
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool seh_memcpy(void* dst, const void* src, size_t n) noexcept {
    __try {
        if (n > 0) std::memcpy(dst, src, n);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool seh_memset(void* dst, int val, size_t n) noexcept {
    __try {
        if (n > 0) std::memset(dst, val, n);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Probes readability of [ptr, ptr + bytes) by touching one byte per 4 KiB page
// plus the exact final byte. Zero syscalls (no VirtualQuery), pure user-mode SEH.
static bool seh_probe_readable(const uint8_t* ptr, size_t bytes, const void** out_fault_addr) noexcept {
    if (bytes == 0) return true;
    uintptr_t start = reinterpret_cast<uintptr_t>(ptr);
    uintptr_t end = start + bytes;
    if (end < start) {
        if (out_fault_addr) *out_fault_addr = ptr;
        return false;
    }
    uintptr_t last = end - 1;
    const uint8_t* cur = ptr;
    __try {
        volatile uint8_t sink = *reinterpret_cast<const volatile uint8_t*>(start);
        (void)sink;
        uintptr_t p = start & ~uintptr_t(4095);
        while (last - p >= 4096) {
            p += 4096;
            cur = reinterpret_cast<const uint8_t*>(p);
            sink = *reinterpret_cast<const volatile uint8_t*>(p);
        }
        cur = reinterpret_cast<const uint8_t*>(last);
        sink = *reinterpret_cast<const volatile uint8_t*>(last);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        if (out_fault_addr) *out_fault_addr = cur;
        return false;
    }
}

static bool seh_strlen8(const char* s, size_t* out_len) noexcept {
    __try {
        *out_len = std::strlen(s);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool seh_strlen16(const char16_t* s, size_t* out_len) noexcept {
    __try {
        size_t n = 0;
        while (s[n] != u'\0') ++n;
        *out_len = n;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool seh_read_varuint32(uint8_t** paddr, uint32_t* out_val, bool* out_overflow) noexcept {
    *out_overflow = false;
    __try {
        uint8_t* p = *paddr;
        uint32_t value = 0;
        for (int shift = 0; shift <= 28; shift += 7) {
            uint8_t b = *p++;
            value |= static_cast<uint32_t>(b & 0x7Fu) << shift;
            if ((b & 0x80u) == 0) {
                *paddr = p;
                *out_val = value;
                return true;
            }
        }
        *paddr = p;
        *out_overflow = true;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool seh_write_varuint32(uint8_t** paddr, uint32_t value) noexcept {
    __try {
        uint8_t* p = *paddr;
        for (;;) {
            if (value > 0x7Fu) {
                *p++ = static_cast<uint8_t>((value & 0x7Fu) | 0x80u);
                value >>= 7;
            } else {
                *p++ = static_cast<uint8_t>(value);
                *paddr = p;
                return true;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool seh_write_varuint64(uint8_t** paddr, uint64_t value) noexcept {
    __try {
        uint8_t* p = *paddr;
        for (;;) {
            if (value > 0x7Fu) {
                *p++ = static_cast<uint8_t>((value & 0x7Fu) | 0x80u);
                value >>= 7;
            } else {
                *p++ = static_cast<uint8_t>(value);
                *paddr = p;
                return true;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool seh_read_varuint_float(uint8_t** paddr, double* out_val) noexcept {
    __try {
        uint8_t* p = *paddr;
        double value = 0.0;
        double shift = 1.0;
        for (;;) {
            uint8_t b = *p++;
            value += static_cast<double>(b & 0x7Fu) * shift;
            if ((b & 0x80u) == 0) {
                *paddr = p;
                *out_val = value;
                return true;
            }
            shift *= 128.0;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool seh_read_varint_float(uint8_t** paddr, double* out_val) noexcept {
    __try {
        uint8_t* p = *paddr;
        uint8_t b = *p++;
        bool minus = (b & 1u) != 0;
        double value = static_cast<double>((b & 0x7Fu) >> 1);
        if ((b & 0x80u) != 0) {
            double shift = 64.0;
            for (;;) {
                b = *p++;
                value += static_cast<double>(b & 0x7Fu) * shift;
                if ((b & 0x80u) == 0) break;
                shift *= 128.0;
            }
        }
        *paddr = p;
        *out_val = minus ? (-value - 1.0) : value;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static int seh_capture_fault_addr_filter(EXCEPTION_POINTERS* ep, const void** out_fault_addr) noexcept {
    if (ep && ep->ExceptionRecord) {
        if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
            ep->ExceptionRecord->NumberParameters >= 2) {
            *out_fault_addr = reinterpret_cast<const void*>(ep->ExceptionRecord->ExceptionInformation[1]);
        } else {
            *out_fault_addr = ep->ExceptionRecord->ExceptionAddress;
        }
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

static bool seh_call_native_ctor(void (*fn)(void*), void* buf, const void** out_fault_addr) noexcept {
    *out_fault_addr = reinterpret_cast<const void*>(fn);
    __try {
        fn(buf);
        return true;
    } __except (seh_capture_fault_addr_filter(GetExceptionInformation(), out_fault_addr)) {
        return false;
    }
}

// Atomic / volatile SEH wrappers
static bool seh_vol_load8(const uint8_t* p, int* out) noexcept {
    __try { *out = __iso_volatile_load8(reinterpret_cast<const volatile char*>(p)); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static bool seh_vol_load16(const uint8_t* p, int* out) noexcept {
    __try { *out = __iso_volatile_load16(reinterpret_cast<const volatile short*>(p)); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static bool seh_vol_load32(const uint8_t* p, int* out) noexcept {
    __try { *out = __iso_volatile_load32(reinterpret_cast<const volatile int*>(p)); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static bool seh_vol_load64(const uint8_t* p, int64_t* out) noexcept {
    __try { *out = __iso_volatile_load64(reinterpret_cast<const volatile long long*>(p)); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static bool seh_vol_store8(uint8_t* p, char v) noexcept {
    __try { __iso_volatile_store8(reinterpret_cast<volatile char*>(p), v); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static bool seh_vol_store16(uint8_t* p, short v) noexcept {
    __try { __iso_volatile_store16(reinterpret_cast<volatile short*>(p), v); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static bool seh_vol_store32(uint8_t* p, int v) noexcept {
    __try { __iso_volatile_store32(reinterpret_cast<volatile int*>(p), v); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static bool seh_vol_store64(uint8_t* p, int64_t v) noexcept {
    __try { __iso_volatile_store64(reinterpret_cast<volatile long long*>(p), v); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static bool seh_inc16(uint8_t* p, int* out) noexcept {
    __try { *out = _InterlockedIncrement16(reinterpret_cast<volatile short*>(p)); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static bool seh_inc32(uint8_t* p, int* out) noexcept {
    __try { *out = _InterlockedIncrement(reinterpret_cast<volatile long*>(p)); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static bool seh_inc64(uint8_t* p, int64_t* out) noexcept {
    __try { *out = _InterlockedIncrement64(reinterpret_cast<volatile long long*>(p)); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static bool seh_dec16(uint8_t* p, int* out) noexcept {
    __try { *out = _InterlockedDecrement16(reinterpret_cast<volatile short*>(p)); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static bool seh_dec32(uint8_t* p, int* out) noexcept {
    __try { *out = _InterlockedDecrement(reinterpret_cast<volatile long*>(p)); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static bool seh_dec64(uint8_t* p, int64_t* out) noexcept {
    __try { *out = _InterlockedDecrement64(reinterpret_cast<volatile long long*>(p)); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static bool seh_cmpxchg8(uint8_t* p, char exch, char cmp, int* out) noexcept {
    __try { *out = _InterlockedCompareExchange8(reinterpret_cast<volatile char*>(p), exch, cmp); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static bool seh_cmpxchg16(uint8_t* p, short exch, short cmp, int* out) noexcept {
    __try { *out = _InterlockedCompareExchange16(reinterpret_cast<volatile short*>(p), exch, cmp); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static bool seh_cmpxchg32(uint8_t* p, long exch, long cmp, int* out) noexcept {
    __try { *out = _InterlockedCompareExchange(reinterpret_cast<volatile long*>(p), exch, cmp); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static bool seh_cmpxchg64(uint8_t* p, int64_t exch, int64_t cmp, int64_t* out) noexcept {
    __try { *out = _InterlockedCompareExchange64(reinterpret_cast<volatile long long*>(p), exch, cmp); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

// ============================================================================
// MSVC x64 Release std::string SSO layout (matching vcstring.h / vcstring.cpp)
// ============================================================================

struct MsvcString {
    static constexpr size_t kBufSize = 16;
    union {
        char buffer[kBufSize];
        char* pointer;
    };
    size_t size;
    size_t capacity;
};
static_assert(sizeof(MsvcString) == 0x20, "MSVC x64 Release std::string is 0x20 bytes");

using MallocFn = void* (*)(size_t);
using FreeFn = void (*)(void*);

static MallocFn g_ucrt_malloc = nullptr;
static FreeFn g_ucrt_free = nullptr;

static void ensure_ucrt() noexcept {
    if (!g_ucrt_malloc) {
        HMODULE h = GetModuleHandleW(L"ucrtbase.dll");
        if (h) {
            g_ucrt_malloc = reinterpret_cast<MallocFn>(GetProcAddress(h, "malloc"));
            g_ucrt_free = reinterpret_cast<FreeFn>(GetProcAddress(h, "free"));
        }
        if (!g_ucrt_malloc) g_ucrt_malloc = &std::malloc;
        if (!g_ucrt_free) g_ucrt_free = &std::free;
    }
}

static void* msvc_string_alloc(size_t bytes) noexcept {
    ensure_ucrt();
    if (bytes >= 0x1000) {
        uintptr_t raw = reinterpret_cast<uintptr_t>(g_ucrt_malloc(bytes + 0x27));
        if (!raw) return nullptr;
        void** aligned = reinterpret_cast<void**>((raw + 0x27) & ~uintptr_t(0x1F));
        aligned[-1] = reinterpret_cast<void*>(raw);
        return aligned;
    }
    return g_ucrt_malloc(bytes);
}

static void msvc_string_free(void* p, size_t capacity) noexcept {
    ensure_ucrt();
    if (capacity + 1 >= 0x1000) {
        p = reinterpret_cast<void**>(p)[-1];
    }
    g_ucrt_free(p);
}

static bool seh_read_msvc_string_meta(const uint8_t* addr, const char** out_data, size_t* out_size) noexcept {
    __try {
        const auto* s = reinterpret_cast<const MsvcString*>(addr);
        *out_size = s->size;
        *out_data = (s->capacity >= MsvcString::kBufSize) ? s->pointer : s->buffer;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool seh_assign_msvc_string(uint8_t* addr, const char* src, size_t nsize) noexcept {
    __try {
        auto* s = reinterpret_cast<MsvcString*>(addr);
        char* dest = nullptr;
        if (nsize > s->capacity) {
            if (s->capacity >= MsvcString::kBufSize) {
                msvc_string_free(s->pointer, s->capacity);
            }
            char* heap = static_cast<char*>(msvc_string_alloc(nsize + 1));
            if (!heap) {
                std::memcpy(s->buffer, "[out of memory]", 16);
                s->capacity = MsvcString::kBufSize - 1;
                s->size = MsvcString::kBufSize - 1;
                return true;
            }
            s->pointer = heap;
            s->capacity = nsize;
            dest = heap;
        } else {
            dest = (s->capacity >= MsvcString::kBufSize) ? s->pointer : s->buffer;
        }
        if (nsize > 0) std::memcpy(dest, src, nsize);
        dest[nsize] = '\0';
        s->size = nsize;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// ============================================================================
// Argument conversion (error-checked, plain-number fast path, D5 & D6)
// ============================================================================

inline bool is_null_or_undef(napi_env env, napi_value v) noexcept {
    if (!v) return true;
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, v, &t) != napi_ok) return true;
    return t == napi_null || t == napi_undefined;
}

static bool seh_check_pointer_magic(const void* raw) noexcept {
    __try {
        return static_cast<const PointerObject*>(raw)->magic == kPointerMagic;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Fast single-N-API-call unwrap: napi_unwrap checks IsObject() internally (no separate
// napi_typeof or napi_check_object_type_tag V8 private-symbol lookup needed). Alignment
// plus zero-cost table-driven SEH magic check guards against foreign addon wraps.
static inline PointerObject* unwrap_pointer_fast(napi_env env, napi_value val) noexcept {
    if (!val) return nullptr;
    void* raw = nullptr;
    if (napi_unwrap(env, val, &raw) != napi_ok || !raw) {
        return nullptr;
    }
    uintptr_t addr = reinterpret_cast<uintptr_t>(raw);
    if (addr < 0x10000u || (addr & (alignof(PointerObject) - 1)) != 0) {
        return nullptr;
    }
    return seh_check_pointer_magic(raw) ? static_cast<PointerObject*>(raw) : nullptr;
}

static __declspec(noinline) bool try_arg_to_int32_slow(napi_env env, napi_value v, int32_t def, int32_t* out) noexcept {
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, v, &t) != napi_ok) return false;
    if (t == napi_undefined || t == napi_null) {
        *out = def;
        return true;
    }
    napi_value num = nullptr;
    if (napi_coerce_to_number(env, v, &num) != napi_ok) return false;
    return napi_get_value_int32(env, num, out) == napi_ok;
}

static __declspec(noinline) bool try_arg_to_uint32_slow(napi_env env, napi_value v, uint32_t def, uint32_t* out) noexcept {
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, v, &t) != napi_ok) return false;
    if (t == napi_undefined || t == napi_null) {
        *out = def;
        return true;
    }
    napi_value num = nullptr;
    if (napi_coerce_to_number(env, v, &num) != napi_ok) return false;
    return napi_get_value_uint32(env, num, out) == napi_ok;
}

static __declspec(noinline) bool try_arg_to_double_slow(napi_env env, napi_value v, double def, double* out) noexcept {
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, v, &t) != napi_ok) return false;
    if (t == napi_undefined || t == napi_null) {
        *out = def;
        return true;
    }
    napi_value num = nullptr;
    if (napi_coerce_to_number(env, v, &num) != napi_ok) return false;
    return napi_get_value_double(env, num, out) == napi_ok;
}

static __declspec(noinline) bool try_arg_to_bool_slow(napi_env env, napi_value v, bool* out) noexcept {
    napi_value bv = nullptr;
    if (napi_coerce_to_bool(env, v, &bv) != napi_ok) return false;
    return napi_get_value_bool(env, bv, out) == napi_ok;
}

inline bool try_arg_to_int32(napi_env env, napi_value v, int32_t def, int32_t* out) noexcept {
    if (!v) {
        *out = def;
        return true;
    }
    if (napi_get_value_int32(env, v, out) == napi_ok) return true;
    return try_arg_to_int32_slow(env, v, def, out);
}

inline bool try_arg_to_uint32(napi_env env, napi_value v, uint32_t def, uint32_t* out) noexcept {
    if (!v) {
        *out = def;
        return true;
    }
    if (napi_get_value_uint32(env, v, out) == napi_ok) return true;
    return try_arg_to_uint32_slow(env, v, def, out);
}

inline bool try_arg_to_double(napi_env env, napi_value v, double def, double* out) noexcept {
    if (!v) {
        *out = def;
        return true;
    }
    if (napi_get_value_double(env, v, out) == napi_ok) return true;
    return try_arg_to_double_slow(env, v, def, out);
}

inline bool try_arg_to_bool(napi_env env, napi_value v, bool def, bool* out) noexcept {
    if (!v) {
        *out = def;
        return true;
    }
    if (napi_get_value_bool(env, v, out) == napi_ok) return true;
    return try_arg_to_bool_slow(env, v, out);
}

// double_to_int64_explicit and double_to_uint64_explicit are defined in bdsx_core.h.

static bool try_arg_to_u16(napi_env env, napi_value v, MallocBuf<char16_t>* out, size_t* out_len) noexcept {
    *out_len = 0;
    if (!v) return true;
    napi_value s = v;
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, v, &t) != napi_ok) return false;
    if (t != napi_string) {
        if (napi_coerce_to_string(env, v, &s) != napi_ok) return false;
    }
    size_t len = 0;
    if (napi_get_value_string_utf16(env, s, nullptr, 0, &len) != napi_ok) return false;
    if (len == 0) return true;
    if (!out->alloc(len + 1)) {
        throw_range_error(env, "Out of memory");
        return false;
    }
    if (napi_get_value_string_utf16(env, s, out->data(), len + 1, &len) != napi_ok) return false;
    *out_len = len;
    return true;
}

static bool try_arg_to_utf8(napi_env env, napi_value v, MallocBuf<char>* out, size_t* out_len) noexcept {
    *out_len = 0;
    if (!v) return true;
    napi_value s = v;
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, v, &t) != napi_ok) return false;
    if (t != napi_string) {
        if (napi_coerce_to_string(env, v, &s) != napi_ok) return false;
    }
    size_t len = 0;
    if (napi_get_value_string_utf8(env, s, nullptr, 0, &len) != napi_ok) return false;
    if (len == 0) return true;
    if (!out->alloc(len + 1)) {
        throw_range_error(env, "Out of memory");
        return false;
    }
    if (napi_get_value_string_utf8(env, s, out->data(), len + 1, &len) != napi_ok) return false;
    *out_len = len;
    return true;
}

static bool try_make64_from_args(napi_env env, int32_t low, napi_value high_val, int64_t* out) noexcept {
    if (!high_val) {
        *out = static_cast<int64_t>(low);
        return true;
    }
    int32_t high = 0;
    if (napi_get_value_int32(env, high_val, &high) != napi_ok) {
        napi_valuetype t = napi_undefined;
        if (napi_typeof(env, high_val, &t) != napi_ok) return false;
        if (t == napi_undefined || t == napi_null) {
            *out = static_cast<int64_t>(low);
            return true;
        }
        napi_value num = nullptr;
        if (napi_coerce_to_number(env, high_val, &num) != napi_ok) return false;
        if (napi_get_value_int32(env, num, &high) != napi_ok) return false;
    }
    uint64_t u = static_cast<uint64_t>(static_cast<uint32_t>(low)) |
                 (static_cast<uint64_t>(static_cast<uint32_t>(high)) << 32);
    *out = static_cast<int64_t>(u);
    return true;
}

static int64_t decode_bin64(const char16_t* data, size_t n_words) noexcept {
    if (n_words == 0 || !data) return 0;
    uint64_t v = 0;
    size_t copy_bytes = std::min<size_t>(n_words * 2, 8);
    std::memcpy(&v, data, copy_bytes);
    return static_cast<int64_t>(v);
}

static napi_value encode_bin64(napi_env env, uint64_t val) {
    char16_t words[4];
    std::memcpy(words, &val, 8);
    napi_value out = nullptr;
    napi_create_string_utf16(env, words, 4, &out);
    return out;
}

// ============================================================================
// Encoding validation & safe string/buffer helpers (D2, D7, D8, S4)
// ============================================================================

inline bool is_text_encoding(int32_t enc) noexcept {
    return enc == Encoding::kUtf8 || enc == Encoding::kNone || enc == Encoding::kAnsi;
}

inline bool is_string_method_encoding(int32_t enc) noexcept {
    return enc >= Encoding::kUtf16 && enc <= Encoding::kAnsi;
}

inline bool is_cxx_string_encoding(int32_t enc) noexcept {
    return enc == Encoding::kBuffer || is_text_encoding(enc);
}

static napi_value throw_invalid_encoding(napi_env env, int32_t encoding) {
    char msg[64];
    std::snprintf(msg, sizeof(msg), "Unsupported encoding: %d", encoding);
    return throw_type_error(env, msg);
}

static bool try_encode_text_bytes(napi_env env, napi_value v, int32_t encoding,
                                  MallocBuf<char>* out, size_t* out_len) noexcept {
    *out_len = 0;
    if (!is_text_encoding(encoding)) {
        throw_invalid_encoding(env, encoding);
        return false;
    }
    if (!v) return true;
    if (encoding == Encoding::kUtf8) {
        return try_arg_to_utf8(env, v, out, out_len);
    }
    MallocBuf<char16_t> u16;
    size_t u16_len = 0;
    if (!try_arg_to_u16(env, v, &u16, &u16_len)) return false;
    if (u16_len == 0) return true;
    if (encoding == Encoding::kNone) {
        if (!out->alloc(u16_len)) {
            throw_range_error(env, "Out of memory");
            return false;
        }
        const char16_t* src = u16.data();
        char* dst = out->data();
        for (size_t i = 0; i < u16_len; ++i) {
            dst[i] = static_cast<char>(src[i] & 0xFFu);
        }
        *out_len = u16_len;
        return true;
    }
    // Encoding::kAnsi (CP_ACP)
    if (u16_len > static_cast<size_t>((std::numeric_limits<int>::max)())) {
        throw_range_error(env, "String too large for ANSI conversion");
        return false;
    }
    int needed = WideCharToMultiByte(CP_ACP, 0, reinterpret_cast<LPCWCH>(u16.data()),
                                     static_cast<int>(u16_len), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return true;
    if (!out->alloc(static_cast<size_t>(needed))) {
        throw_range_error(env, "Out of memory");
        return false;
    }
    WideCharToMultiByte(CP_ACP, 0, reinterpret_cast<LPCWCH>(u16.data()),
                        static_cast<int>(u16_len), out->data(), needed, nullptr, nullptr);
    *out_len = static_cast<size_t>(needed);
    return true;
}

static napi_value decode_bytes_to_js_string(napi_env env, const char* data, size_t len, int32_t encoding) {
    napi_value out = nullptr;
    if (encoding == Encoding::kUtf8) {
        napi_create_string_utf8(env, data ? data : "", len, &out);
        return out;
    }
    if (len == 0) {
        napi_create_string_utf16(env, u"", 0, &out);
        return out;
    }
    if (encoding == Encoding::kNone) {
        // D8: Latin-1 (zero-extended bytes 0x00..0xFF). Use stack buffer for short strings.
        if (len <= kStackStrBytes) {
            char16_t stack_u16[kStackStrBytes];
            for (size_t i = 0; i < len; ++i) {
                stack_u16[i] = static_cast<char16_t>(static_cast<uint8_t>(data[i]));
            }
            napi_create_string_utf16(env, stack_u16, len, &out);
            return out;
        }
        MallocBuf<char16_t> u16;
        if (!u16.alloc(len)) return throw_range_error(env, "Out of memory");
        char16_t* dst = u16.data();
        for (size_t i = 0; i < len; ++i) {
            dst[i] = static_cast<char16_t>(static_cast<uint8_t>(data[i]));
        }
        napi_create_string_utf16(env, dst, len, &out);
        return out;
    }
    if (encoding == Encoding::kAnsi) {
        if (len > static_cast<size_t>((std::numeric_limits<int>::max)())) {
            return throw_range_error(env, "String too large for ANSI conversion");
        }
        int needed = MultiByteToWideChar(CP_ACP, 0, data, static_cast<int>(len), nullptr, 0);
        if (needed <= 0) {
            napi_create_string_utf16(env, u"", 0, &out);
            return out;
        }
        if (static_cast<size_t>(needed) <= kStackStrBytes) {
            char16_t stack_u16[kStackStrBytes];
            MultiByteToWideChar(CP_ACP, 0, data, static_cast<int>(len),
                                reinterpret_cast<LPWSTR>(stack_u16), needed);
            napi_create_string_utf16(env, stack_u16, static_cast<size_t>(needed), &out);
            return out;
        }
        MallocBuf<char16_t> u16;
        if (!u16.alloc(static_cast<size_t>(needed))) return throw_range_error(env, "Out of memory");
        MultiByteToWideChar(CP_ACP, 0, data, static_cast<int>(len),
                            reinterpret_cast<LPWSTR>(u16.data()), needed);
        napi_create_string_utf16(env, u16.data(), static_cast<size_t>(needed), &out);
        return out;
    }
    return throw_invalid_encoding(env, encoding);
}

// Reads [src, src + len) safely (stack buffer for short strings; page-probe before malloc for large ones).
static napi_value read_bytes_to_js_string(napi_env env, const char* src, size_t len, int32_t encoding) {
    if (!is_text_encoding(encoding)) return throw_invalid_encoding(env, encoding);
    if (len == 0) {
        napi_value out = nullptr;
        napi_create_string_utf8(env, "", 0, &out);
        return out;
    }
    if (len <= kStackStrBytes) {
        char stack_buf[kStackStrBytes];
        if (!seh_memcpy(stack_buf, src, len)) {
            return throw_access_violation(env, src);
        }
        return decode_bytes_to_js_string(env, stack_buf, len, encoding);
    }
    if (len > kMaxByteCopy) {
        return throw_range_error(env, "String length exceeds 0x7FFFFFFF");
    }
    const void* fault_addr = src;
    if (!seh_probe_readable(reinterpret_cast<const uint8_t*>(src), len, &fault_addr)) {
        return throw_access_violation(env, fault_addr);
    }
    MallocBuf<char> tmp;
    if (!tmp.alloc(len)) return throw_range_error(env, "Out of memory");
    if (!seh_memcpy(tmp.data(), src, len)) {
        return throw_access_violation(env, src);
    }
    return decode_bytes_to_js_string(env, tmp.data(), len, encoding);
}

// Reads [src, src + words * 2) safely into a UTF-16 JS string (stack buffer for short strings; page-probe before malloc).
static napi_value read_u16_to_js_string(napi_env env, const char16_t* src, size_t words) {
    if (words == 0) {
        napi_value out = nullptr;
        napi_create_string_utf16(env, u"", 0, &out);
        return out;
    }
    if (words <= kStackU16Chars) {
        char16_t stack_buf[kStackU16Chars];
        if (!seh_memcpy(stack_buf, src, words * sizeof(char16_t))) {
            return throw_access_violation(env, src);
        }
        napi_value out = nullptr;
        napi_create_string_utf16(env, stack_buf, words, &out);
        return out;
    }
    if (words > kMaxByteCopy / sizeof(char16_t)) {
        return throw_range_error(env, "UTF-16 string length exceeds maximum allowed size");
    }
    size_t bytes = words * sizeof(char16_t);
    const void* fault_addr = src;
    if (!seh_probe_readable(reinterpret_cast<const uint8_t*>(src), bytes, &fault_addr)) {
        return throw_access_violation(env, fault_addr);
    }
    MallocBuf<char16_t> tmp;
    if (!tmp.alloc(words)) return throw_range_error(env, "Out of memory");
    if (!seh_memcpy(tmp.data(), src, bytes)) {
        return throw_access_violation(env, src);
    }
    napi_value out = nullptr;
    napi_create_string_utf16(env, tmp.data(), words, &out);
    return out;
}

static napi_value make_uint8array_copy(napi_env env, const uint8_t* src, size_t bytes) {
    if (bytes > kMaxByteCopy) {
        return throw_range_error(env, "Buffer size exceeds 0x7FFFFFFF");
    }
    if (bytes > 0) {
        const void* fault_addr = src;
        if (!seh_probe_readable(src, bytes, &fault_addr)) {
            return throw_access_violation(env, fault_addr);
        }
    }
    void* ab_data = nullptr;
    napi_value ab = nullptr;
    if (napi_create_arraybuffer(env, bytes, &ab_data, &ab) != napi_ok) return nullptr;
    if (bytes > 0) {
        if (!seh_memcpy(ab_data, src, bytes)) {
            return throw_access_violation(env, src);
        }
    }
    napi_value ta = nullptr;
    if (napi_create_typedarray(env, napi_uint8_array, bytes, ab, 0, &ta) != napi_ok) return nullptr;
    return ta;
}

static bool try_arg_to_buffer_size(napi_env env, napi_value v, size_t* out_bytes) noexcept {
    double d = 0.0;
    if (!try_arg_to_double(env, v, 0.0, &d)) return false;
    if (!std::isfinite(d) || d < 0.0) {
        throw_range_error(env, "Invalid buffer size");
        return false;
    }
    if (d > static_cast<double>(kMaxByteCopy)) {
        throw_range_error(env, "Buffer size exceeds 0x7FFFFFFF");
        return false;
    }
    *out_bytes = static_cast<size_t>(d);
    return true;
}

// ============================================================================
// PointerObject lifetime
// ============================================================================
//
// Node calls the finalizer of a wrapped object from the event loop, never from the collector. One
// long synchronous loop therefore piles up the native part of every pointer object it drops: about
// 200 bytes each, plus the buffer of those that own one. Letting finalizers run in the collector
// (the experimental Node-API version) is not an option: Node 22 aborts the process when one of them
// runs while the exception of a native function is on its way to JS.
//
// So the core polls as well. A pointer object without a native destructor is wrapped with a weak
// reference that the core keeps, and whenever one is created, two earlier ones are looked at:
//   - collected, owns nothing: released at once (deleting the reference cancels its finalizer)
//   - collected, owns a buffer: left to its finalizer as before, unless more than kDeadOwnedLimit
//     bytes wait that way; then the oldest are released at once
// What polling has not released, the finalizer releases from the event loop. A pointer object with
// a native destructor is never polled, because the destructor may be a JS callback.
//
// Two polls for each creation keep the number of collected but unnoticed pointer objects below the
// number of live ones plus those created since the last collection.
//
// None of this runs during a collection, and the native part is released only after the JS object
// was collected, so no native function can still be using it.

// PointerObject::track_state
constexpr uint32_t kTrackNone = 0; // only the finalizer releases it
constexpr uint32_t kTrackRing = 1; // in PointerTracker::ring, track_slot is the index
constexpr uint32_t kTrackDead = 2; // in PointerTracker::dead, track_slot - dead_base is the index

constexpr size_t kDeadOwnedLimit = 64u * 1024u * 1024u;
// Rough native cost of a waiting pointer object besides its buffer: the PointerObject, Node's
// reference and queue entry, heap headers.
constexpr size_t kDeadOwnedOverhead = 256;
constexpr int kPollPerCreation = 2;

struct TrackedPointer {
    napi_ref ref;
    PointerObject* obj;
};

struct DeadOwned {
    napi_ref ref;
    PointerObject* obj; // nullptr once its finalizer released it
    size_t cost;
};

struct PointerTracker {
    std::vector<TrackedPointer> ring; // not known to be collected
    size_t cursor = 0;
    std::deque<DeadOwned> dead; // collected, owning a buffer, waiting for the finalizer; oldest first
    uint64_t dead_base = 0;     // track_slot of dead.front()
    size_t dead_bytes = 0;
};

// The core lives in one environment (addon.cpp), so only the JS thread comes here.
// Never destroyed: Node may still call a finalizer while the process exits.
static PointerTracker& g_tracker = *new PointerTracker;

static void release_pointer_object(PointerObject* obj) {
    if (obj->owned_buf) {
        if (obj->dtor_fn) {
            obj->dtor_fn(obj->owned_buf);
        }
        _aligned_free(obj->owned_buf);
        obj->owned_buf = nullptr;
    }
    delete obj;
}

static void tracker_ring_remove(PointerTracker& t, size_t index) noexcept {
    const TrackedPointer last = t.ring.back();
    t.ring.pop_back();
    if (index < t.ring.size()) {
        t.ring[index] = last;
        last.obj->track_slot = index;
    }
}

// Called by Node from the event loop or when the environment is torn down.
void pointer_finalizer(napi_env env, void* finalize_data, void* /*finalize_hint*/) {
    auto* obj = static_cast<PointerObject*>(finalize_data);
    if (!obj) return;
    PointerTracker& t = g_tracker;
    napi_ref ref = nullptr;
    if (obj->track_state == kTrackRing) {
        const size_t index = static_cast<size_t>(obj->track_slot);
        ref = t.ring[index].ref;
        tracker_ring_remove(t, index);
    } else if (obj->track_state == kTrackDead) {
        DeadOwned& slot = t.dead[static_cast<size_t>(obj->track_slot - t.dead_base)];
        ref = slot.ref;
        t.dead_bytes -= slot.cost;
        slot.obj = nullptr;
        while (!t.dead.empty() && t.dead.front().obj == nullptr) {
            t.dead.pop_front();
            ++t.dead_base;
        }
    }
    obj->track_state = kTrackNone;
    // The reference of a tracked object belongs to the core; Node expects it to be deleted here.
    if (ref) napi_delete_reference(env, ref);
    release_pointer_object(obj);
}

static void tracker_poll(napi_env env, PointerTracker& t) {
    for (int i = 0; i < kPollPerCreation && !t.ring.empty(); ++i) {
        if (t.cursor >= t.ring.size()) t.cursor = 0;
        const TrackedPointer e = t.ring[t.cursor];
        napi_value alive = nullptr;
        if (napi_get_reference_value(env, e.ref, &alive) != napi_ok || alive != nullptr) {
            ++t.cursor;
            continue;
        }
        // The entry that moves into the gap is the newest one and almost certainly alive: it is
        // looked at on the next lap. Looking at it now would waste every second poll, and the
        // ring would never shrink.
        tracker_ring_remove(t, t.cursor);
        ++t.cursor;
        if (!e.obj->owned_buf) {
            napi_delete_reference(env, e.ref);
            delete e.obj;
            continue;
        }
        const size_t cost = e.obj->owned_size + kDeadOwnedOverhead;
        e.obj->track_state = kTrackDead;
        e.obj->track_slot = t.dead_base + t.dead.size();
        t.dead.push_back({e.ref, e.obj, cost});
        t.dead_bytes += cost;
        while (t.dead_bytes > kDeadOwnedLimit && !t.dead.empty()) {
            const DeadOwned oldest = t.dead.front();
            t.dead.pop_front();
            ++t.dead_base;
            if (!oldest.obj) continue;
            t.dead_bytes -= oldest.cost;
            napi_delete_reference(env, oldest.ref);
            release_pointer_object(oldest.obj); // it has no native destructor: this only frees memory
        }
    }
}

// On failure the caller still owns the buffer it allocated and releases it itself.
// Nothing here runs JS, so a construction cannot fail half-way near the stack limit. The #p brand
// that the scalar accessors read is put on by their shim at its first call (kPtrBrandScript).
static napi_status wrap_pointer_object(napi_env env, napi_value js_obj, PointerObject* native_obj) {
    const bool tracked = native_obj->dtor_fn == nullptr;
    napi_ref ref = nullptr;
    napi_status st = napi_wrap(env, js_obj, native_obj, pointer_finalizer, nullptr, tracked ? &ref : nullptr);
    if (st != napi_ok) {
        delete native_obj;
        bool pending = false;
        if (napi_is_exception_pending(env, &pending) != napi_ok || !pending) {
            napi_throw_error(env, nullptr, "Failed to initialize a pointer object");
        }
        return st;
    }
    if (tracked) {
        PointerTracker& t = g_tracker;
        tracker_poll(env, t);
        native_obj->track_state = kTrackRing;
        native_obj->track_slot = t.ring.size();
        t.ring.push_back({ref, native_obj});
    }
    return st;
}

// For the accessor shims: the External that stands for a pointer object.
static napi_value ptr_ext_of(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1] = {nullptr};
    napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
    PointerObject* obj = argc >= 1 ? unwrap_pointer_fast(env, argv[0]) : nullptr;
    if (!obj) return throw_type_error(env, "this is not a pointer object");
    napi_value ext = nullptr;
    if (napi_create_external(env, obj, nullptr, nullptr, &ext) != napi_ok) return nullptr;
    return ext;
}

// Identifies the internal form of the NativePointer constructor (see ctor_native_pointer). JS code
// outside the brand script cannot get hold of the External that carries this address.
static const char kMakeTokenTag = 0;

static bool is_make_token(napi_env env, napi_value v) noexcept {
    void* raw = nullptr;
    return napi_get_value_external(env, v, &raw) == napi_ok && raw == &kMakeTokenTag;
}

// D4: Validate constructor and always throw TypeError on non-constructor / non-pointer classes.
static bool validate_ctor_arg(napi_env env, napi_value cls, const char* err_msg) noexcept {
    napi_valuetype t = napi_undefined;
    if (!cls || napi_typeof(env, cls, &t) != napi_ok || t != napi_function) {
        throw_type_error(env, err_msg);
        return false;
    }
    return true;
}

static napi_value construct_pointer_as(napi_env env, napi_value cls, const void* addr, const char* err_msg) {
    if (!validate_ctor_arg(env, cls, err_msg)) return nullptr;
    napi_value inst = nullptr;
    napi_status st = napi_new_instance(env, cls, 0, nullptr, &inst);
    if (st != napi_ok) {
        bool pending = false;
        if (napi_is_exception_pending(env, &pending) == napi_ok && pending) {
            return nullptr;
        }
        return throw_type_error(env, err_msg);
    }
    PointerObject* p = unwrap_pointer(env, inst);
    if (!p) {
        return throw_type_error(env, err_msg);
    }
    p->address = const_cast<uint8_t*>(static_cast<const uint8_t*>(addr));
    return inst;
}

// D10: Fast receiver checks using inlined unwrap_pointer_fast + PointerObject::flags.
#define REQUIRE_THIS_VOID(var) \
    PointerObject* var = unwrap_pointer_fast(env, this_arg); \
    if (!var) return throw_type_error(env, "this is not VoidPointer")

// StaticPointer subclasses have PointerKind in [Static(1), Native(4)] (Void=0 and MultiThreadQueue=5 excluded).
#define REQUIRE_THIS_STATIC(var) \
    PointerObject* var = unwrap_pointer_fast(env, this_arg); \
    if (!var || static_cast<uint32_t>(var->flags - static_cast<uint64_t>(PointerKind::Static)) > 3u) \
        return throw_type_error(env, "this is not StaticPointer")

#define REQUIRE_THIS_NATIVE(var) \
    PointerObject* var = unwrap_pointer_fast(env, this_arg); \
    if (!var || var->flags != static_cast<uint64_t>(PointerKind::Native)) \
        return throw_type_error(env, "this is not NativePointer")

// ============================================================================
// VoidPointer methods
// ============================================================================

napi_value ctor_void_pointer(napi_env env, napi_callback_info info) {
    napi_value new_target = nullptr;
    napi_get_new_target(env, info, &new_target);
    if (!new_target) return throw_type_error(env, "VoidPointer constructor requires 'new'");

    size_t argc = 1;
    napi_value argv[1] = {nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);

    uint8_t* addr = nullptr;
    if (argc >= 1) {
        if (PointerObject* other = unwrap_pointer(env, argv[0])) {
            addr = other->address;
        }
    }

    auto* obj = new PointerObject{kPointerMagic, static_cast<uint64_t>(PointerKind::Void), addr, nullptr, nullptr, 0};
    if (wrap_pointer_object(env, this_arg, obj) != napi_ok) return nullptr;
    return this_arg;
}

napi_value vp_get_address_low(napi_env env, napi_callback_info info) {
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, nullptr, nullptr, &this_arg, nullptr);
    REQUIRE_THIS_VOID(self);
    int32_t low = static_cast<int32_t>(static_cast<uint32_t>(reinterpret_cast<uintptr_t>(self->address)));
    napi_value out = nullptr;
    napi_create_int32(env, low, &out);
    return out;
}

napi_value vp_get_address_high(napi_env env, napi_callback_info info) {
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, nullptr, nullptr, &this_arg, nullptr);
    REQUIRE_THIS_VOID(self);
    int32_t high = static_cast<int32_t>(static_cast<uint32_t>(reinterpret_cast<uintptr_t>(self->address) >> 32));
    napi_value out = nullptr;
    napi_create_int32(env, high, &out);
    return out;
}

napi_value vp_get_address_bin(napi_env env, napi_callback_info info) {
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, nullptr, nullptr, &this_arg, nullptr);
    REQUIRE_THIS_VOID(self);
    return encode_bin64(env, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(self->address)));
}

napi_value vp_get_address_as_float(napi_env env, napi_callback_info info) {
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, nullptr, nullptr, &this_arg, nullptr);
    REQUIRE_THIS_VOID(self);
    double d = static_cast<double>(reinterpret_cast<intptr_t>(self->address));
    napi_value out = nullptr;
    napi_create_double(env, d, &out);
    return out;
}

napi_value vp_address_of_this(napi_env env, napi_callback_info info) {
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, nullptr, nullptr, &this_arg, nullptr);
    REQUIRE_THIS_VOID(self);
    return make_native_pointer(env, &self->address);
}

napi_value vp_equals(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1] = {nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_VOID(self);
    PointerObject* other = argc >= 1 ? unwrap_pointer(env, argv[0]) : nullptr;
    bool eq = other ? (self->address == other->address) : (self->address == nullptr);
    napi_value out = nullptr;
    napi_get_boolean(env, eq, &out);
    return out;
}

// add, sub, addBin and subBin are shims of the brand script that construct the result from JS:
// new NativePointer(token, this, mode, ...) (see ctor_native_pointer). Constructing it from C++
// costs one more transition into JS and back.

napi_value vp_subptr(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1] = {nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_VOID(self);
    PointerObject* other = argc >= 1 ? unwrap_pointer(env, argv[0]) : nullptr;
    if (!other) return throw_type_error(env, "argument must be *Pointer");
    int32_t diff = static_cast<int32_t>(self->address - other->address);
    napi_value out = nullptr;
    napi_create_int32(env, diff, &out);
    return out;
}

napi_value vp_as(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1] = {nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_VOID(self);
    if (argc < 1) return throw_type_error(env, "*Pointer class required");
    return construct_pointer_as(env, argv[0], self->address, "*Pointer class required");
}

napi_value vp_add_as(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3] = {nullptr, nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_VOID(self);
    if (argc < 1 || !validate_ctor_arg(env, argv[0], "*Pointer class required")) return nullptr;
    int32_t low = 0;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &low)) return nullptr;
    int64_t delta = 0;
    if (!try_make64_from_args(env, low, argc >= 3 ? argv[2] : nullptr, &delta)) return nullptr;
    return construct_pointer_as(env, argv[0], self->address + delta, "*Pointer class required");
}

napi_value vp_sub_as(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3] = {nullptr, nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_VOID(self);
    if (argc < 1 || !validate_ctor_arg(env, argv[0], "*Pointer class required")) return nullptr;
    int32_t low = 0;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &low)) return nullptr;
    int64_t delta = 0;
    if (!try_make64_from_args(env, low, argc >= 3 ? argv[2] : nullptr, &delta)) return nullptr;
    return construct_pointer_as(env, argv[0], self->address - delta, "*Pointer class required");
}

napi_value vp_add_bin_as(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_VOID(self);
    if (argc < 1 || !validate_ctor_arg(env, argv[0], "*Pointer class required")) return nullptr;
    int64_t delta = 0;
    if (argc >= 2) {
        MallocBuf<char16_t> s;
        size_t slen = 0;
        if (!try_arg_to_u16(env, argv[1], &s, &slen)) return nullptr;
        delta = decode_bin64(s.data(), slen);
    }
    return construct_pointer_as(env, argv[0], self->address + delta, "*Pointer class required");
}

napi_value vp_sub_bin_as(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_VOID(self);
    if (argc < 1 || !validate_ctor_arg(env, argv[0], "*Pointer class required")) return nullptr;
    int64_t delta = 0;
    if (argc >= 2) {
        MallocBuf<char16_t> s;
        size_t slen = 0;
        if (!try_arg_to_u16(env, argv[1], &s, &slen)) return nullptr;
        delta = decode_bin64(s.data(), slen);
    }
    return construct_pointer_as(env, argv[0], self->address - delta, "*Pointer class required");
}

napi_value vp_is_null(napi_env env, napi_callback_info info) {
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, nullptr, nullptr, &this_arg, nullptr);
    REQUIRE_THIS_VOID(self);
    napi_value out = nullptr;
    napi_get_boolean(env, self->address == nullptr, &out);
    return out;
}

napi_value vp_is_not_null(napi_env env, napi_callback_info info) {
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, nullptr, nullptr, &this_arg, nullptr);
    REQUIRE_THIS_VOID(self);
    napi_value out = nullptr;
    napi_get_boolean(env, self->address != nullptr, &out);
    return out;
}

napi_value vp_to_string(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1] = {nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_VOID(self);
    if (argc == 0 || is_null_or_undef(env, argv[0])) {
        uint64_t val = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(self->address));
        char buf[24];
        std::snprintf(buf, sizeof(buf), "0x%016llX", static_cast<unsigned long long>(val));
        napi_value out = nullptr;
        napi_create_string_utf8(env, buf, NAPI_AUTO_LENGTH, &out);
        return out;
    }
    int32_t radix = 0;
    if (!try_arg_to_int32(env, argv[0], 0, &radix)) return nullptr;
    if (radix < 2 || radix > 36) {
        char msg[64];
        std::snprintf(msg, sizeof(msg), "Invalid radix: %d", radix);
        return throw_range_error(env, msg);
    }
    uint64_t val = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(self->address));
    static constexpr char kDigits[] = "0123456789abcdefghijklmnopqrstuvwxyz";
    char buf[72];
    int pos = sizeof(buf) - 1;
    buf[pos] = '\0';
    if (val == 0) {
        buf[--pos] = '0';
    } else {
        while (val > 0) {
            buf[--pos] = kDigits[val % static_cast<uint64_t>(radix)];
            val /= static_cast<uint64_t>(radix);
        }
    }
    napi_value out = nullptr;
    napi_create_string_utf8(env, buf + pos, NAPI_AUTO_LENGTH, &out);
    return out;
}

// VoidPointer static factories (D4)
static napi_value static_new_this_pointer(napi_env env, napi_value this_ctor, const void* addr) {
    return construct_pointer_as(env, this_ctor, addr, "this is not a *Pointer constructor");
}

napi_value vp_from_address(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {nullptr, nullptr};
    napi_value this_ctor = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_ctor, nullptr);
    if (!validate_ctor_arg(env, this_ctor, "this is not a *Pointer constructor")) return nullptr;
    int32_t low_i = 0, high_i = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &low_i)) return nullptr;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &high_i)) return nullptr;
    uint32_t low = static_cast<uint32_t>(low_i);
    uint32_t high = static_cast<uint32_t>(high_i);
    uintptr_t addr = (static_cast<uintptr_t>(high) << 32) | static_cast<uintptr_t>(low);
    return static_new_this_pointer(env, this_ctor, reinterpret_cast<const void*>(addr));
}

napi_value vp_from_address_bin(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1] = {nullptr};
    napi_value this_ctor = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_ctor, nullptr);
    if (!validate_ctor_arg(env, this_ctor, "this is not a *Pointer constructor")) return nullptr;
    int64_t addr = 0;
    if (argc >= 1) {
        MallocBuf<char16_t> s;
        size_t slen = 0;
        if (!try_arg_to_u16(env, argv[0], &s, &slen)) return nullptr;
        addr = decode_bin64(s.data(), slen);
    }
    return static_new_this_pointer(env, this_ctor, reinterpret_cast<const void*>(static_cast<uintptr_t>(addr)));
}

napi_value vp_from_address_buffer(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1] = {nullptr};
    napi_value this_ctor = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_ctor, nullptr);
    if (!validate_ctor_arg(env, this_ctor, "this is not a *Pointer constructor")) return nullptr;
    uint8_t* data = nullptr;
    size_t len = 0;
    if (argc >= 1) {
        extract_bufferable(env, argv[0], &data, &len);
    }
    return static_new_this_pointer(env, this_ctor, data);
}

napi_value vp_from_address_string(napi_env env, napi_callback_info) {
    return throw_error(env, "VoidPointer.fromAddressString is not supported on V8 (JS strings are movable; use AllocatedPointer.fromString)");
}

napi_value vp_from_address_float(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1] = {nullptr};
    napi_value this_ctor = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_ctor, nullptr);
    if (!validate_ctor_arg(env, this_ctor, "this is not a *Pointer constructor")) return nullptr;
    double d = NAN;
    if (argc >= 1 && !try_arg_to_double(env, argv[0], NAN, &d)) return nullptr;
    int64_t addr = double_to_int64_explicit(d);
    return static_new_this_pointer(env, this_ctor, reinterpret_cast<const void*>(static_cast<uintptr_t>(addr)));
}

// ============================================================================
// StaticPointer methods
// ============================================================================

napi_value ctor_static_pointer(napi_env env, napi_callback_info info) {
    napi_value new_target = nullptr;
    napi_get_new_target(env, info, &new_target);
    if (!new_target) return throw_type_error(env, "StaticPointer constructor requires 'new'");

    size_t argc = 1;
    napi_value argv[1] = {nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);

    uint8_t* addr = nullptr;
    if (argc >= 1) {
        if (PointerObject* other = unwrap_pointer(env, argv[0])) {
            addr = other->address;
        }
    }
    auto* obj = new PointerObject{kPointerMagic, static_cast<uint64_t>(PointerKind::Static), addr, nullptr, nullptr, 0};
    if (wrap_pointer_object(env, this_arg, obj) != napi_ok) return nullptr;
    return this_arg;
}

// Fast External-based scalar accessors invoked through the ES #p private-field
// wrapper (eliminates V8 Object::GetPrivate inside napi_unwrap on every call).
#define REQUIRE_EXT_STATIC(var, arg0) \
    void* var##_raw = nullptr; \
    if (napi_get_value_external(env, (arg0), &var##_raw) != napi_ok || !var##_raw) \
        return throw_type_error(env, "this is not StaticPointer"); \
    auto* var = static_cast<PointerObject*>(var##_raw); \
    if (var->magic != kPointerMagic || \
        static_cast<uint32_t>(var->flags - static_cast<uint64_t>(PointerKind::Static)) > 3u) \
        return throw_type_error(env, "this is not StaticPointer")

#define REQUIRE_EXT_NATIVE(var, arg0) \
    void* var##_raw = nullptr; \
    if (napi_get_value_external(env, (arg0), &var##_raw) != napi_ok || !var##_raw) \
        return throw_type_error(env, "this is not NativePointer"); \
    auto* var = static_cast<PointerObject*>(var##_raw); \
    if (var->magic != kPointerMagic || var->flags != static_cast<uint64_t>(PointerKind::Native)) \
        return throw_type_error(env, "this is not NativePointer")

template <typename T>
static napi_value sp_get_scalar_ext(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
    if (argc < 1) return throw_type_error(env, "this is not StaticPointer");
    REQUIRE_EXT_STATIC(self, argv[0]);
    int32_t offset = 0;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &offset)) return nullptr;
    const uint8_t* p = self->address + offset;
    T val{};
    if (!seh_read_pod(p, &val)) return throw_access_violation(env, p);

    napi_value out = nullptr;
    if constexpr (std::is_same_v<T, bool>) {
        napi_get_boolean(env, val, &out);
    } else if constexpr (std::is_same_v<T, uint8_t> || std::is_same_v<T, uint16_t> || std::is_same_v<T, uint32_t>) {
        napi_create_uint32(env, static_cast<uint32_t>(val), &out);
    } else if constexpr (std::is_same_v<T, int8_t> || std::is_same_v<T, int16_t> || std::is_same_v<T, int32_t>) {
        napi_create_int32(env, static_cast<int32_t>(val), &out);
    } else {
        napi_create_double(env, static_cast<double>(val), &out);
    }
    return out;
}

template <typename T>
static napi_value sp_set_scalar_ext(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
    if (argc < 1) return throw_type_error(env, "this is not StaticPointer");
    REQUIRE_EXT_STATIC(self, argv[0]);
    T val{};
    if constexpr (std::is_same_v<T, bool>) {
        if (argc >= 2 && !try_arg_to_bool(env, argv[1], false, &val)) return nullptr;
    } else if constexpr (std::is_same_v<T, uint8_t> || std::is_same_v<T, uint16_t> || std::is_same_v<T, uint32_t>) {
        uint32_t tmp = 0;
        if (argc >= 2 && !try_arg_to_uint32(env, argv[1], 0, &tmp)) return nullptr;
        val = static_cast<T>(tmp);
    } else if constexpr (std::is_same_v<T, int8_t> || std::is_same_v<T, int16_t> || std::is_same_v<T, int32_t>) {
        int32_t tmp = 0;
        if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &tmp)) return nullptr;
        val = static_cast<T>(tmp);
    } else if constexpr (std::is_same_v<T, uint64_t>) {
        double d = NAN;
        if (argc >= 2 && !try_arg_to_double(env, argv[1], NAN, &d)) return nullptr;
        val = double_to_uint64_explicit(d);
    } else if constexpr (std::is_same_v<T, int64_t>) {
        double d = NAN;
        if (argc >= 2 && !try_arg_to_double(env, argv[1], NAN, &d)) return nullptr;
        val = double_to_int64_explicit(d);
    } else if constexpr (std::is_same_v<T, float>) {
        double d = NAN;
        if (argc >= 2 && !try_arg_to_double(env, argv[1], NAN, &d)) return nullptr;
        val = static_cast<float>(d);
    } else {
        double d = NAN;
        if (argc >= 2 && !try_arg_to_double(env, argv[1], NAN, &d)) return nullptr;
        val = d;
    }
    int32_t offset = 0;
    if (argc >= 3 && !try_arg_to_int32(env, argv[2], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    if (!seh_write_pod(p, val)) return throw_access_violation(env, p);
    return nullptr;
}

napi_value sp_get_nullable_pointer(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1] = {nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &offset)) return nullptr;
    const uint8_t* p = self->address + offset;
    void* val = nullptr;
    if (!seh_read_pod(p, &val)) return throw_access_violation(env, p);
    if (!val) {
        napi_value out = nullptr;
        napi_get_null(env, &out);
        return out;
    }
    return make_native_pointer(env, val);
}

napi_value sp_get_nullable_pointer_as(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    if (argc < 1 || !validate_ctor_arg(env, argv[0], "Need a pointer constructor at the first parameter")) return nullptr;
    int32_t offset = 0;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &offset)) return nullptr;
    const uint8_t* p = self->address + offset;
    void* val = nullptr;
    if (!seh_read_pod(p, &val)) return throw_access_violation(env, p);
    if (!val) {
        napi_value out = nullptr;
        napi_get_null(env, &out);
        return out;
    }
    return construct_pointer_as(env, argv[0], val, "Need a pointer constructor at the first parameter");
}

napi_value sp_get_pointer(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1] = {nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &offset)) return nullptr;
    const uint8_t* p = self->address + offset;
    void* val = nullptr;
    if (!seh_read_pod(p, &val)) return throw_access_violation(env, p);
    return make_native_pointer(env, val);
}

napi_value sp_get_pointer_as(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    if (argc < 1 || !validate_ctor_arg(env, argv[0], "Need a pointer constructor at the first parameter")) return nullptr;
    int32_t offset = 0;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &offset)) return nullptr;
    const uint8_t* p = self->address + offset;
    void* val = nullptr;
    if (!seh_read_pod(p, &val)) return throw_access_violation(env, p);
    return construct_pointer_as(env, argv[0], val, "Need a pointer constructor at the first parameter");
}

napi_value sp_set_pointer(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    PointerObject* val_ptr = argc >= 1 ? unwrap_pointer(env, argv[0]) : nullptr;
    int32_t offset = 0;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    void* raw = val_ptr ? static_cast<void*>(val_ptr->address) : nullptr;
    if (!seh_write_pod(p, raw)) return throw_access_violation(env, p);
    return nullptr;
}

napi_value sp_get_buffer(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    size_t bytes = 0;
    if (argc >= 1 && !try_arg_to_buffer_size(env, argv[0], &bytes)) return nullptr;
    int32_t offset = 0;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &offset)) return nullptr;
    return make_uint8array_copy(env, self->address + offset, bytes);
}

napi_value sp_set_buffer(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    if (argc < 1) return nullptr;
    uint8_t* src = nullptr;
    size_t len = 0;
    if (!extract_bufferable(env, argv[0], &src, &len)) return nullptr;
    int32_t offset = 0;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    if (!seh_memcpy(p, src, len)) return throw_access_violation(env, p);
    return nullptr;
}

napi_value sp_get_string(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3] = {nullptr, nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);

    bool has_len = argc >= 1 && !is_null_or_undef(env, argv[0]);
    double req_len_d = 0.0;
    if (has_len && !try_arg_to_double(env, argv[0], 0.0, &req_len_d)) return nullptr;
    int32_t offset = 0;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &offset)) return nullptr;
    int32_t encoding = Encoding::kUtf8;
    if (argc >= 3 && !try_arg_to_int32(env, argv[2], Encoding::kUtf8, &encoding)) return nullptr;

    if (!is_string_method_encoding(encoding)) {
        return throw_invalid_encoding(env, encoding);
    }

    const uint8_t* p = self->address + offset;
    if (encoding == Encoding::kBuffer) {
        size_t bytes = 0;
        if (has_len) {
            if (!std::isfinite(req_len_d) || req_len_d < 0.0) return throw_range_error(env, "Invalid buffer size");
            if (req_len_d > static_cast<double>(kMaxByteCopy)) return throw_range_error(env, "Buffer size exceeds 0x7FFFFFFF");
            bytes = static_cast<size_t>(req_len_d);
        }
        return make_uint8array_copy(env, p, bytes);
    }
    if (encoding == Encoding::kUtf16) {
        const auto* s16 = reinterpret_cast<const char16_t*>(p);
        size_t len = 0;
        if (!has_len) {
            if (!seh_strlen16(s16, &len)) return throw_access_violation(env, p);
        } else {
            if (!std::isfinite(req_len_d) || req_len_d < 0.0) return throw_range_error(env, "Invalid string length");
            if (req_len_d > static_cast<double>(kMaxByteCopy / sizeof(char16_t))) {
                return throw_range_error(env, "UTF-16 string length exceeds maximum allowed size");
            }
            len = static_cast<size_t>(req_len_d);
        }
        return read_u16_to_js_string(env, s16, len);
    }
    const auto* s8 = reinterpret_cast<const char*>(p);
    size_t len = 0;
    if (!has_len) {
        if (!seh_strlen8(s8, &len)) return throw_access_violation(env, p);
    } else {
        if (!std::isfinite(req_len_d) || req_len_d < 0.0) return throw_range_error(env, "Invalid string length");
        if (req_len_d > static_cast<double>(kMaxByteCopy)) {
            return throw_range_error(env, "String length exceeds 0x7FFFFFFF");
        }
        len = static_cast<size_t>(req_len_d);
    }
    return read_bytes_to_js_string(env, s8, len, encoding);
}

napi_value sp_set_string(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3] = {nullptr, nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);

    int32_t offset = 0;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &offset)) return nullptr;
    int32_t encoding = Encoding::kUtf8;
    if (argc >= 3 && !try_arg_to_int32(env, argv[2], Encoding::kUtf8, &encoding)) return nullptr;

    if (!is_string_method_encoding(encoding)) {
        return throw_invalid_encoding(env, encoding);
    }

    if (encoding == Encoding::kUtf16) {
        MallocBuf<char16_t> u16;
        size_t u16_len = 0;
        if (argc >= 1 && !try_arg_to_u16(env, argv[0], &u16, &u16_len)) return nullptr;
        uint8_t* p = self->address + offset;
        size_t bytes = u16_len * sizeof(char16_t);
        if (bytes > 0 && !seh_memcpy(p, u16.data(), bytes)) {
            return throw_access_violation(env, p);
        }
        if (!seh_write_pod<char16_t>(p + bytes, u'\0')) {
            return throw_access_violation(env, p + bytes);
        }
        napi_value out = nullptr;
        napi_create_int32(env, static_cast<int32_t>(bytes), &out);
        return out;
    }
    if (encoding == Encoding::kBuffer) {
        uint8_t* src = nullptr;
        size_t len = 0;
        if (argc < 1 || !extract_bufferable(env, argv[0], &src, &len)) {
            return throw_type_error(env, "argument must be buffer");
        }
        uint8_t* p = self->address + offset;
        if ((len > 0 && !seh_memcpy(p, src, len)) || !seh_write_pod<uint8_t>(p + len, 0)) {
            return throw_access_violation(env, p);
        }
        napi_value out = nullptr;
        napi_create_int32(env, static_cast<int32_t>(len), &out);
        return out;
    }
    MallocBuf<char> bytes;
    size_t blen = 0;
    if (argc >= 1 && !try_encode_text_bytes(env, argv[0], encoding, &bytes, &blen)) return nullptr;
    uint8_t* p = self->address + offset;
    if ((blen > 0 && !seh_memcpy(p, bytes.data(), blen)) || !seh_write_pod<uint8_t>(p + blen, 0)) {
        return throw_access_violation(env, p);
    }
    napi_value out = nullptr;
    napi_create_int32(env, static_cast<int32_t>(blen), &out);
    return out;
}

napi_value sp_get_cxx_string(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);

    int32_t offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &offset)) return nullptr;
    int32_t encoding = Encoding::kUtf8;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], Encoding::kUtf8, &encoding)) return nullptr;

    if (!is_cxx_string_encoding(encoding)) {
        return throw_invalid_encoding(env, encoding);
    }

    const uint8_t* p = self->address + offset;
    const char* str_data = nullptr;
    size_t str_len = 0;
    if (!seh_read_msvc_string_meta(p, &str_data, &str_len)) return throw_access_violation(env, p);

    if (encoding == Encoding::kBuffer) {
        return make_uint8array_copy(env, reinterpret_cast<const uint8_t*>(str_data), str_len);
    }
    return read_bytes_to_js_string(env, str_data, str_len, encoding);
}

napi_value sp_set_cxx_string(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3] = {nullptr, nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);

    int32_t offset = 0;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &offset)) return nullptr;
    int32_t encoding = Encoding::kUtf8;
    if (argc >= 3 && !try_arg_to_int32(env, argv[2], Encoding::kUtf8, &encoding)) return nullptr;

    if (!is_cxx_string_encoding(encoding)) {
        return throw_invalid_encoding(env, encoding);
    }

    uint8_t* buf_data = nullptr;
    size_t buf_len = 0;
    if (argc >= 1 && extract_bufferable(env, argv[0], &buf_data, &buf_len)) {
        uint8_t* p = self->address + offset;
        if (!seh_assign_msvc_string(p, reinterpret_cast<const char*>(buf_data), buf_len)) {
            return throw_access_violation(env, p);
        }
        return nullptr;
    }

    if (encoding == Encoding::kBuffer) {
        return throw_invalid_encoding(env, encoding);
    }

    MallocBuf<char> bytes;
    size_t blen = 0;
    if (argc >= 1 && !try_encode_text_bytes(env, argv[0], encoding, &bytes, &blen)) return nullptr;
    uint8_t* p = self->address + offset;
    if (!seh_assign_msvc_string(p, bytes.data(), blen)) {
        return throw_access_violation(env, p);
    }
    return nullptr;
}

napi_value sp_fill(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3] = {nullptr, nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t byteval = 0;
    uint32_t bytes = 0;
    int32_t offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &byteval)) return nullptr;
    if (argc >= 2 && !try_arg_to_uint32(env, argv[1], 0, &bytes)) return nullptr;
    if (argc >= 3 && !try_arg_to_int32(env, argv[2], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    if (!seh_memset(p, byteval & 0xFF, bytes)) return throw_access_violation(env, p);
    return nullptr;
}

napi_value sp_copy_from(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4] = {nullptr, nullptr, nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    PointerObject* from = argc >= 1 ? unwrap_pointer(env, argv[0]) : nullptr;
    if (!from) return throw_type_error(env, "1st argument must be a Pointer instance");
    uint32_t bytes = 0;
    int32_t this_off = 0;
    int32_t from_off = 0;
    if (argc >= 2 && !try_arg_to_uint32(env, argv[1], 0, &bytes)) return nullptr;
    if (argc >= 3 && !try_arg_to_int32(env, argv[2], 0, &this_off)) return nullptr;
    if (argc >= 4 && !try_arg_to_int32(env, argv[3], 0, &from_off)) return nullptr;
    uint8_t* dst = self->address + this_off;
    const uint8_t* src = from->address + from_off;
    if (!seh_memcpy(dst, src, bytes)) return throw_access_violation(env, dst);
    return nullptr;
}

napi_value sp_copy_to(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3] = {nullptr, nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    if (argc < 1) return throw_type_error(env, "argument must be buffer or pointer");
    uint32_t bytes = 0;
    int32_t offset = 0;
    if (argc >= 2 && !try_arg_to_uint32(env, argv[1], 0, &bytes)) return nullptr;
    if (argc >= 3 && !try_arg_to_int32(env, argv[2], 0, &offset)) return nullptr;
    const uint8_t* src = self->address + offset;

    if (PointerObject* dst_ptr = unwrap_pointer(env, argv[0])) {
        if (!seh_memcpy(dst_ptr->address, src, bytes)) return throw_access_violation(env, dst_ptr->address);
        return nullptr;
    }
    uint8_t* dst_buf = nullptr;
    size_t dst_len = 0;
    if (!extract_bufferable(env, argv[0], &dst_buf, &dst_len)) {
        return throw_type_error(env, "argument must be buffer or pointer");
    }
    size_t count = std::min<size_t>(dst_len, bytes);
    if (!seh_memcpy(dst_buf, src, count)) return throw_access_violation(env, src);
    return nullptr;
}

napi_value sp_get_bin(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    double words_d = 0.0;
    if (argc >= 1 && !try_arg_to_double(env, argv[0], 0.0, &words_d)) return nullptr;
    if (!std::isfinite(words_d) || words_d < 0.0) return throw_range_error(env, "Invalid words count");
    if (words_d > static_cast<double>(kMaxByteCopy / sizeof(char16_t))) {
        return throw_range_error(env, "Words count exceeds maximum allowed size");
    }
    int32_t offset = 0;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &offset)) return nullptr;
    const uint8_t* p = self->address + offset;
    return read_u16_to_js_string(env, reinterpret_cast<const char16_t*>(p), static_cast<size_t>(words_d));
}

napi_value sp_get_bin64(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1] = {nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &offset)) return nullptr;
    const uint8_t* p = self->address + offset;
    uint64_t val = 0;
    if (!seh_read_pod(p, &val)) return throw_access_violation(env, p);
    return encode_bin64(env, val);
}

napi_value sp_set_bin(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    MallocBuf<char16_t> s;
    size_t slen = 0;
    if (argc >= 1 && !try_arg_to_u16(env, argv[0], &s, &slen)) return nullptr;
    int32_t offset = 0;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    if (slen > 0 && !seh_memcpy(p, s.data(), slen * sizeof(char16_t))) return throw_access_violation(env, p);
    return nullptr;
}

napi_value sp_set_int32_to_64_zero_ext(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
    if (argc < 1) return throw_type_error(env, "this is not StaticPointer");
    REQUIRE_EXT_STATIC(self, argv[0]);
    int32_t vi = 0;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &vi)) return nullptr;
    int32_t offset = 0;
    if (argc >= 3 && !try_arg_to_int32(env, argv[2], 0, &offset)) return nullptr;
    uint64_t v = static_cast<uint64_t>(static_cast<uint32_t>(vi));
    uint8_t* p = self->address + offset;
    if (!seh_write_pod(p, v)) return throw_access_violation(env, p);
    return nullptr;
}

napi_value sp_set_float32_to_64_zero_ext(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
    if (argc < 1) return throw_type_error(env, "this is not StaticPointer");
    REQUIRE_EXT_STATIC(self, argv[0]);
    double d = NAN;
    if (argc >= 2 && !try_arg_to_double(env, argv[1], NAN, &d)) return nullptr;
    int32_t offset = 0;
    if (argc >= 3 && !try_arg_to_int32(env, argv[2], 0, &offset)) return nullptr;
    float fv = static_cast<float>(d);
    uint32_t bits = 0;
    std::memcpy(&bits, &fv, 4);
    uint64_t v = static_cast<uint64_t>(bits);
    uint8_t* p = self->address + offset;
    if (!seh_write_pod(p, v)) return throw_access_violation(env, p);
    return nullptr;
}

// Volatile & Interlocked
napi_value sp_vol_load8(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &offset)) return nullptr;
    const uint8_t* p = self->address + offset;
    int v = 0;
    if (!seh_vol_load8(p, &v)) return throw_access_violation(env, p);
    napi_value out = nullptr; napi_create_int32(env, v, &out); return out;
}
napi_value sp_vol_load16(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &offset)) return nullptr;
    const uint8_t* p = self->address + offset;
    int v = 0;
    if (!seh_vol_load16(p, &v)) return throw_access_violation(env, p);
    napi_value out = nullptr; napi_create_int32(env, v, &out); return out;
}
napi_value sp_vol_load32(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &offset)) return nullptr;
    const uint8_t* p = self->address + offset;
    int v = 0;
    if (!seh_vol_load32(p, &v)) return throw_access_violation(env, p);
    napi_value out = nullptr; napi_create_int32(env, v, &out); return out;
}
napi_value sp_vol_load64(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &offset)) return nullptr;
    const uint8_t* p = self->address + offset;
    int64_t v = 0;
    if (!seh_vol_load64(p, &v)) return throw_access_violation(env, p);
    return encode_bin64(env, static_cast<uint64_t>(v));
}
napi_value sp_vol_store8(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value argv[2] = {nullptr, nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t val = 0, offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &val)) return nullptr;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    if (!seh_vol_store8(p, static_cast<char>(val))) return throw_access_violation(env, p);
    return nullptr;
}
napi_value sp_vol_store16(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value argv[2] = {nullptr, nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t val = 0, offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &val)) return nullptr;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    if (!seh_vol_store16(p, static_cast<short>(val))) return throw_access_violation(env, p);
    return nullptr;
}
napi_value sp_vol_store32(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value argv[2] = {nullptr, nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t val = 0, offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &val)) return nullptr;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    if (!seh_vol_store32(p, val)) return throw_access_violation(env, p);
    return nullptr;
}
napi_value sp_vol_store64(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value argv[2] = {nullptr, nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    MallocBuf<char16_t> s;
    size_t slen = 0;
    if (argc >= 1 && !try_arg_to_u16(env, argv[0], &s, &slen)) return nullptr;
    if (slen < 4) return throw_error(env, "the first arg is not 64bits");
    int32_t offset = 0;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    if (!seh_vol_store64(p, decode_bin64(s.data(), slen))) return throw_access_violation(env, p);
    return nullptr;
}
napi_value sp_inc16(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    int v = 0; if (!seh_inc16(p, &v)) return throw_access_violation(env, p);
    napi_value out = nullptr; napi_create_int32(env, v, &out); return out;
}
napi_value sp_inc32(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    int v = 0; if (!seh_inc32(p, &v)) return throw_access_violation(env, p);
    napi_value out = nullptr; napi_create_int32(env, v, &out); return out;
}
napi_value sp_inc64(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    int64_t v = 0; if (!seh_inc64(p, &v)) return throw_access_violation(env, p);
    return encode_bin64(env, static_cast<uint64_t>(v));
}
napi_value sp_dec16(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    int v = 0; if (!seh_dec16(p, &v)) return throw_access_violation(env, p);
    napi_value out = nullptr; napi_create_int32(env, v, &out); return out;
}
napi_value sp_dec32(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    int v = 0; if (!seh_dec32(p, &v)) return throw_access_violation(env, p);
    napi_value out = nullptr; napi_create_int32(env, v, &out); return out;
}
napi_value sp_dec64(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    int64_t v = 0; if (!seh_dec64(p, &v)) return throw_access_violation(env, p);
    return encode_bin64(env, static_cast<uint64_t>(v));
}
napi_value sp_cmpxchg8(napi_env env, napi_callback_info info) {
    size_t argc = 3; napi_value argv[3] = {nullptr, nullptr, nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t exch = 0, cmp = 0, offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &exch)) return nullptr;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &cmp)) return nullptr;
    if (argc >= 3 && !try_arg_to_int32(env, argv[2], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    int v = 0;
    if (!seh_cmpxchg8(p, static_cast<char>(exch), static_cast<char>(cmp), &v))
        return throw_access_violation(env, p);
    napi_value out = nullptr; napi_create_int32(env, v, &out); return out;
}
napi_value sp_cmpxchg16(napi_env env, napi_callback_info info) {
    size_t argc = 3; napi_value argv[3] = {nullptr, nullptr, nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t exch = 0, cmp = 0, offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &exch)) return nullptr;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &cmp)) return nullptr;
    if (argc >= 3 && !try_arg_to_int32(env, argv[2], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    int v = 0;
    if (!seh_cmpxchg16(p, static_cast<short>(exch), static_cast<short>(cmp), &v))
        return throw_access_violation(env, p);
    napi_value out = nullptr; napi_create_int32(env, v, &out); return out;
}
napi_value sp_cmpxchg32(napi_env env, napi_callback_info info) {
    size_t argc = 3; napi_value argv[3] = {nullptr, nullptr, nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t exch = 0, cmp = 0, offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &exch)) return nullptr;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &cmp)) return nullptr;
    if (argc >= 3 && !try_arg_to_int32(env, argv[2], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    int v = 0;
    if (!seh_cmpxchg32(p, static_cast<long>(exch), static_cast<long>(cmp), &v))
        return throw_access_violation(env, p);
    napi_value out = nullptr; napi_create_int32(env, v, &out); return out;
}
napi_value sp_cmpxchg64(napi_env env, napi_callback_info info) {
    size_t argc = 3; napi_value argv[3] = {nullptr, nullptr, nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    MallocBuf<char16_t> ex, cmp;
    size_t ex_len = 0, cmp_len = 0;
    if (argc >= 1 && !try_arg_to_u16(env, argv[0], &ex, &ex_len)) return nullptr;
    if (argc >= 2 && !try_arg_to_u16(env, argv[1], &cmp, &cmp_len)) return nullptr;
    if (ex_len < 4) return throw_error(env, "the first arg is not 64bits");
    if (cmp_len < 4) return throw_error(env, "the second arg is not 64bits");
    int32_t offset = 0;
    if (argc >= 3 && !try_arg_to_int32(env, argv[2], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    int64_t v = 0;
    if (!seh_cmpxchg64(p, decode_bin64(ex.data(), ex_len), decode_bin64(cmp.data(), cmp_len), &v))
        return throw_access_violation(env, p);
    return encode_bin64(env, static_cast<uint64_t>(v));
}

napi_value sp_get_js_value_ref(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    int32_t offset = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &offset)) return nullptr;
    const uint8_t* p = self->address + offset;
    uint64_t h = 0;
    if (!seh_read_pod(p, &h)) return throw_access_violation(env, p);
    napi_value out = g_state->handles->resolve(env, h);
    if (!out) napi_get_undefined(env, &out);
    return out;
}

napi_value sp_set_js_value_ref(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value argv[2] = {nullptr, nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_STATIC(self);
    napi_value val = nullptr;
    if (argc >= 1) val = argv[0]; else napi_get_undefined(env, &val);
    int32_t offset = 0;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &offset)) return nullptr;
    uint8_t* p = self->address + offset;
    uint64_t h = g_state->handles->to_handle(env, val);
    if (!seh_write_pod(p, h)) return throw_access_violation(env, p);
    return nullptr;
}

// ============================================================================
// AllocatedPointer (S3: 64-bit size carrying + refusal >= 2 GiB, no int32 wrap)
// ============================================================================

napi_value ctor_allocated_pointer(napi_env env, napi_callback_info info) {
    napi_value new_target = nullptr;
    napi_get_new_target(env, info, &new_target);
    if (!new_target) return throw_type_error(env, "AllocatedPointer constructor requires 'new'");

    size_t argc = 1;
    napi_value argv[1] = {nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);

    size_t req_size = 0;
    if (argc >= 1) {
        double sz_d = 0.0;
        if (!try_arg_to_double(env, argv[0], 0.0, &sz_d)) return nullptr;
        if (!std::isfinite(sz_d) || sz_d < 0.0) return throw_range_error(env, "Invalid size");
        if (sz_d > static_cast<double>(kMaxByteCopy)) return throw_range_error(env, "Size exceeds 0x7FFFFFFF");
        req_size = static_cast<size_t>(sz_d);
    }
    size_t alloc_size = req_size > 0 ? req_size : 16;
    void* buf = _aligned_malloc(alloc_size, 16);
    if (!buf) return throw_range_error(env, "Out of memory");
    std::memset(buf, 0, alloc_size);

    auto* obj = new PointerObject{
        kPointerMagic,
        static_cast<uint64_t>(PointerKind::Allocated),
        static_cast<uint8_t*>(buf),
        buf,
        nullptr,
        req_size,
    };
    if (wrap_pointer_object(env, this_arg, obj) != napi_ok) {
        _aligned_free(buf);
        return nullptr;
    }
    return this_arg;
}

static napi_value make_allocated_pointer_copy(napi_env env, const void* src, size_t copy_bytes, size_t zero_tail_bytes) {
    if (copy_bytes > kMaxByteCopy - zero_tail_bytes) {
        return throw_range_error(env, "Buffer size exceeds 0x7FFFFFFF");
    }
    size_t total = copy_bytes + zero_tail_bytes;
    size_t alloc_size = total > 0 ? total : 16;
    void* buf = _aligned_malloc(alloc_size, 16);
    if (!buf) return throw_range_error(env, "Out of memory");
    if (copy_bytes > 0 && src) {
        std::memcpy(buf, src, copy_bytes);
    }
    if (alloc_size > copy_bytes) {
        std::memset(static_cast<uint8_t*>(buf) + copy_bytes, 0, alloc_size - copy_bytes);
    }

    napi_value ap_ctor = nullptr;
    if (!g_state || !g_state->ctor_allocated_pointer ||
        napi_get_reference_value(env, g_state->ctor_allocated_pointer, &ap_ctor) != napi_ok || !ap_ctor) {
        _aligned_free(buf);
        return throw_error(env, "AllocatedPointer constructor unavailable");
    }
    napi_value inst = nullptr;
    if (napi_new_instance(env, ap_ctor, 0, nullptr, &inst) != napi_ok) {
        _aligned_free(buf);
        return nullptr;
    }
    PointerObject* p = unwrap_pointer(env, inst);
    if (!p) {
        _aligned_free(buf);
        return throw_error(env, "Failed to unwrap AllocatedPointer instance");
    }
    if (p->owned_buf) {
        _aligned_free(p->owned_buf);
    }
    p->address = static_cast<uint8_t*>(buf);
    p->owned_buf = buf;
    p->owned_size = total;
    return inst;
}

napi_value ap_from_string(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {nullptr, nullptr};
    napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);

    int32_t encoding = Encoding::kUtf8;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], Encoding::kUtf8, &encoding)) return nullptr;
    if (!is_string_method_encoding(encoding)) {
        return throw_invalid_encoding(env, encoding);
    }

    if (encoding == Encoding::kUtf16) {
        MallocBuf<char16_t> u16;
        size_t u16_len = 0;
        if (argc >= 1 && !try_arg_to_u16(env, argv[0], &u16, &u16_len)) return nullptr;
        if (u16_len > (kMaxByteCopy / sizeof(char16_t)) - 1) {
            return throw_range_error(env, "UTF-16 string exceeds maximum allowed allocation");
        }
        return make_allocated_pointer_copy(env, u16.data(), u16_len * sizeof(char16_t), sizeof(char16_t));
    }
    if (encoding == Encoding::kBuffer) {
        uint8_t* src = nullptr;
        size_t len = 0;
        if (argc < 1 || !extract_bufferable(env, argv[0], &src, &len)) {
            return throw_type_error(env, "argument must be buffer");
        }
        return make_allocated_pointer_copy(env, src, len, 1);
    }
    MallocBuf<char> bytes;
    size_t blen = 0;
    if (argc >= 1 && !try_encode_text_bytes(env, argv[0], encoding, &bytes, &blen)) return nullptr;
    return make_allocated_pointer_copy(env, bytes.data(), blen, 1);
}

// ============================================================================
// StructurePointer (D3: SEH guard around nativeCtor, free block on fault)
// ============================================================================

napi_value ctor_structure_pointer(napi_env env, napi_callback_info info) {
    napi_value new_target = nullptr;
    napi_get_new_target(env, info, &new_target);
    if (!new_target) return throw_type_error(env, "StructurePointer constructor requires 'new'");

    size_t argc = 1;
    napi_value argv[1] = {nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);

    bool allocate_self = false;
    if (argc >= 1) {
        napi_valuetype t = napi_undefined;
        if (napi_typeof(env, argv[0], &t) == napi_ok && t == napi_boolean) {
            napi_get_value_bool(env, argv[0], &allocate_self);
        }
    }

    if (allocate_self) {
        napi_value sym_size = nullptr, sym_ctor = nullptr, sym_dtor = nullptr;
        if (napi_get_reference_value(env, g_state->sym_content_size, &sym_size) != napi_ok ||
            napi_get_reference_value(env, g_state->sym_native_ctor, &sym_ctor) != napi_ok ||
            napi_get_reference_value(env, g_state->sym_native_dtor, &sym_dtor) != napi_ok) {
            return throw_error(env, "StructurePointer metadata unavailable");
        }

        napi_value size_val = nullptr;
        if (napi_get_property(env, new_target, sym_size, &size_val) != napi_ok) return nullptr;
        napi_valuetype st = napi_undefined;
        if (napi_typeof(env, size_val, &st) != napi_ok || st != napi_number) {
            return throw_error(env, "[StructurePointer.contentSize] is undefined");
        }
        double size_d = -1.0;
        if (!try_arg_to_double(env, size_val, -1.0, &size_d)) return nullptr;
        if (!std::isfinite(size_d) || size_d < 0.0) return throw_range_error(env, "Invalid structureSize");
        if (size_d > static_cast<double>(kMaxByteCopy)) return throw_range_error(env, "structureSize exceeds 0x7FFFFFFF");
        size_t extra_size = static_cast<size_t>(size_d);

        void (*dtor_fn)(void*) = nullptr;
        napi_value dtor_val = nullptr;
        if (napi_get_property(env, new_target, sym_dtor, &dtor_val) != napi_ok) return nullptr;
        if (PointerObject* dp = unwrap_pointer(env, dtor_val)) {
            dtor_fn = reinterpret_cast<void (*)(void*)>(dp->address);
        }

        void (*ctor_fn)(void*) = nullptr;
        napi_value ctor_val = nullptr;
        if (napi_get_property(env, new_target, sym_ctor, &ctor_val) != napi_ok) return nullptr;
        if (PointerObject* cp = unwrap_pointer(env, ctor_val)) {
            ctor_fn = reinterpret_cast<void (*)(void*)>(cp->address);
        }

        size_t alloc_size = extra_size > 0 ? extra_size : 16;
        void* buf = _aligned_malloc(alloc_size, 16);
        if (!buf) return throw_range_error(env, "Out of memory");
        std::memset(buf, 0, alloc_size);

        // D3: Run nativeCtor under SEH before attaching finalizer/wrap; free block on fault.
        if (ctor_fn) {
            const void* fault_addr = nullptr;
            if (!seh_call_native_ctor(ctor_fn, buf, &fault_addr)) {
                _aligned_free(buf);
                return throw_access_violation(env, fault_addr);
            }
            bool pending = false;
            if (napi_is_exception_pending(env, &pending) == napi_ok && pending) {
                _aligned_free(buf);
                return nullptr;
            }
        }

        auto* obj = new PointerObject{
            kPointerMagic,
            static_cast<uint64_t>(PointerKind::Structure),
            static_cast<uint8_t*>(buf),
            buf,
            dtor_fn,
            extra_size,
        };
        if (wrap_pointer_object(env, this_arg, obj) != napi_ok) {
            if (dtor_fn) dtor_fn(buf);
            _aligned_free(buf);
            return nullptr;
        }
        return this_arg;
    }

    uint8_t* addr = nullptr;
    if (argc >= 1) {
        if (PointerObject* other = unwrap_pointer(env, argv[0])) {
            addr = other->address;
        }
    }
    auto* obj = new PointerObject{kPointerMagic, static_cast<uint64_t>(PointerKind::Structure), addr, nullptr, nullptr, 0};
    if (wrap_pointer_object(env, this_arg, obj) != napi_ok) return nullptr;
    return this_arg;
}

// ============================================================================
// NativePointer methods
// ============================================================================

napi_value ctor_native_pointer(napi_env env, napi_callback_info info) {
    napi_value new_target = nullptr;
    napi_get_new_target(env, info, &new_target);
    if (!new_target) return throw_type_error(env, "NativePointer constructor requires 'new'");

    size_t argc = 5;
    napi_value argv[5] = {nullptr, nullptr, nullptr, nullptr, nullptr};
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);

    uint8_t* addr = nullptr;
    if (argc >= 3 && is_make_token(env, argv[0])) {
        // Internal form: (token, base, mode, ...arguments of the method).
        // mode 0 = add(low, high), 1 = sub(low, high), 2 = addBin(bin), 3 = subBin(bin).
        PointerObject* base = unwrap_pointer_fast(env, argv[1]);
        if (!base) return throw_type_error(env, "this is not VoidPointer");
        int32_t mode = 0;
        if (napi_get_value_int32(env, argv[2], &mode) != napi_ok) return nullptr;
        int64_t delta = 0;
        if (mode < 2) {
            int32_t low = 0;
            if (argc >= 4 && !try_arg_to_int32(env, argv[3], 0, &low)) return nullptr;
            if (!try_make64_from_args(env, low, argc >= 5 ? argv[4] : nullptr, &delta)) return nullptr;
        } else if (argc >= 4) {
            MallocBuf<char16_t> bin;
            size_t bin_len = 0;
            if (!try_arg_to_u16(env, argv[3], &bin, &bin_len)) return nullptr;
            delta = decode_bin64(bin.data(), bin_len);
        }
        addr = (mode & 1) != 0 ? base->address - delta : base->address + delta;
    } else if (argc >= 1) {
        if (PointerObject* other = unwrap_pointer(env, argv[0])) {
            addr = other->address;
        }
    }
    auto* obj = new PointerObject{kPointerMagic, static_cast<uint64_t>(PointerKind::Native), addr, nullptr, nullptr, 0};
    if (wrap_pointer_object(env, this_arg, obj) != napi_ok) return nullptr;
    return this_arg;
}

napi_value np_move(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value argv[2] = {nullptr, nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    int32_t low = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &low)) return nullptr;
    int64_t delta = 0;
    if (!try_make64_from_args(env, low, argc >= 2 ? argv[1] : nullptr, &delta)) return nullptr;
    self->address += delta;
    return nullptr;
}

napi_value np_set_address_pointer(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    PointerObject* other = argc >= 1 ? unwrap_pointer(env, argv[0]) : nullptr;
    self->address = other ? other->address : nullptr;
    return nullptr;
}

napi_value np_set_address(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value argv[2] = {nullptr, nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    int32_t low_i = 0, high_i = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &low_i)) return nullptr;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &high_i)) return nullptr;
    uint32_t low = static_cast<uint32_t>(low_i);
    uint32_t high = static_cast<uint32_t>(high_i);
    self->address = reinterpret_cast<uint8_t*>((static_cast<uintptr_t>(high) << 32) | low);
    return nullptr;
}

napi_value np_set_address_bin(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    int64_t v = 0;
    if (argc >= 1) {
        MallocBuf<char16_t> s;
        size_t slen = 0;
        if (!try_arg_to_u16(env, argv[0], &s, &slen)) return nullptr;
        v = decode_bin64(s.data(), slen);
    }
    self->address = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(v));
    return nullptr;
}

napi_value np_set_address_from_buffer(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    uint8_t* data = nullptr;
    size_t len = 0;
    if (argc < 1 || !extract_bufferable(env, argv[0], &data, &len)) {
        return throw_type_error(env, "argument must be Bufferable");
    }
    self->address = data;
    return nullptr;
}

napi_value np_set_address_from_string(napi_env env, napi_callback_info info) {
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, nullptr, nullptr, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    (void)self;
    return throw_error(env, "NativePointer.setAddressFromString is not supported on V8 (JS strings are movable)");
}

napi_value np_set_address_with_float(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    double d = NAN;
    if (argc >= 1 && !try_arg_to_double(env, argv[0], NAN, &d)) return nullptr;
    int64_t v = double_to_int64_explicit(d);
    self->address = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(v));
    return nullptr;
}

template <typename T>
static napi_value np_read_scalar_ext(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
    if (argc < 1) return throw_type_error(env, "this is not NativePointer");
    REQUIRE_EXT_NATIVE(self, argv[0]);
    T val{};
    if (!seh_read_pod(self->address, &val)) return throw_access_violation(env, self->address);
    self->address += sizeof(T);

    napi_value out = nullptr;
    if constexpr (std::is_same_v<T, bool>) {
        napi_get_boolean(env, val, &out);
    } else if constexpr (std::is_same_v<T, uint8_t> || std::is_same_v<T, uint16_t> || std::is_same_v<T, uint32_t>) {
        napi_create_uint32(env, static_cast<uint32_t>(val), &out);
    } else if constexpr (std::is_same_v<T, int8_t> || std::is_same_v<T, int16_t> || std::is_same_v<T, int32_t>) {
        napi_create_int32(env, static_cast<int32_t>(val), &out);
    } else {
        napi_create_double(env, static_cast<double>(val), &out);
    }
    return out;
}

template <typename T>
static napi_value np_write_scalar_ext(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
    if (argc < 1) return throw_type_error(env, "this is not NativePointer");
    REQUIRE_EXT_NATIVE(self, argv[0]);
    T val{};
    if constexpr (std::is_same_v<T, bool>) {
        if (argc >= 2 && !try_arg_to_bool(env, argv[1], false, &val)) return nullptr;
    } else if constexpr (std::is_same_v<T, uint8_t> || std::is_same_v<T, uint16_t> || std::is_same_v<T, uint32_t>) {
        uint32_t tmp = 0;
        if (argc >= 2 && !try_arg_to_uint32(env, argv[1], 0, &tmp)) return nullptr;
        val = static_cast<T>(tmp);
    } else if constexpr (std::is_same_v<T, int8_t> || std::is_same_v<T, int16_t> || std::is_same_v<T, int32_t>) {
        int32_t tmp = 0;
        if (argc >= 2 && !try_arg_to_int32(env, argv[1], 0, &tmp)) return nullptr;
        val = static_cast<T>(tmp);
    } else if constexpr (std::is_same_v<T, uint64_t>) {
        double d = NAN;
        if (argc >= 2 && !try_arg_to_double(env, argv[1], NAN, &d)) return nullptr;
        val = double_to_uint64_explicit(d);
    } else if constexpr (std::is_same_v<T, int64_t>) {
        double d = NAN;
        if (argc >= 2 && !try_arg_to_double(env, argv[1], NAN, &d)) return nullptr;
        val = double_to_int64_explicit(d);
    } else if constexpr (std::is_same_v<T, float>) {
        double d = NAN;
        if (argc >= 2 && !try_arg_to_double(env, argv[1], NAN, &d)) return nullptr;
        val = static_cast<float>(d);
    } else {
        double d = NAN;
        if (argc >= 2 && !try_arg_to_double(env, argv[1], NAN, &d)) return nullptr;
        val = d;
    }
    uint8_t* p = self->address;
    if (!seh_write_pod(p, val)) return throw_access_violation(env, p);
    self->address = p + sizeof(T);
    return nullptr;
}

napi_value np_read_pointer(napi_env env, napi_callback_info info) {
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, nullptr, nullptr, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    void* val = nullptr;
    if (!seh_read_pod(self->address, &val)) return throw_access_violation(env, self->address);
    self->address += sizeof(void*);
    return make_native_pointer(env, val);
}

napi_value np_write_pointer(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    PointerObject* v = argc >= 1 ? unwrap_pointer(env, argv[0]) : nullptr;
    void* raw = v ? static_cast<void*>(v->address) : nullptr;
    if (!seh_write_pod(self->address, raw)) return throw_access_violation(env, self->address);
    self->address += sizeof(void*);
    return nullptr;
}

napi_value np_read_buffer(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    size_t bytes = 0;
    if (argc >= 1 && !try_arg_to_buffer_size(env, argv[0], &bytes)) return nullptr;
    uint8_t* p = self->address;
    napi_value out = make_uint8array_copy(env, p, bytes);
    if (!out) return nullptr;
    self->address = p + bytes;
    return out;
}

napi_value np_write_buffer(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    if (argc < 1) return nullptr;
    uint8_t* src = nullptr;
    size_t len = 0;
    if (!extract_bufferable(env, argv[0], &src, &len)) return nullptr;
    uint8_t* p = self->address;
    if (!seh_memcpy(p, src, len)) return throw_access_violation(env, p);
    self->address = p + len;
    return nullptr;
}

napi_value np_read_string(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value argv[2] = {nullptr, nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);

    bool has_len = argc >= 1 && !is_null_or_undef(env, argv[0]);
    double req_len_d = 0.0;
    if (has_len && !try_arg_to_double(env, argv[0], 0.0, &req_len_d)) return nullptr;
    int32_t encoding = Encoding::kUtf8;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], Encoding::kUtf8, &encoding)) return nullptr;

    if (!is_string_method_encoding(encoding)) {
        return throw_invalid_encoding(env, encoding);
    }

    uint8_t* p = self->address;
    if (encoding == Encoding::kBuffer) {
        size_t bytes = 0;
        if (has_len) {
            if (!std::isfinite(req_len_d) || req_len_d < 0.0) return throw_range_error(env, "Invalid buffer size");
            if (req_len_d > static_cast<double>(kMaxByteCopy)) return throw_range_error(env, "Buffer size exceeds 0x7FFFFFFF");
            bytes = static_cast<size_t>(req_len_d);
        }
        napi_value out = make_uint8array_copy(env, p, bytes);
        if (!out) return nullptr;
        self->address = p + bytes;
        return out;
    }
    if (encoding == Encoding::kUtf16) {
        const auto* s16 = reinterpret_cast<const char16_t*>(p);
        size_t len = 0;
        if (!has_len) {
            if (!seh_strlen16(s16, &len)) return throw_access_violation(env, p);
        } else {
            if (!std::isfinite(req_len_d) || req_len_d < 0.0) return throw_range_error(env, "Invalid string length");
            if (req_len_d > static_cast<double>(kMaxByteCopy / sizeof(char16_t))) {
                return throw_range_error(env, "UTF-16 string length exceeds maximum allowed size");
            }
            len = static_cast<size_t>(req_len_d);
        }
        napi_value out = read_u16_to_js_string(env, s16, len);
        if (!out) return nullptr;
        // Matches upstream nativepointer.cpp:169,174: advances to end of read characters (not past null).
        self->address = p + len * sizeof(char16_t);
        return out;
    }
    const auto* s8 = reinterpret_cast<const char*>(p);
    size_t len = 0;
    if (!has_len) {
        if (!seh_strlen8(s8, &len)) return throw_access_violation(env, p);
    } else {
        if (!std::isfinite(req_len_d) || req_len_d < 0.0) return throw_range_error(env, "Invalid string length");
        if (req_len_d > static_cast<double>(kMaxByteCopy)) {
            return throw_range_error(env, "String length exceeds 0x7FFFFFFF");
        }
        len = static_cast<size_t>(req_len_d);
    }
    napi_value out = read_bytes_to_js_string(env, s8, len, encoding);
    if (!out) return nullptr;
    // Matches upstream nativepointer.cpp:202: advances to end of read bytes.
    self->address = p + len;
    return out;
}

napi_value np_write_string(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value argv[2] = {nullptr, nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);

    int32_t encoding = Encoding::kUtf8;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], Encoding::kUtf8, &encoding)) return nullptr;
    if (!is_string_method_encoding(encoding)) {
        return throw_invalid_encoding(env, encoding);
    }

    if (encoding == Encoding::kBuffer) {
        if (argc < 1) return nullptr;
        uint8_t* src = nullptr;
        size_t len = 0;
        if (!extract_bufferable(env, argv[0], &src, &len)) return nullptr;
        uint8_t* p = self->address;
        if (len > 0 && !seh_memcpy(p, src, len)) return throw_access_violation(env, p);
        self->address = p + len;
        return nullptr;
    }
    if (encoding == Encoding::kUtf16) {
        MallocBuf<char16_t> u16;
        size_t u16_len = 0;
        if (argc >= 1 && !try_arg_to_u16(env, argv[0], &u16, &u16_len)) return nullptr;
        uint8_t* p = self->address;
        size_t bytes = u16_len * sizeof(char16_t);
        if (bytes > 0 && !seh_memcpy(p, u16.data(), bytes)) return throw_access_violation(env, p);
        self->address = p + bytes;
        return nullptr;
    }
    MallocBuf<char> bytes;
    size_t blen = 0;
    if (argc >= 1 && !try_encode_text_bytes(env, argv[0], encoding, &bytes, &blen)) return nullptr;
    uint8_t* p = self->address;
    if (blen > 0 && !seh_memcpy(p, bytes.data(), blen)) return throw_access_violation(env, p);
    self->address = p + blen;
    return nullptr;
}

napi_value np_read_cxx_string(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);

    int32_t encoding = Encoding::kUtf8;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], Encoding::kUtf8, &encoding)) return nullptr;
    if (!is_cxx_string_encoding(encoding)) {
        return throw_invalid_encoding(env, encoding);
    }

    uint8_t* p = self->address;
    const char* str_data = nullptr;
    size_t str_len = 0;
    if (!seh_read_msvc_string_meta(p, &str_data, &str_len)) {
        return throw_access_violation(env, p);
    }
    self->address = p + sizeof(MsvcString);
    if (encoding == Encoding::kBuffer) {
        return make_uint8array_copy(env, reinterpret_cast<const uint8_t*>(str_data), str_len);
    }
    return read_bytes_to_js_string(env, str_data, str_len, encoding);
}

napi_value np_write_cxx_string(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value argv[2] = {nullptr, nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);

    int32_t encoding = Encoding::kUtf8;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], Encoding::kUtf8, &encoding)) return nullptr;
    if (!is_cxx_string_encoding(encoding)) {
        return throw_invalid_encoding(env, encoding);
    }

    uint8_t* buf_data = nullptr;
    size_t buf_len = 0;
    if (argc >= 1 && extract_bufferable(env, argv[0], &buf_data, &buf_len)) {
        uint8_t* p = self->address;
        if (!seh_assign_msvc_string(p, reinterpret_cast<const char*>(buf_data), buf_len)) {
            return throw_access_violation(env, p);
        }
        self->address = p + sizeof(MsvcString);
        return nullptr;
    }

    if (encoding == Encoding::kBuffer) {
        return throw_invalid_encoding(env, encoding);
    }

    MallocBuf<char> bytes;
    size_t blen = 0;
    if (argc >= 1 && !try_encode_text_bytes(env, argv[0], encoding, &bytes, &blen)) return nullptr;
    uint8_t* p = self->address;
    if (!seh_assign_msvc_string(p, bytes.data(), blen)) {
        return throw_access_violation(env, p);
    }
    self->address = p + sizeof(MsvcString);
    return nullptr;
}

napi_value np_read_varuint(napi_env env, napi_callback_info info) {
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, nullptr, nullptr, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    uint32_t val = 0;
    bool overflow = false;
    if (!seh_read_varuint32(&self->address, &val, &overflow)) return throw_access_violation(env, self->address);
    if (overflow) return throw_error(env, "VarInt did not terminate after 5 bytes!");
    napi_value out = nullptr;
    napi_create_uint32(env, val, &out);
    return out;
}

napi_value np_read_varint(napi_env env, napi_callback_info info) {
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, nullptr, nullptr, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    uint32_t raw = 0;
    bool overflow = false;
    if (!seh_read_varuint32(&self->address, &raw, &overflow)) return throw_access_violation(env, self->address);
    if (overflow) return throw_error(env, "VarInt did not terminate after 5 bytes!");
    int32_t val = static_cast<int32_t>((raw >> 1) ^ -static_cast<int32_t>(raw & 1u));
    napi_value out = nullptr;
    napi_create_int32(env, val, &out);
    return out;
}

napi_value np_read_varbin(napi_env env, napi_callback_info info) {
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, nullptr, nullptr, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    std::u16string out_words;
    int bit_pos = 0;
    uint32_t acc = 0;
    for (;;) {
        uint8_t b = 0;
        if (!seh_read_pod(self->address, &b)) return throw_access_violation(env, self->address);
        self->address++;
        acc |= static_cast<uint32_t>(b & 0x7Fu) << bit_pos;
        if (bit_pos >= 9) {
            bit_pos -= 9;
            out_words.push_back(static_cast<char16_t>(acc & 0xFFFFu));
            acc >>= 16;
            if ((b & 0x80u) == 0) {
                if (acc != 0) out_words.push_back(static_cast<char16_t>(acc & 0xFFFFu));
                break;
            }
        } else {
            bit_pos += 7;
            if ((b & 0x80u) == 0) {
                out_words.push_back(static_cast<char16_t>(acc & 0xFFFFu));
                break;
            }
        }
    }
    napi_value out = nullptr;
    napi_create_string_utf16(env, out_words.data(), out_words.size(), &out);
    return out;
}

napi_value np_read_varstring(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);

    int32_t encoding = Encoding::kUtf8;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], Encoding::kUtf8, &encoding)) return nullptr;
    if (!is_text_encoding(encoding)) {
        return throw_invalid_encoding(env, encoding);
    }

    uint32_t len = 0;
    bool overflow = false;
    if (!seh_read_varuint32(&self->address, &len, &overflow)) return throw_access_violation(env, self->address);
    if (overflow) return throw_error(env, "VarInt did not terminate after 5 bytes!");

    napi_value out = read_bytes_to_js_string(env, reinterpret_cast<const char*>(self->address), len, encoding);
    if (!out) return nullptr;
    self->address += len;
    return out;
}

napi_value np_read_bin(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    double words_d = 0.0;
    if (argc >= 1 && !try_arg_to_double(env, argv[0], 0.0, &words_d)) return nullptr;
    if (!std::isfinite(words_d) || words_d < 0.0) return throw_range_error(env, "Invalid words count");
    if (words_d > static_cast<double>(kMaxByteCopy / sizeof(char16_t))) {
        return throw_range_error(env, "Words count exceeds maximum allowed size");
    }
    size_t words = static_cast<size_t>(words_d);
    uint8_t* p = self->address;
    napi_value out = read_u16_to_js_string(env, reinterpret_cast<const char16_t*>(p), words);
    if (!out) return nullptr;
    self->address = p + words * sizeof(char16_t);
    return out;
}

napi_value np_read_bin64(napi_env env, napi_callback_info info) {
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, nullptr, nullptr, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    uint64_t val = 0;
    if (!seh_read_pod(self->address, &val)) return throw_access_violation(env, self->address);
    self->address += 8;
    return encode_bin64(env, val);
}

napi_value np_read_varuint_float(napi_env env, napi_callback_info info) {
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, nullptr, nullptr, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    double val = 0.0;
    if (!seh_read_varuint_float(&self->address, &val)) return throw_access_violation(env, self->address);
    napi_value out = nullptr;
    napi_create_double(env, val, &out);
    return out;
}

napi_value np_read_varint_float(napi_env env, napi_callback_info info) {
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, nullptr, nullptr, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    double val = 0.0;
    if (!seh_read_varint_float(&self->address, &val)) return throw_access_violation(env, self->address);
    napi_value out = nullptr;
    napi_create_double(env, val, &out);
    return out;
}

napi_value np_write_varuint(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    uint32_t val = 0;
    if (argc >= 1 && !try_arg_to_uint32(env, argv[0], 0, &val)) return nullptr;
    if (!seh_write_varuint32(&self->address, val)) return throw_access_violation(env, self->address);
    return nullptr;
}

napi_value np_write_varint(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    int32_t v = 0;
    if (argc >= 1 && !try_arg_to_int32(env, argv[0], 0, &v)) return nullptr;
    uint32_t zigzag = (static_cast<uint32_t>(v) << 1) ^ static_cast<uint32_t>(v >> 31);
    if (!seh_write_varuint32(&self->address, zigzag)) return throw_access_violation(env, self->address);
    return nullptr;
}

napi_value np_write_varbin(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    MallocBuf<char16_t> s;
    size_t slen = 0;
    if (argc >= 1 && !try_arg_to_u16(env, argv[0], &s, &slen)) return nullptr;
    if (slen == 0) {
        if (!seh_write_pod<uint8_t>(self->address, 0)) return throw_access_violation(env, self->address);
        self->address++;
        return nullptr;
    }
    const char16_t* data = s.data();
    uint32_t acc = 0;
    int bit_pos = 0;
    size_t last = slen - 1;
    for (size_t i = 0; i < last; ++i) {
        acc |= static_cast<uint32_t>(static_cast<uint16_t>(data[i])) << bit_pos;
        bit_pos += 16;
        while (bit_pos > 7) {
            uint8_t b = static_cast<uint8_t>((acc & 0x7Fu) | 0x80u);
            if (!seh_write_pod(self->address, b)) return throw_access_violation(env, self->address);
            self->address++;
            acc >>= 7;
            bit_pos -= 7;
        }
    }
    acc |= static_cast<uint32_t>(static_cast<uint16_t>(data[last])) << bit_pos;
    for (;;) {
        if (acc <= 0x7Fu) {
            uint8_t b = static_cast<uint8_t>(acc);
            if (!seh_write_pod(self->address, b)) return throw_access_violation(env, self->address);
            self->address++;
            break;
        }
        uint8_t b = static_cast<uint8_t>((acc & 0x7Fu) | 0x80u);
        if (!seh_write_pod(self->address, b)) return throw_access_violation(env, self->address);
        self->address++;
        acc >>= 7;
    }
    return nullptr;
}

napi_value np_write_varstring(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value argv[2] = {nullptr, nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);

    int32_t encoding = Encoding::kUtf8;
    if (argc >= 2 && !try_arg_to_int32(env, argv[1], Encoding::kUtf8, &encoding)) return nullptr;
    if (!is_text_encoding(encoding)) {
        return throw_invalid_encoding(env, encoding);
    }

    MallocBuf<char> bytes;
    size_t blen = 0;
    if (argc >= 1 && !try_encode_text_bytes(env, argv[0], encoding, &bytes, &blen)) return nullptr;
    if (blen > 0xFFFFFFFFu) return throw_range_error(env, "VarString length exceeds 32-bit unsigned range");

    if (!seh_write_varuint32(&self->address, static_cast<uint32_t>(blen))) {
        return throw_access_violation(env, self->address);
    }
    if (blen > 0 && !seh_memcpy(self->address, bytes.data(), blen)) {
        return throw_access_violation(env, self->address);
    }
    self->address += blen;
    return nullptr;
}

napi_value np_write_bin(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value argv[2] = {nullptr, nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    MallocBuf<char16_t> s;
    size_t slen = 0;
    if (argc >= 1 && !try_arg_to_u16(env, argv[0], &s, &slen)) return nullptr;
    size_t bytes = slen * sizeof(char16_t);
    uint8_t* p = self->address;
    if (bytes > 0 && !seh_memcpy(p, s.data(), bytes)) return throw_access_violation(env, p);
    self->address = p + bytes;
    return nullptr;
}

// D1: Refuse NaN, +/-Infinity, and out-of-64-bit-range values before writing any byte.
napi_value np_write_varuint_float(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    double v = NAN;
    if (argc >= 1 && !try_arg_to_double(env, argv[0], NAN, &v)) return nullptr;
    constexpr double kTwo64 = 18446744073709551616.0;
    if (!std::isfinite(v) || v < 0.0 || v >= kTwo64) {
        return throw_range_error(env, "Value out of range for 64-bit unsigned varint");
    }
    uint64_t u = static_cast<uint64_t>(std::floor(v));
    if (!seh_write_varuint64(&self->address, u)) return throw_access_violation(env, self->address);
    return nullptr;
}

napi_value np_write_varint_float(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    double v = NAN;
    if (argc >= 1 && !try_arg_to_double(env, argv[0], NAN, &v)) return nullptr;
    constexpr double kNegTwo63 = -9223372036854775808.0;
    constexpr double kTwo63 = 9223372036854775808.0;
    if (!std::isfinite(v) || v < kNegTwo63 || v >= kTwo63) {
        return throw_range_error(env, "Value out of range for 64-bit signed varint");
    }
    int64_t iv = static_cast<int64_t>(std::trunc(v));
    uint64_t zigzag = (static_cast<uint64_t>(iv) << 1) ^ static_cast<uint64_t>(iv >> 63);
    if (!seh_write_varuint64(&self->address, zigzag)) return throw_access_violation(env, self->address);
    return nullptr;
}

napi_value np_read_js_value_ref(napi_env env, napi_callback_info info) {
    napi_value this_arg = nullptr;
    napi_get_cb_info(env, info, nullptr, nullptr, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    uint64_t h = 0;
    if (!seh_read_pod(self->address, &h)) return throw_access_violation(env, self->address);
    self->address += 8;
    napi_value out = g_state->handles->resolve(env, h);
    if (!out) napi_get_undefined(env, &out);
    return out;
}

napi_value np_write_js_value_ref(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value argv[1] = {nullptr}, this_arg = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, nullptr);
    REQUIRE_THIS_NATIVE(self);
    napi_value val = nullptr;
    if (argc >= 1) val = argv[0]; else napi_get_undefined(env, &val);
    uint64_t h = g_state->handles->to_handle(env, val);
    uint8_t* p = self->address;
    if (!seh_write_pod(p, h)) return throw_access_violation(env, p);
    self->address = p + 8;
    return nullptr;
}

// Helper: set up JS class inheritance (Child.prototype -> Parent.prototype AND Child -> Parent)
static napi_status set_class_inherits(napi_env env, napi_value child_ctor, napi_value parent_ctor) {
    napi_value global = nullptr, obj_ctor = nullptr, set_proto_fn = nullptr;
    napi_status st;
    if ((st = napi_get_global(env, &global)) != napi_ok) return st;
    if ((st = napi_get_named_property(env, global, "Object", &obj_ctor)) != napi_ok) return st;
    if ((st = napi_get_named_property(env, obj_ctor, "setPrototypeOf", &set_proto_fn)) != napi_ok) return st;

    napi_value child_proto = nullptr, parent_proto = nullptr;
    if ((st = napi_get_named_property(env, child_ctor, "prototype", &child_proto)) != napi_ok) return st;
    if ((st = napi_get_named_property(env, parent_ctor, "prototype", &parent_proto)) != napi_ok) return st;

    napi_value ignored = nullptr;
    napi_value args1[2] = {child_proto, parent_proto};
    if ((st = napi_call_function(env, obj_ctor, set_proto_fn, 2, args1, &ignored)) != napi_ok) return st;
    napi_value args2[2] = {child_ctor, parent_ctor};
    if ((st = napi_call_function(env, obj_ctor, set_proto_fn, 2, args2, &ignored)) != napi_ok) return st;
    return napi_ok;
}

} // namespace

// ============================================================================
// Public shared helpers declared in bdsx_core.h
// ============================================================================

#ifndef BDSX_RELEASE_BUILD
void pointer_tracker_stats(size_t out[3]) noexcept {
    size_t waiting = 0;
    for (const DeadOwned& slot : g_tracker.dead) {
        if (slot.obj) ++waiting;
    }
    out[0] = g_tracker.ring.size();
    out[1] = waiting;
    out[2] = g_tracker.dead_bytes;
}
#endif

PointerObject* unwrap_pointer(napi_env env, napi_value val) noexcept {
    return unwrap_pointer_fast(env, val);
}

bool extract_bufferable(napi_env env, napi_value val, uint8_t** data_out, size_t* len_out) noexcept {
    if (!val) return false;
    bool is_ta = false;
    if (napi_is_typedarray(env, val, &is_ta) == napi_ok && is_ta) {
        napi_typedarray_type type;
        size_t elem_len = 0, byte_offset = 0;
        void* data = nullptr;
        napi_value ab = nullptr;
        if (napi_get_typedarray_info(env, val, &type, &elem_len, &data, &ab, &byte_offset) == napi_ok) {
            size_t elem_size = 1;
            switch (type) {
                case napi_int8_array:
                case napi_uint8_array:
                case napi_uint8_clamped_array: elem_size = 1; break;
                case napi_int16_array:
                case napi_uint16_array: elem_size = 2; break;
                case napi_int32_array:
                case napi_uint32_array:
                case napi_float32_array: elem_size = 4; break;
                case napi_float64_array:
                case napi_bigint64_array:
                case napi_biguint64_array: elem_size = 8; break;
#ifdef NODE_API_HAS_FLOAT16_ARRAY
                case napi_float16_array: elem_size = 2; break;
#endif
            }
            *data_out = static_cast<uint8_t*>(data);
            *len_out = elem_len * elem_size;
            return true;
        }
    }
    bool is_ab = false;
    if (napi_is_arraybuffer(env, val, &is_ab) == napi_ok && is_ab) {
        void* data = nullptr;
        size_t len = 0;
        if (napi_get_arraybuffer_info(env, val, &data, &len) == napi_ok) {
            *data_out = static_cast<uint8_t*>(data);
            *len_out = len;
            return true;
        }
    }
    bool is_dv = false;
    if (napi_is_dataview(env, val, &is_dv) == napi_ok && is_dv) {
        size_t len = 0, byte_offset = 0;
        void* data = nullptr;
        napi_value ab = nullptr;
        if (napi_get_dataview_info(env, val, &len, &data, &ab, &byte_offset) == napi_ok) {
            *data_out = static_cast<uint8_t*>(data);
            *len_out = len;
            return true;
        }
    }
    return false;
}

static napi_value make_pointer_from_ref(napi_env env, napi_ref ctor_ref, const void* addr) {
    napi_value ctor = nullptr;
    if (napi_get_reference_value(env, ctor_ref, &ctor) != napi_ok || !ctor) return nullptr;
    napi_value inst = nullptr;
    if (napi_new_instance(env, ctor, 0, nullptr, &inst) != napi_ok) return nullptr;
    if (PointerObject* p = unwrap_pointer(env, inst)) {
        p->address = const_cast<uint8_t*>(static_cast<const uint8_t*>(addr));
    }
    return inst;
}

napi_value make_void_pointer(napi_env env, const void* addr) {
    return make_pointer_from_ref(env, g_state->ctor_void_pointer, addr);
}

napi_value make_static_pointer(napi_env env, const void* addr) {
    return make_pointer_from_ref(env, g_state->ctor_static_pointer, addr);
}

napi_value make_native_pointer(napi_env env, const void* addr) {
    return make_pointer_from_ref(env, g_state->ctor_native_pointer, addr);
}

napi_value make_pointer_as_ctor(napi_env env, napi_value ctor, const void* addr) {
    return construct_pointer_as(env, ctor, addr, "Need a pointer constructor");
}

// Defines a class without V8 FunctionTemplate prototype receiver signatures so
// sibling/derived native classes (StaticPointer, AllocatedPointer, StructurePointer,
// NativePointer) and JS subclasses can invoke all inherited methods seamlessly.
// Every method enforces class-accurate receiver checks via REQUIRE_THIS_{VOID,STATIC,NATIVE}.
static napi_status define_pointer_class(napi_env env,
                                        const char* name,
                                        napi_callback ctor_cb,
                                        size_t prop_count,
                                        const napi_property_descriptor* props,
                                        napi_value* ctor_out) {
    napi_status st = napi_define_class(env, name, NAPI_AUTO_LENGTH, ctor_cb, nullptr, 0, nullptr, ctor_out);
    if (st != napi_ok) return st;

    napi_value proto = nullptr;
    st = napi_get_named_property(env, *ctor_out, "prototype", &proto);
    if (st != napi_ok) return st;

    std::vector<napi_property_descriptor> static_props;
    std::vector<napi_property_descriptor> proto_props;
    static_props.reserve(prop_count);
    proto_props.reserve(prop_count);
    for (size_t i = 0; i < prop_count; ++i) {
        napi_property_descriptor d = props[i];
        if ((d.attributes & napi_static) != 0) {
            d.attributes = static_cast<napi_property_attributes>(d.attributes & ~napi_static);
            static_props.push_back(d);
        } else {
            proto_props.push_back(d);
        }
    }
    if (!static_props.empty()) {
        st = napi_define_properties(env, *ctor_out, static_props.size(), static_props.data());
        if (st != napi_ok) return st;
    }
    if (!proto_props.empty()) {
        st = napi_define_properties(env, proto, proto_props.size(), proto_props.data());
        if (st != napi_ok) return st;
    }
    return napi_ok;
}

struct ExtMethodSpec {
    const char* name;
    napi_callback raw_cb;
    uint8_t kind; // 0 = wrapGet, 1 = wrapSet, 2 = wrapRead, 3 = wrapWrite
};

static napi_status install_ext_methods(napi_env env,
                                       napi_value proto,
                                       napi_value wrap_fns[4],
                                       const ExtMethodSpec* specs,
                                       size_t count) {
    napi_value undef = nullptr;
    napi_status st = napi_get_undefined(env, &undef);
    if (st != napi_ok) return st;

    std::vector<napi_property_descriptor> descs;
    descs.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        napi_value raw_fn = nullptr;
        st = napi_create_function(env, specs[i].name, NAPI_AUTO_LENGTH, specs[i].raw_cb, nullptr, &raw_fn);
        if (st != napi_ok) return st;
        napi_value name_val = nullptr;
        st = napi_create_string_utf8(env, specs[i].name, NAPI_AUTO_LENGTH, &name_val);
        if (st != napi_ok) return st;
        napi_value args[2] = {raw_fn, name_val};
        napi_value wrapped = nullptr;
        st = napi_call_function(env, undef, wrap_fns[specs[i].kind], 2, args, &wrapped);
        if (st != napi_ok) return st;
        descs.push_back({specs[i].name, nullptr, nullptr, nullptr, nullptr, wrapped, napi_default_method, nullptr});
    }
    return napi_define_properties(env, proto, descs.size(), descs.data());
}

napi_status init_pointers(napi_env env, napi_value exports, AddonState* state) {
    napi_status st;
    constexpr napi_property_attributes kStaticMethodAttr =
        static_cast<napi_property_attributes>(napi_static | napi_default_method);
    constexpr napi_property_attributes kStaticPropAttr =
        static_cast<napi_property_attributes>(napi_static | napi_default_jsproperty);

    // 0. The brand script.
    // A standard ES private field #p holds the External of the PointerObject. It is invisible to
    // Reflect.ownKeys, is not inherited through Object.create(ptr), and optimized code loads it with
    // an inline cache, where napi_unwrap looks a private symbol up on every call.
    // - An object gets #p at its first accessor call (s): the constructors stay free of JS, and
    //   objects that are only passed on never pay for it. If the field cannot be put on (stack
    //   limit), the call still works and the next one tries again.
    // - The raw accessor r is called with the pointer object as receiver, although it reads only the
    //   External. As receiver of the native call the object is on the stack for as long as r runs;
    //   optimized code does not otherwise keep an object alive after its last use.
    // - wrapMake builds add, sub, addBin and subBin (see ctor_native_pointer).
    static constexpr const char kPtrBrandScript[] =
        "(function(X,T){"
        "'use strict';"
        "class _B{constructor(o){return o;}}"
        "class _P extends _B{"
        "#p;"
        "constructor(o,e){super(o);this.#p=e;}"
        "static s(o){const e=X(o);try{new _P(o,e);}catch(_){}return e;}"
        "static wrapGet(r,n){const o={[n](a){const p=#p in this?this.#p:_P.s(this);return a===undefined?r.call(this,p):r.call(this,p,a);}};return o[n];}"
        "static wrapSet(r,n){const o={[n](v,a){const p=#p in this?this.#p:_P.s(this);return a===undefined?r.call(this,p,v):r.call(this,p,v,a);}};return o[n];}"
        "static wrapRead(r,n){const o={[n](){return r.call(this,#p in this?this.#p:_P.s(this));}};return o[n];}"
        "static wrapWrite(r,n){const o={[n](v){return r.call(this,#p in this?this.#p:_P.s(this),v);}};return o[n];}"
        "}"
        "function wrapMake(C,m,n){"
        "const o=m<2"
        "?{[n](a,b){const c=arguments.length;return c===0?new C(T,this,m):c===1?new C(T,this,m,a):new C(T,this,m,a,b);}}"
        ":{[n](a){return arguments.length===0?new C(T,this,m):new C(T,this,m,a);}};"
        "return o[n];}"
        "return {Brand:_P,wrapGet:_P.wrapGet,wrapSet:_P.wrapSet,wrapRead:_P.wrapRead,wrapWrite:_P.wrapWrite,wrapMake:wrapMake};"
        "})";
    napi_value brand_src = nullptr;
    napi_value brand_res = nullptr;
    if ((st = napi_create_string_utf8(env, kPtrBrandScript, NAPI_AUTO_LENGTH, &brand_src)) != napi_ok) return st;
    napi_value brand_factory = nullptr;
    napi_value brand_undef = nullptr;
    napi_value brand_args[2] = {nullptr, nullptr};
    if ((st = napi_run_script(env, brand_src, &brand_factory)) != napi_ok) return st;
    if ((st = napi_get_undefined(env, &brand_undef)) != napi_ok) return st;
    if ((st = napi_create_function(env, "extOf", NAPI_AUTO_LENGTH, ptr_ext_of, nullptr, &brand_args[0])) != napi_ok) return st;
    if ((st = napi_create_external(env, const_cast<char*>(&kMakeTokenTag), nullptr, nullptr, &brand_args[1])) != napi_ok) return st;
    if ((st = napi_call_function(env, brand_undef, brand_factory, 2, brand_args, &brand_res)) != napi_ok) return st;
    napi_value brand_ctor = nullptr;
    napi_value wrap_fns[4] = {nullptr, nullptr, nullptr, nullptr};
    if ((st = napi_get_named_property(env, brand_res, "Brand", &brand_ctor)) != napi_ok) return st;
    if ((st = napi_get_named_property(env, brand_res, "wrapGet", &wrap_fns[0])) != napi_ok) return st;
    if ((st = napi_get_named_property(env, brand_res, "wrapSet", &wrap_fns[1])) != napi_ok) return st;
    if ((st = napi_get_named_property(env, brand_res, "wrapRead", &wrap_fns[2])) != napi_ok) return st;
    if ((st = napi_get_named_property(env, brand_res, "wrapWrite", &wrap_fns[3])) != napi_ok) return st;
    napi_value wrap_make = nullptr;
    if ((st = napi_get_named_property(env, brand_res, "wrapMake", &wrap_make)) != napi_ok) return st;
    if ((st = napi_create_reference(env, brand_ctor, 1, &state->ptr_brand_ctor)) != napi_ok) return st;

    // 1. VoidPointer
    napi_property_descriptor vp_props[] = {
        {"getAddressLow", nullptr, vp_get_address_low, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"getAddressHigh", nullptr, vp_get_address_high, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"getAddressBin", nullptr, vp_get_address_bin, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"getAddressAsFloat", nullptr, vp_get_address_as_float, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"addressOfThis", nullptr, vp_address_of_this, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"equals", nullptr, vp_equals, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"equalsptr", nullptr, vp_equals, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"subptr", nullptr, vp_subptr, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"as", nullptr, vp_as, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"addAs", nullptr, vp_add_as, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"subAs", nullptr, vp_sub_as, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"addBinAs", nullptr, vp_add_bin_as, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"subBinAs", nullptr, vp_sub_bin_as, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"isNull", nullptr, vp_is_null, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"isNotNull", nullptr, vp_is_not_null, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"toString", nullptr, vp_to_string, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"fromAddress", nullptr, vp_from_address, nullptr, nullptr, nullptr, kStaticMethodAttr, nullptr},
        {"fromAddressBin", nullptr, vp_from_address_bin, nullptr, nullptr, nullptr, kStaticMethodAttr, nullptr},
        {"fromAddressBuffer", nullptr, vp_from_address_buffer, nullptr, nullptr, nullptr, kStaticMethodAttr, nullptr},
        {"fromAddressString", nullptr, vp_from_address_string, nullptr, nullptr, nullptr, kStaticMethodAttr, nullptr},
        {"fromAddressFloat", nullptr, vp_from_address_float, nullptr, nullptr, nullptr, kStaticMethodAttr, nullptr},
    };
    napi_value vp_ctor = nullptr;
    st = define_pointer_class(env, "VoidPointer", ctor_void_pointer,
                              sizeof(vp_props) / sizeof(vp_props[0]), vp_props, &vp_ctor);
    if (st != napi_ok) return st;

    // 2. StaticPointer extends VoidPointer
    napi_property_descriptor sp_props[] = {
        {"getNullablePointer", nullptr, sp_get_nullable_pointer, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"getNullablePointerAs", nullptr, sp_get_nullable_pointer_as, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"getPointer", nullptr, sp_get_pointer, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"getPointerAs", nullptr, sp_get_pointer_as, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"getString", nullptr, sp_get_string, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"getBuffer", nullptr, sp_get_buffer, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"getCxxString", nullptr, sp_get_cxx_string, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"fill", nullptr, sp_fill, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"copyFrom", nullptr, sp_copy_from, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"copyTo", nullptr, sp_copy_to, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"setPointer", nullptr, sp_set_pointer, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"setString", nullptr, sp_set_string, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"setBuffer", nullptr, sp_set_buffer, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"setCxxString", nullptr, sp_set_cxx_string, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"getBin", nullptr, sp_get_bin, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"getBin64", nullptr, sp_get_bin64, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"setBin", nullptr, sp_set_bin, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"isoVolatileLoad8", nullptr, sp_vol_load8, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"isoVolatileLoad16", nullptr, sp_vol_load16, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"isoVolatileLoad32", nullptr, sp_vol_load32, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"isoVolatileLoad64", nullptr, sp_vol_load64, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"isoVolatileStore8", nullptr, sp_vol_store8, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"isoVolatileStore16", nullptr, sp_vol_store16, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"isoVolatileStore32", nullptr, sp_vol_store32, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"isoVolatileStore64", nullptr, sp_vol_store64, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"interlockedIncrement16", nullptr, sp_inc16, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"interlockedIncrement32", nullptr, sp_inc32, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"interlockedIncrement64", nullptr, sp_inc64, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"interlockedDecrement16", nullptr, sp_dec16, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"interlockedDecrement32", nullptr, sp_dec32, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"interlockedDecrement64", nullptr, sp_dec64, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"interlockedCompareExchange8", nullptr, sp_cmpxchg8, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"interlockedCompareExchange16", nullptr, sp_cmpxchg16, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"interlockedCompareExchange32", nullptr, sp_cmpxchg32, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"interlockedCompareExchange64", nullptr, sp_cmpxchg64, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"getJsValueRef", nullptr, sp_get_js_value_ref, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"setJsValueRef", nullptr, sp_set_js_value_ref, nullptr, nullptr, nullptr, napi_default_method, nullptr},
    };
    napi_value sp_ctor = nullptr;
    st = define_pointer_class(env, "StaticPointer", ctor_static_pointer,
                              sizeof(sp_props) / sizeof(sp_props[0]), sp_props, &sp_ctor);
    if (st != napi_ok) return st;
    napi_value sp_proto = nullptr;
    if ((st = napi_get_named_property(env, sp_ctor, "prototype", &sp_proto)) != napi_ok) return st;
    const ExtMethodSpec sp_ext_specs[] = {
        {"getBoolean", sp_get_scalar_ext<bool>, 0},
        {"getUint8", sp_get_scalar_ext<uint8_t>, 0},
        {"getUint16", sp_get_scalar_ext<uint16_t>, 0},
        {"getUint32", sp_get_scalar_ext<uint32_t>, 0},
        {"getUint64AsFloat", sp_get_scalar_ext<uint64_t>, 0},
        {"getInt8", sp_get_scalar_ext<int8_t>, 0},
        {"getInt16", sp_get_scalar_ext<int16_t>, 0},
        {"getInt32", sp_get_scalar_ext<int32_t>, 0},
        {"getInt64AsFloat", sp_get_scalar_ext<int64_t>, 0},
        {"getFloat32", sp_get_scalar_ext<float>, 0},
        {"getFloat64", sp_get_scalar_ext<double>, 0},
        {"setBoolean", sp_set_scalar_ext<bool>, 1},
        {"setUint8", sp_set_scalar_ext<uint8_t>, 1},
        {"setUint16", sp_set_scalar_ext<uint16_t>, 1},
        {"setUint32", sp_set_scalar_ext<uint32_t>, 1},
        {"setUint64WithFloat", sp_set_scalar_ext<uint64_t>, 1},
        {"setInt8", sp_set_scalar_ext<int8_t>, 1},
        {"setInt16", sp_set_scalar_ext<int16_t>, 1},
        {"setInt32", sp_set_scalar_ext<int32_t>, 1},
        {"setInt64WithFloat", sp_set_scalar_ext<int64_t>, 1},
        {"setFloat32", sp_set_scalar_ext<float>, 1},
        {"setFloat64", sp_set_scalar_ext<double>, 1},
        {"setInt32To64WithZero", sp_set_int32_to_64_zero_ext, 1},
        {"setFloat32To64WithZero", sp_set_float32_to_64_zero_ext, 1},
    };
    if ((st = install_ext_methods(env, sp_proto, wrap_fns, sp_ext_specs,
                                  sizeof(sp_ext_specs) / sizeof(sp_ext_specs[0]))) != napi_ok) {
        return st;
    }
    if ((st = set_class_inherits(env, sp_ctor, vp_ctor)) != napi_ok) return st;

    // 3. AllocatedPointer extends StaticPointer
    napi_property_descriptor ap_props[] = {
        {"fromString", nullptr, ap_from_string, nullptr, nullptr, nullptr, kStaticMethodAttr, nullptr},
    };
    napi_value ap_ctor = nullptr;
    st = define_pointer_class(env, "AllocatedPointer", ctor_allocated_pointer,
                              sizeof(ap_props) / sizeof(ap_props[0]), ap_props, &ap_ctor);
    if (st != napi_ok) return st;
    if ((st = set_class_inherits(env, ap_ctor, sp_ctor)) != napi_ok) return st;

    // 4. StructurePointer extends StaticPointer
    napi_value sym_desc_size = nullptr, sym_desc_ctor = nullptr, sym_desc_dtor = nullptr;
    napi_value sym_size = nullptr, sym_ctor = nullptr, sym_dtor = nullptr;
    if ((st = napi_create_string_utf8(env, "structure-size", NAPI_AUTO_LENGTH, &sym_desc_size)) != napi_ok) return st;
    if ((st = napi_create_string_utf8(env, "native-ctor", NAPI_AUTO_LENGTH, &sym_desc_ctor)) != napi_ok) return st;
    if ((st = napi_create_string_utf8(env, "native-dtor", NAPI_AUTO_LENGTH, &sym_desc_dtor)) != napi_ok) return st;
    if ((st = napi_create_symbol(env, sym_desc_size, &sym_size)) != napi_ok) return st;
    if ((st = napi_create_symbol(env, sym_desc_ctor, &sym_ctor)) != napi_ok) return st;
    if ((st = napi_create_symbol(env, sym_desc_dtor, &sym_dtor)) != napi_ok) return st;

    napi_property_descriptor stp_props[] = {
        {"contentSize", nullptr, nullptr, nullptr, nullptr, sym_size, kStaticPropAttr, nullptr},
        {"nativeCtor", nullptr, nullptr, nullptr, nullptr, sym_ctor, kStaticPropAttr, nullptr},
        {"nativeDtor", nullptr, nullptr, nullptr, nullptr, sym_dtor, kStaticPropAttr, nullptr},
    };
    napi_value stp_ctor = nullptr;
    st = define_pointer_class(env, "StructurePointer", ctor_structure_pointer,
                              sizeof(stp_props) / sizeof(stp_props[0]), stp_props, &stp_ctor);
    if (st != napi_ok) return st;
    if ((st = set_class_inherits(env, stp_ctor, sp_ctor)) != napi_ok) return st;

    // 5. NativePointer extends StaticPointer
    napi_property_descriptor np_props[] = {
        {"move", nullptr, np_move, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"setAddressPointer", nullptr, np_set_address_pointer, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"setAddress", nullptr, np_set_address, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"setAddressBin", nullptr, np_set_address_bin, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"setAddressFromBuffer", nullptr, np_set_address_from_buffer, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"setAddressFromString", nullptr, np_set_address_from_string, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"setAddressWithFloat", nullptr, np_set_address_with_float, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"readPointer", nullptr, np_read_pointer, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"readString", nullptr, np_read_string, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"readBuffer", nullptr, np_read_buffer, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"readCxxString", nullptr, np_read_cxx_string, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"writePointer", nullptr, np_write_pointer, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"writeString", nullptr, np_write_string, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"writeBuffer", nullptr, np_write_buffer, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"writeCxxString", nullptr, np_write_cxx_string, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"readVarUint", nullptr, np_read_varuint, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"readVarInt", nullptr, np_read_varint, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"readVarBin", nullptr, np_read_varbin, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"readVarString", nullptr, np_read_varstring, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"readBin", nullptr, np_read_bin, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"readBin64", nullptr, np_read_bin64, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"readVarUintAsFloat", nullptr, np_read_varuint_float, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"readVarIntAsFloat", nullptr, np_read_varint_float, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"writeVarUint", nullptr, np_write_varuint, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"writeVarInt", nullptr, np_write_varint, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"writeVarBin", nullptr, np_write_varbin, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"writeVarString", nullptr, np_write_varstring, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"writeBin", nullptr, np_write_bin, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"writeVarUintWithFloat", nullptr, np_write_varuint_float, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"writeVarIntWithFloat", nullptr, np_write_varint_float, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"readJsValueRef", nullptr, np_read_js_value_ref, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"writeJsValueRef", nullptr, np_write_js_value_ref, nullptr, nullptr, nullptr, napi_default_method, nullptr},
    };
    napi_value np_ctor = nullptr;
    st = define_pointer_class(env, "NativePointer", ctor_native_pointer,
                              sizeof(np_props) / sizeof(np_props[0]), np_props, &np_ctor);
    if (st != napi_ok) return st;
    napi_value np_proto = nullptr;
    if ((st = napi_get_named_property(env, np_ctor, "prototype", &np_proto)) != napi_ok) return st;
    const ExtMethodSpec np_ext_specs[] = {
        {"readBoolean", np_read_scalar_ext<bool>, 2},
        {"readUint8", np_read_scalar_ext<uint8_t>, 2},
        {"readUint16", np_read_scalar_ext<uint16_t>, 2},
        {"readUint32", np_read_scalar_ext<uint32_t>, 2},
        {"readUint64AsFloat", np_read_scalar_ext<uint64_t>, 2},
        {"readInt8", np_read_scalar_ext<int8_t>, 2},
        {"readInt16", np_read_scalar_ext<int16_t>, 2},
        {"readInt32", np_read_scalar_ext<int32_t>, 2},
        {"readInt64AsFloat", np_read_scalar_ext<int64_t>, 2},
        {"readFloat32", np_read_scalar_ext<float>, 2},
        {"readFloat64", np_read_scalar_ext<double>, 2},
        {"writeBoolean", np_write_scalar_ext<bool>, 3},
        {"writeUint8", np_write_scalar_ext<uint8_t>, 3},
        {"writeUint16", np_write_scalar_ext<uint16_t>, 3},
        {"writeUint32", np_write_scalar_ext<uint32_t>, 3},
        {"writeUint64WithFloat", np_write_scalar_ext<uint64_t>, 3},
        {"writeInt8", np_write_scalar_ext<int8_t>, 3},
        {"writeInt16", np_write_scalar_ext<int16_t>, 3},
        {"writeInt32", np_write_scalar_ext<int32_t>, 3},
        {"writeInt64WithFloat", np_write_scalar_ext<int64_t>, 3},
        {"writeFloat32", np_write_scalar_ext<float>, 3},
        {"writeFloat64", np_write_scalar_ext<double>, 3},
    };
    if ((st = install_ext_methods(env, np_proto, wrap_fns, np_ext_specs,
                                  sizeof(np_ext_specs) / sizeof(np_ext_specs[0]))) != napi_ok) {
        return st;
    }
    if ((st = set_class_inherits(env, np_ctor, sp_ctor)) != napi_ok) return st;

    // add, sub, addBin and subBin of every pointer class: shims that construct a NativePointer.
    {
        static const char* const kMakeNames[4] = {"add", "sub", "addBin", "subBin"};
        napi_value vp_proto = nullptr;
        if ((st = napi_get_named_property(env, vp_ctor, "prototype", &vp_proto)) != napi_ok) return st;
        napi_property_descriptor make_descs[4];
        for (int32_t mode = 0; mode < 4; ++mode) {
            napi_value args[3] = {np_ctor, nullptr, nullptr};
            napi_value shim = nullptr;
            if ((st = napi_create_int32(env, mode, &args[1])) != napi_ok) return st;
            if ((st = napi_create_string_utf8(env, kMakeNames[mode], NAPI_AUTO_LENGTH, &args[2])) != napi_ok) return st;
            if ((st = napi_call_function(env, brand_undef, wrap_make, 3, args, &shim)) != napi_ok) return st;
            make_descs[mode] = {kMakeNames[mode], nullptr, nullptr, nullptr, nullptr, shim, napi_default_method, nullptr};
        }
        if ((st = napi_define_properties(env, vp_proto, 4, make_descs)) != napi_ok) return st;
    }

    // Cache constructor and symbol refs (status-checked)
    if ((st = napi_create_reference(env, vp_ctor, 1, &state->ctor_void_pointer)) != napi_ok) return st;
    if ((st = napi_create_reference(env, sp_ctor, 1, &state->ctor_static_pointer)) != napi_ok) return st;
    if ((st = napi_create_reference(env, ap_ctor, 1, &state->ctor_allocated_pointer)) != napi_ok) return st;
    if ((st = napi_create_reference(env, stp_ctor, 1, &state->ctor_structure_pointer)) != napi_ok) return st;
    if ((st = napi_create_reference(env, np_ctor, 1, &state->ctor_native_pointer)) != napi_ok) return st;
    state->native_pointer_handle = state->handles->to_handle(env, np_ctor);
    if ((st = napi_create_reference(env, sym_size, 1, &state->sym_content_size)) != napi_ok) return st;
    if ((st = napi_create_reference(env, sym_ctor, 1, &state->sym_native_ctor)) != napi_ok) return st;
    if ((st = napi_create_reference(env, sym_dtor, 1, &state->sym_native_dtor)) != napi_ok) return st;

    if ((st = napi_set_named_property(env, exports, "VoidPointer", vp_ctor)) != napi_ok) return st;
    if ((st = napi_set_named_property(env, exports, "StaticPointer", sp_ctor)) != napi_ok) return st;
    if ((st = napi_set_named_property(env, exports, "PrivatePointer", sp_ctor)) != napi_ok) return st;
    if ((st = napi_set_named_property(env, exports, "AllocatedPointer", ap_ctor)) != napi_ok) return st;
    if ((st = napi_set_named_property(env, exports, "StructurePointer", stp_ctor)) != napi_ok) return st;
    if ((st = napi_set_named_property(env, exports, "NativePointer", np_ctor)) != napi_ok) return st;
    return napi_ok;
}

} // namespace bdsx
