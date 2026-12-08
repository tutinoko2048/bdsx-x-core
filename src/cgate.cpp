#include "bdsx_core.h"

#include <algorithm>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

namespace bdsx {

namespace {

// Pool allocator for executable machine code (packs small thunks into 64 KiB RWX pages).
class ExecutablePool {
public:
    void* alloc(size_t size, size_t alignment) {
        if (alignment == 0) alignment = 1;
        // Round alignment up to power of two if needed
        if ((alignment & (alignment - 1)) != 0) {
            size_t p = 1;
            while (p < alignment) p <<= 1;
            alignment = p;
        }
        if (size == 0) size = 1;

        std::lock_guard<std::mutex> lock(mu_);
        constexpr size_t kDefaultChunkSize = 64 * 1024;

        if (size > kDefaultChunkSize / 2) {
            size_t alloc_sz = (size + 4095) & ~size_t(4095);
            void* mem = VirtualAlloc(nullptr, alloc_sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (!mem) return nullptr;
            chunks_.push_back({static_cast<uint8_t*>(mem), alloc_sz, alloc_sz});
            return mem;
        }

        for (auto& c : chunks_) {
            uintptr_t cur = reinterpret_cast<uintptr_t>(c.base + c.used);
            uintptr_t aligned = (cur + alignment - 1) & ~(alignment - 1);
            size_t new_used = static_cast<size_t>(aligned - reinterpret_cast<uintptr_t>(c.base)) + size;
            if (new_used <= c.capacity) {
                c.used = new_used;
                return reinterpret_cast<void*>(aligned);
            }
        }

        void* mem = VirtualAlloc(nullptr, kDefaultChunkSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!mem) return nullptr;
        uintptr_t base = reinterpret_cast<uintptr_t>(mem);
        uintptr_t aligned = (base + alignment - 1) & ~(alignment - 1);
        size_t used = static_cast<size_t>(aligned - base) + size;
        chunks_.push_back({static_cast<uint8_t*>(mem), kDefaultChunkSize, used});
        return reinterpret_cast<void*>(aligned);
    }

private:
    struct Chunk {
        uint8_t* base;
        size_t capacity;
        size_t used;
    };
    std::mutex mu_;
    std::vector<Chunk> chunks_;
};

ExecutablePool& get_exec_pool() {
    static ExecutablePool pool;
    return pool;
}

napi_value cb_get_module_handle_w(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1] = {nullptr};
    napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);

    HMODULE mod = nullptr;
    if (argc == 0) {
        mod = GetModuleHandleW(nullptr);
    } else {
        napi_valuetype t = napi_undefined;
        napi_typeof(env, argv[0], &t);
        if (t == napi_null || t == napi_undefined) {
            mod = GetModuleHandleW(nullptr);
        } else {
            napi_value str_val = nullptr;
            if (napi_coerce_to_string(env, argv[0], &str_val) != napi_ok) return nullptr;
            size_t len = 0;
            napi_get_value_string_utf16(env, str_val, nullptr, 0, &len);
            std::u16string buf(len + 1, u'\0');
            napi_get_value_string_utf16(env, str_val, buf.data(), buf.size(), &len);
            mod = GetModuleHandleW(reinterpret_cast<LPCWSTR>(buf.c_str()));
        }
    }
    return make_void_pointer(env, mod);
}

napi_value cb_get_proc_address(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {nullptr, nullptr};
    napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
    if (argc < 2) {
        return throw_type_error(env, "GetProcAddress requires (nativeModule, name)");
    }
    PointerObject* mod = unwrap_pointer(env, argv[0]);
    if (!mod) {
        return throw_type_error(env, "1st argument must be VoidPointer");
    }
    napi_value str_val = nullptr;
    if (napi_coerce_to_string(env, argv[1], &str_val) != napi_ok) return nullptr;
    size_t len = 0;
    napi_get_value_string_utf8(env, str_val, nullptr, 0, &len);
    std::string name(len + 1, '\0');
    napi_get_value_string_utf8(env, str_val, name.data(), name.size(), &len);

    FARPROC proc = GetProcAddress(reinterpret_cast<HMODULE>(mod->address), name.c_str());
    return make_void_pointer(env, reinterpret_cast<const void*>(proc));
}

napi_value cb_get_proc_address_by_ordinal(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {nullptr, nullptr};
    napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
    if (argc < 2) {
        return throw_type_error(env, "GetProcAddressByOrdinal requires (nativeModule, ordinal)");
    }
    PointerObject* mod = unwrap_pointer(env, argv[0]);
    if (!mod) {
        return throw_type_error(env, "1st argument must be VoidPointer");
    }
    int32_t ordinal = 0;
    napi_value num_val = nullptr;
    if (napi_coerce_to_number(env, argv[1], &num_val) != napi_ok) return nullptr;
    napi_get_value_int32(env, num_val, &ordinal);

    FARPROC proc = GetProcAddress(reinterpret_cast<HMODULE>(mod->address),
                                  reinterpret_cast<LPCSTR>(static_cast<uintptr_t>(static_cast<uint32_t>(ordinal))));
    return make_void_pointer(env, reinterpret_cast<const void*>(proc));
}

napi_value cb_alloc_exec_memory(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {nullptr, nullptr};
    napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);

    double size_d = 0;
    double align_d = 1;
    if (argc >= 1) {
        napi_value v = nullptr;
        if (napi_coerce_to_number(env, argv[0], &v) == napi_ok) {
            napi_get_value_double(env, v, &size_d);
        }
    }
    if (argc >= 2) {
        napi_valuetype t = napi_undefined;
        napi_typeof(env, argv[1], &t);
        if (t != napi_undefined && t != napi_null) {
            napi_value v = nullptr;
            if (napi_coerce_to_number(env, argv[1], &v) == napi_ok) {
                napi_get_value_double(env, v, &align_d);
            }
        }
    }
    if (size_d < 0) return throw_error(env, "Invalid executable memory size");
    size_t size = static_cast<size_t>(size_d);
    size_t align = align_d >= 1.0 ? static_cast<size_t>(align_d) : 1;

    void* mem = get_exec_pool().alloc(size, align);
    if (!mem) return throw_error(env, "VirtualAlloc failed");
    return make_static_pointer(env, mem);
}

#ifdef BDSX_HOST_BUILD
napi_value cb_host_node_loop_once(napi_env /*env*/, napi_callback_info) {
    bdsx_node_loop_once();
    return nullptr;
}
#else
napi_value cb_phase2_node_loop_once(napi_env env, napi_callback_info) {
    return throw_error(env, "phase 2: cgate.nodeLoopOnce is not implemented in phase 1");
}

napi_value cb_phase2_node_loop_getter(napi_env env, napi_callback_info) {
    return throw_error(env, "phase 2: cgate.nodeLoop is not implemented in phase 1");
}
#endif

} // namespace

int bdsx_to_wide(const char* src, int srclen, char16_t* dest, int destlen) noexcept {
    if (!src) return 0;
    if (srclen < 0) {
        size_t n = std::strlen(src);
        srclen = static_cast<int>(std::min<size_t>(n, 0x7fffffff));
    }
    if (srclen == 0) return 0;
    if (destlen <= 0 || !dest) {
        return MultiByteToWideChar(CP_UTF8, 0, src, srclen, nullptr, 0);
    }
    return MultiByteToWideChar(CP_UTF8, 0, src, srclen, reinterpret_cast<LPWSTR>(dest), destlen);
}

int bdsx_to_utf8(const char16_t* src, int srclen, char* dest, int destlen) noexcept {
    if (!src) return 0;
    if (srclen <= 0) {
        size_t n = 0;
        while (src[n] != u'\0') ++n;
        srclen = static_cast<int>(std::min<size_t>(n, 0x7fffffff));
    }
    if (srclen == 0) return 0;
    if (destlen <= 0 || !dest) {
        return WideCharToMultiByte(CP_UTF8, 0, reinterpret_cast<LPCWCH>(src), srclen, nullptr, 0, nullptr, nullptr);
    }
    return WideCharToMultiByte(CP_UTF8, 0, reinterpret_cast<LPCWCH>(src), srclen, dest, destlen, nullptr, nullptr);
}

napi_status init_cgate(napi_env env, napi_value exports, AddonState* /*state*/) {
    napi_value cgate = nullptr;
    napi_status st = napi_create_object(env, &cgate);
    if (st != napi_ok) return st;

    napi_value ver = nullptr;
#if defined(BDSX_RELEASE_BUILD)
    napi_create_string_utf8(env, "2.0.1", NAPI_AUTO_LENGTH, &ver);
#elif defined(BDSX_HOST_BUILD)
    napi_create_string_utf8(env, "2.0.0-v8-phase2a", NAPI_AUTO_LENGTH, &ver);
#else
    napi_create_string_utf8(env, "2.0.0-v8-phase1", NAPI_AUTO_LENGTH, &ver);
#endif
    napi_set_named_property(env, cgate, "bdsxCoreVersion", ver);

    napi_set_named_property(env, cgate, "GetModuleHandleWPtr",
                            make_void_pointer(env, reinterpret_cast<const void*>(&GetModuleHandleW)));
    napi_set_named_property(env, cgate, "GetProcAddressPtr",
                            make_void_pointer(env, reinterpret_cast<const void*>(&GetProcAddress)));
    napi_set_named_property(env, cgate, "toWide",
                            make_void_pointer(env, reinterpret_cast<const void*>(&bdsx_to_wide)));
    napi_set_named_property(env, cgate, "toUtf8",
                            make_void_pointer(env, reinterpret_cast<const void*>(&bdsx_to_utf8)));
#ifdef BDSX_HOST_BUILD
    napi_set_named_property(env, cgate, "nodeLoop",
                            make_void_pointer(env, reinterpret_cast<const void*>(&bdsx_node_loop)));
#endif

    napi_property_descriptor props[] = {
        {"GetModuleHandleW", nullptr, cb_get_module_handle_w, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"GetProcAddress", nullptr, cb_get_proc_address, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"GetProcAddressByOrdinal", nullptr, cb_get_proc_address_by_ordinal, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"allocExecutableMemory", nullptr, cb_alloc_exec_memory, nullptr, nullptr, nullptr, napi_default_method, nullptr},
#ifdef BDSX_HOST_BUILD
        {"nodeLoopOnce", nullptr, cb_host_node_loop_once, nullptr, nullptr, nullptr, napi_default_method, nullptr},
#else
        {"nodeLoopOnce", nullptr, cb_phase2_node_loop_once, nullptr, nullptr, nullptr, napi_default_method, nullptr},
        {"nodeLoop", nullptr, nullptr, cb_phase2_node_loop_getter, nullptr, nullptr, napi_enumerable, nullptr},
#endif
    };
    st = napi_define_properties(env, cgate, sizeof(props) / sizeof(props[0]), props);
    if (st != napi_ok) return st;

    return napi_set_named_property(env, exports, "cgate", cgate);
}

} // namespace bdsx
