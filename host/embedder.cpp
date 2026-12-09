// The ONLY translation unit in the entire repository that includes <node.h> and <v8.h>.
// Owns Node v26.15.0 initialization, linked-binding registration of bdsx_core_init,
// the non-reentrant libuv event loop driver, cgate.nodeLoop / cgate.nodeLoopOnce,
// and clean teardown.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <timeapi.h>

#pragma warning(push, 0)
#include <node.h>
#include <uv.h>
#include <v8.h>
#pragma warning(pop)

#include "host_state.h"
#include "../src/bdsx_core.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <memory>
#include <string>
#include <vector>

namespace bdsx {

namespace {

struct EmbedderRuntime {
    node::MultiIsolatePlatform* platform = nullptr;
    node::CommonEnvironmentSetup* setup = nullptr;
    v8::Isolate* isolate = nullptr;
    node::Environment* env = nullptr;
    uv_loop_t* loop = nullptr;

    uv_timer_t awake_timer{};
    bool awake_timer_inited = false;
    bool awake_done = false;
    bool stop_requested = false;
    int exit_code = 0;
};

EmbedderRuntime* g_rt = nullptr;
thread_local int g_uv_run_depth = 0;
std::atomic<int> g_uv_run_max_depth{0};
std::atomic<bool> g_env_cleanup_ran{false};

void record_uv_depth(int d) noexcept {
    int prev = g_uv_run_max_depth.load(std::memory_order_relaxed);
    while (d > prev && !g_uv_run_max_depth.compare_exchange_weak(prev, d, std::memory_order_relaxed)) {}
}

int run_uv_guarded(uv_loop_t* loop, uv_run_mode mode) noexcept {
    int d = ++g_uv_run_depth;
    record_uv_depth(d);
    int more = uv_run(loop, mode);
    --g_uv_run_depth;
    return more;
}

void drain_v8_tasks(EmbedderRuntime* rt) noexcept {
    if (!rt || !rt->isolate || !rt->platform) return;
    rt->platform->DrainTasks(rt->isolate);
    rt->isolate->PerformMicrotaskCheckpoint();
}

void awake_timer_cb(uv_timer_t* timer) noexcept {
    auto* rt = static_cast<EmbedderRuntime*>(timer->data);
    if (rt) {
        rt->awake_done = true;
        if (rt->loop) uv_stop(rt->loop);
    }
}

void awake_timer_close_cb(uv_handle_t* h) noexcept {
    auto* rt = static_cast<EmbedderRuntime*>(h->data);
    if (rt) rt->awake_timer_inited = false;
}

uint64_t steady_now_ns() noexcept {
    return static_cast<uint64_t>(
        std::chrono::steady_clock::now().time_since_epoch().count());
}

// Bootstrap script executed by LoadEnvironment(). Resolves process.argv[1]
// (both .js files and directories like ".." with package.json) as the CJS main module.
constexpr const char* kBootstrapScript = R"JS(
const path = require('path');
const Module = require('module');
const entry = process.argv[1];
if (entry && entry.length > 0) {
    const resolved = path.resolve(entry);
    process.argv[1] = resolved;
    Module._load(resolved, null, true);
}
)JS";

} // namespace

void host_notify_env_cleanup_ran() noexcept {
    g_env_cleanup_ran.store(true, std::memory_order_release);
}

bool bdsx_did_env_cleanup_run() noexcept {
    return g_env_cleanup_ran.load(std::memory_order_acquire);
}

int bdsx_get_uv_run_max_depth() noexcept {
    return g_uv_run_max_depth.load(std::memory_order_relaxed);
}

int bdsx_get_uv_run_current_depth() noexcept {
    return g_uv_run_depth;
}

// Non-reentrant single-turn event loop pump (cgate.nodeLoopOnce).
extern "C" void bdsx_node_loop_once() noexcept {
    EmbedderRuntime* rt = g_rt;
    if (!rt || !rt->loop || !rt->isolate) return;

    // If called from inside an active uv_run callback (e.g., setTimeout/setInterval),
    // do NOT re-enter uv_run (libuv forbids reentrant uv_run!). Instead drain V8
    // platform tasks & microtasks and yield back to the enclosing loop turn.
    if (g_uv_run_depth > 0) {
        drain_v8_tasks(rt);
        uv_stop(rt->loop);
        return;
    }

    drain_v8_tasks(rt);
    drain_async_queue_top_level();

    for (int i = 0; i < 30; ++i) {
        int more = run_uv_guarded(rt->loop, UV_RUN_NOWAIT);
        drain_v8_tasks(rt);
        bool ran_async = has_pending_async_tasks();
        if (ran_async) {
            drain_async_queue_top_level();
            drain_v8_tasks(rt);
        }
        if (more == 0 && !ran_async) break;
        if (rt->stop_requested) break;
    }
}

// Game-loop sleep replacement (cgate.nodeLoop(deadline_ns)).
// Called at top level from gameThreadEntry() (which itself runs OUTSIDE uv_run!),
// so g_uv_run_depth is 0 here and uv_run is never re-entered.
extern "C" void bdsx_node_loop(uint64_t deadline_ns) noexcept {
    EmbedderRuntime* rt = g_rt;
    if (!rt || !rt->loop || !rt->isolate) return;

    if (g_uv_run_depth > 0) {
        drain_v8_tasks(rt);
        return;
    }

    drain_v8_tasks(rt);
    drain_async_queue_top_level();

    uint64_t now_ns = steady_now_ns();
    int64_t remain_ns = static_cast<int64_t>(deadline_ns - now_ns);
    if (remain_ns < 1'000'000) {
        // Deadline already reached or < 1 ms away: non-blocking poll only.
        for (int i = 0; i < 30; ++i) {
            int more = run_uv_guarded(rt->loop, UV_RUN_NOWAIT);
            drain_v8_tasks(rt);
            bool ran_async = has_pending_async_tasks();
            if (ran_async) {
                drain_async_queue_top_level();
                drain_v8_tasks(rt);
            }
            if (more == 0 && !ran_async) break;
            if (rt->stop_requested) break;
            if (steady_now_ns() >= deadline_ns) break;
        }
        return;
    }

    uint64_t timeout_ms = static_cast<uint64_t>(remain_ns / 1'000'000);
    rt->awake_done = false;
    uv_ref(reinterpret_cast<uv_handle_t*>(&rt->awake_timer));
    uv_timer_start(&rt->awake_timer, awake_timer_cb, timeout_ms, 0);

    while (!rt->awake_done && !rt->stop_requested) {
        run_uv_guarded(rt->loop, UV_RUN_DEFAULT);
        drain_v8_tasks(rt);
        if (has_pending_async_tasks()) {
            drain_async_queue_top_level();
            drain_v8_tasks(rt);
        }
        if (rt->awake_done || rt->stop_requested) break;

        uint64_t cur_ns = steady_now_ns();
        if (cur_ns >= deadline_ns) break;
        // If uv_stop woke uv_run early (e.g. from uv_async_cb), the armed awake_timer
        // is still active with its remaining timeout, so continue waiting until deadline.
        if (!uv_is_active(reinterpret_cast<uv_handle_t*>(&rt->awake_timer))) {
            int64_t left_ms = static_cast<int64_t>(deadline_ns - cur_ns) / 1'000'000;
            if (left_ms <= 0) break;
            uv_timer_start(&rt->awake_timer, awake_timer_cb, static_cast<uint64_t>(left_ms), 0);
        }
    }

    uv_timer_stop(&rt->awake_timer);
    uv_unref(reinterpret_cast<uv_handle_t*>(&rt->awake_timer));
    drain_v8_tasks(rt);
    if (has_pending_async_tasks()) {
        drain_async_queue_top_level();
        drain_v8_tasks(rt);
    }
}

int bdsx_embedder_start(int argc, char** argv) noexcept {
    timeBeginPeriod(1);

    std::vector<std::string> raw_args;
    raw_args.reserve(static_cast<size_t>(argc > 0 ? argc : 1));
    for (int i = 0; i < argc; ++i) {
        raw_args.emplace_back(argv[i] ? argv[i] : "");
    }

    // Preserve host stdin/TTY state, host Ctrl+C/signal handling, and host resource limits,
    // while keeping CLI option parsing (--inspect, --expose-gc, etc.) and NODE_OPTIONS enabled.
    auto init_result = node::InitializeOncePerProcess(
        raw_args,
        {
            node::ProcessInitializationFlags::kNoStdioInitialization,
            node::ProcessInitializationFlags::kNoDefaultSignalHandling,
            node::ProcessInitializationFlags::kNoAdjustResourceLimits,
        });

    for (const std::string& err : init_result->errors()) {
        std::fprintf(stderr, "[BDSX-Node] %s\n", err.c_str());
    }
    if (init_result->early_return()) {
        int rc = init_result->exit_code();
        node::TearDownOncePerProcess();
        timeEndPeriod(1);
        return rc;
    }

    int exit_code = 0;
    {
        EmbedderRuntime rt{};
        rt.platform = init_result->platform();

        std::vector<std::string> setup_errors;
        std::unique_ptr<node::CommonEnvironmentSetup> setup = node::CommonEnvironmentSetup::Create(
            rt.platform,
            &setup_errors,
            init_result->args(),
            init_result->exec_args(),
            node::EnvironmentFlags::kDefaultFlags);

        if (!setup) {
            for (const std::string& err : setup_errors) {
                std::fprintf(stderr, "[BDSX-Node] Setup error: %s\n", err.c_str());
            }
            node::TearDownOncePerProcess();
            timeEndPeriod(1);
            return 1;
        }

        rt.setup = setup.get();
        rt.isolate = setup->isolate();
        rt.env = setup->env();
        rt.loop = setup->event_loop();
        g_rt = &rt;

        // Register our Phase 1 Node-API core as linked binding "bdsx_core".
        node::AddLinkedBinding(rt.env, "bdsx_core", bdsx_core_init, NAPI_VERSION);

        // Override process.exit(n): Node has already emitted 'exit'; flush stdio and
        // end the process cleanly with exact exit code `n` without racing blocked host threads.
        node::SetProcessExitHandler(rt.env, [](node::Environment* /*env*/, int code) {
            if (g_rt) {
                g_rt->exit_code = code;
                g_rt->stop_requested = true;
            }
            std::fflush(nullptr);
            timeEndPeriod(1);
            TerminateProcess(GetCurrentProcess(), static_cast<UINT>(code));
        });

        // Persistent awake timer used by cgate.nodeLoop(deadline); unref'd when idle.
        rt.awake_timer.data = &rt;
        uv_timer_init(rt.loop, &rt.awake_timer);
        rt.awake_timer_inited = true;
        uv_unref(reinterpret_cast<uv_handle_t*>(&rt.awake_timer));

        {
            v8::Locker locker(rt.isolate);
            v8::Isolate::Scope isolate_scope(rt.isolate);
            v8::HandleScope handle_scope(rt.isolate);
            v8::Context::Scope context_scope(setup->context());

            v8::MaybeLocal<v8::Value> load_res = node::LoadEnvironment(rt.env, kBootstrapScript);
            if (load_res.IsEmpty()) {
                exit_code = 1;
            } else {
                // Top-level non-reentrant event loop driver.
                // Notice: uv_async callbacks only call uv_stop(loop); actual AsyncTasks
                // (including gameThreadEntry!) run in drain_async_queue_top_level()
                // when g_uv_run_depth == 0.
                for (;;) {
                    drain_v8_tasks(&rt);
                    if (has_pending_async_tasks()) {
                        drain_async_queue_top_level();
                        drain_v8_tasks(&rt);
                        if (rt.stop_requested) break;
                        continue;
                    }

                    int more = run_uv_guarded(rt.loop, UV_RUN_ONCE);
                    drain_v8_tasks(&rt);

                    if (has_pending_async_tasks()) {
                        drain_async_queue_top_level();
                        drain_v8_tasks(&rt);
                        if (rt.stop_requested) break;
                        continue;
                    }
                    if (rt.stop_requested) break;

                    if (more == 0) {
                        v8::Maybe<bool> before_exit = node::EmitProcessBeforeExit(rt.env);
                        drain_v8_tasks(&rt);
                        if (before_exit.IsNothing() || !before_exit.FromJust()) {
                            break;
                        }
                        if (has_pending_async_tasks() || uv_loop_alive(rt.loop)) {
                            continue;
                        }
                        break;
                    }
                }

                v8::Maybe<int> exit_maybe = node::EmitProcessExit(rt.env);
                exit_code = exit_maybe.FromMaybe(rt.exit_code);
            }

            // Close persistent awake timer cleanly before FreeEnvironment tears down the loop.
            if (rt.awake_timer_inited) {
                uv_close(reinterpret_cast<uv_handle_t*>(&rt.awake_timer), awake_timer_close_cb);
                for (int i = 0; i < 64 && rt.awake_timer_inited; ++i) {
                    run_uv_guarded(rt.loop, UV_RUN_NOWAIT);
                }
            }
        }

        // Destroy CommonEnvironmentSetup -> calls FreeEnvironment() -> runs Phase 1's
        // napi_add_env_cleanup_hook() before isolate & platform disposal!
        g_rt = nullptr;
        setup.reset();
    }

    node::TearDownOncePerProcess();
    timeEndPeriod(1);
    return exit_code;
}

} // namespace bdsx
