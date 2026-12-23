// vGuard bypass Zygisk module — single choke-point hook on the threat reporter.
//
// Every vGuard check (SELinux policy, FDSize, mountinfo, Magisk, Xposed, …) funnels
// its result through ONE function:
//
//   sub_606B8(int bit)  @ 0x606B8
//       *(uint32_t*)*qword_FA0B8 |= (1 << bit);   // set the threat bit
//       sub_59124(<severity>);                    // escalate
//
// qword_FA0B8 (@ 0xFA0B8) holds a pointer to the u32 threat bitmask. Instead of
// chasing each individual check (they use raw syscalls and differ per device), we
// replace sub_606B8 so it NEVER sets a bit and never escalates, and we zero the
// bitmask so anything reported before we hooked is wiped too.
//
// This is build-specific (one offset). A prologue-byte guard makes a changed
// libvosWrapperEx.so fail OPEN (skip the hook, show the warning) rather than crash.
// See ../../../docs/VGUARD_ANALYSIS.md.

#include <android/log.h>
#include <dlfcn.h>
#include <link.h>
#include <string.h>
#include <cstdint>

#include "zygisk.hpp"
#include "And64InlineHook.hpp"

#define LOG_TAG "VGB"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

using zygisk::Api;
using zygisk::AppSpecializeArgs;

// Apps that bundle V-Key vGuard (same libvosWrapperEx.so, byte-identical build).
// Substring match covers each app's main process, its ":sub" processes, AND its
// app-zygote ("<pkg>_zygote") where the checks actually run.
static const char *TARGET_PKGS[] = {
    "com.linepaytw.upay",     // LINE Pay (standalone)
    "jp.naver.line.android",  // LINE app → Wallet → LINE Pay
};
static const char *TARGET_LIB = "libvosWrapperEx.so";

static bool name_is_target(const char *name) {
    for (const char *p : TARGET_PKGS)
        if (strstr(name, p)) return true;
    return false;
}

static constexpr uintptr_t OFF_REPORT  = 0x606B8; // sub_606B8(bit)
static constexpr uintptr_t OFF_MASKPTR = 0xFA0B8; // qword holding uint32_t* mask
static const uint8_t PRO_REPORT[8]     = {0xC8,0x04,0x00,0xD0,0x08,0x5D,0x40,0xF9};

static uintptr_t g_bias = 0;

// Zero the threat bitmask (qword_FA0B8 -> u32). Safe if not yet initialised.
static void clear_mask() {
    if (!g_bias) return;
    auto **pp = (uint32_t **)(g_bias + OFF_MASKPTR);
    if (*pp) **pp = 0;
}

// Replacement for sub_606B8: swallow every threat report.
using report_t = long (*)(char);
static report_t t_report = nullptr;
static long r_report(char bit) {
    LOGI("threat report bit %d suppressed", (int)bit);
    clear_mask();   // also wipe anything set before we hooked
    return 0;       // do not set the bit, do not call sub_59124
}

// --- find the target lib and hook -----------------------------------------
static bool g_hooked = false;

static uintptr_t find_load_bias(const char *needle) {
    struct Ctx { const char *needle; uintptr_t bias; } ctx{ needle, 0 };
    dl_iterate_phdr([](struct dl_phdr_info *info, size_t, void *data) -> int {
        auto *c = static_cast<Ctx *>(data);
        if (info->dlpi_name && strstr(info->dlpi_name, c->needle)) {
            c->bias = (uintptr_t)info->dlpi_addr; return 1;
        }
        return 0;
    }, &ctx);
    return ctx.bias;
}

static void install_hooks() {
    if (g_hooked) return;
    uintptr_t bias = find_load_bias(TARGET_LIB);
    if (!bias) return; // not mapped yet
    g_hooked = true;
    g_bias = bias;

    auto *addr = (uint8_t *)(bias + OFF_REPORT);
    LOGI("%s mapped, bias=%p, sub_606B8=%p", TARGET_LIB, (void *)bias, addr);
    if (memcmp(addr, PRO_REPORT, sizeof(PRO_REPORT)) != 0) {
        LOGE("GUARD MISMATCH at sub_606B8 — skipping (fail open, app updated?)");
        return;
    }
    A64HookFunction(addr, (void *)r_report, (void **)&t_report);
    clear_mask(); // wipe anything already reported
    LOGI("hooked sub_606B8 — threat reporting neutralised");
}

// Catch libvosWrapperEx.so when the app dlopens it.
using dlopen_ext_t = void *(*)(const char *, int, const void *);
static dlopen_ext_t o_dlopen_ext = nullptr;
static void *my_dlopen_ext(const char *filename, int flags, const void *extinfo) {
    void *h = o_dlopen_ext(filename, flags, extinfo);
    if (h && filename && strstr(filename, TARGET_LIB)) install_hooks();
    return h;
}

// --- module ---------------------------------------------------------------
class VGuardBypass : public zygisk::ModuleBase {
public:
    void onLoad(Api *api, JNIEnv *env) override { this->api = api; this->env = env; }

    void preAppSpecialize(AppSpecializeArgs *args) override {
        g_is_target = false;
        if (args && args->nice_name) {
            const char *name = env->GetStringUTFChars(args->nice_name, nullptr);
            if (name) {
                // Substring match on purpose: the real checks run in the APP ZYGOTE
                // ("<pkg>_zygote") and the result is inherited by forked children via
                // COW. So we arm the zygote, the main process, and every ":sub" process.
                g_is_target = name_is_target(name);
                if (g_is_target) LOGI("arming in process '%s'", name);
                env->ReleaseStringUTFChars(args->nice_name, name);
            }
        }
        // Unrelated apps install nothing, so let Zygisk dlclose this library after
        // specialization to free its ~tens of KB of RSS per process. Target apps MUST
        // stay resident — our hook callbacks (r_report, my_dlopen_ext) live in here.
        if (!g_is_target && api) api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

    // system_server is never a target: don't stay resident there either.
    void preServerSpecialize(zygisk::ServerSpecializeArgs *) override {
        if (api) api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

    void postAppSpecialize(const AppSpecializeArgs *) override {
        if (!g_is_target) return;
        LOGI("vGuard target process — arming hook");
        install_hooks();          // in case it is already mapped
        if (g_hooked) return;
        void *p = dlsym(RTLD_DEFAULT, "android_dlopen_ext");
        if (!p) { LOGE("cannot resolve android_dlopen_ext"); return; }
        A64HookFunction(p, (void *)my_dlopen_ext, (void **)&o_dlopen_ext);
        LOGI("waiting for %s via android_dlopen_ext", TARGET_LIB);
    }

private:
    static inline bool g_is_target = false;
    Api *api = nullptr;
    JNIEnv *env = nullptr;
};

REGISTER_ZYGISK_MODULE(VGuardBypass)
