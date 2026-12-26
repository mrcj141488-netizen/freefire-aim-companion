// Free Fire iOS — увеличение хитбокса головы (CapsuleCollider bone_Head -> сфера до груди).
// Data-only: находит CapsuleCollider компоненты и меняет radius/height.
#import <Foundation/Foundation.h>
#import <os/log.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include "fishhook.h"
#include <dlfcn.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonHMAC.h>
#include <CommonCrypto/CommonKeyDerivation.h>
#include <Security/SecureTransport.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>

static const float kHeadRadius = 0.10f;
static const float kHeadHeight = 0.46f;
static const int kDiagMode = 1; // 0 = passive AES logging only; 1 = full intercept/block bypass
static void fflog(NSString *s);
static void ff_scan_h_fast(const char *why, uintptr_t hint, uintptr_t unity_ra);
static void ff_dump_json_hint(const char *why);
static void ff_hunt_json(const char *why, int passes);
static void ff_kick_hunt(const char *why, int passes);
static void ff_kick_fullscan(const char *why);
static uintptr_t g_json_hint = 0;
static uintptr_t g_uf_base = 0;
static void my_NSLog(NSString *fmt, ...);

static void *g_unity = nullptr;
static void *(*p_domain_get)();
static void *(*p_thread_attach)(void *);
static void *(*p_class_from_name)(void *, const char *, const char *);
static void **(*p_domain_get_assemblies)(void *, size_t *);
static void *(*p_assembly_get_image)(void *);
static const char *(*p_image_get_name)(void *);
static void *(*p_class_get_method_from_name)(void *, const char *, int);
static const char *(*p_class_get_name)(void *);
static void *(*p_class_get_type)(void *);
static void *(*p_type_get_object)(void *);
static int32_t (*p_array_length)(void *);
static int32_t (*p_string_length)(void *);
static uint16_t *(*p_string_chars)(void *);
static void *(*p_class_get_methods)(void *, void **);
static const char *(*p_method_get_name)(const void *);
static int32_t (*p_method_get_param_count)(const void *);
static void (*p_runtime_class_init)(void *);

static void *g_objectCls = nullptr;
static void *g_capsuleCls = nullptr;
static void *g_getNameM = nullptr;
static void *g_getTransformM = nullptr;
static void *g_setRadiusM = nullptr;
static void *g_setHeightM = nullptr;
static void *g_getRadiusM = nullptr;
static void *g_getHeightM = nullptr;
static void *g_findM = nullptr;

static bool resolve_api(void) {
    if (!g_unity) {
        NSString *path = [[[NSBundle mainBundle] privateFrameworksPath]
            stringByAppendingPathComponent:@"UnityFramework.framework/UnityFramework"];
        g_unity = dlopen(path.UTF8String, RTLD_NOW);
        if (!g_unity) return false;
    }
    if (!p_domain_get) {
        p_domain_get = (typeof(p_domain_get))dlsym(g_unity, "il2cpp_domain_get");
        p_thread_attach = (typeof(p_thread_attach))dlsym(g_unity, "il2cpp_thread_attach");
        p_class_from_name = (typeof(p_class_from_name))dlsym(g_unity, "il2cpp_class_from_name");
        p_domain_get_assemblies = (typeof(p_domain_get_assemblies))dlsym(g_unity, "il2cpp_domain_get_assemblies");
        p_assembly_get_image = (typeof(p_assembly_get_image))dlsym(g_unity, "il2cpp_assembly_get_image");
        p_image_get_name = (typeof(p_image_get_name))dlsym(g_unity, "il2cpp_image_get_name");
        p_class_get_method_from_name = (typeof(p_class_get_method_from_name))dlsym(g_unity, "il2cpp_class_get_method_from_name");
        p_class_get_name = (typeof(p_class_get_name))dlsym(g_unity, "il2cpp_class_get_name");
        p_class_get_type = (typeof(p_class_get_type))dlsym(g_unity, "il2cpp_class_get_type");
        p_type_get_object = (typeof(p_type_get_object))dlsym(g_unity, "il2cpp_type_get_object");
        p_array_length = (typeof(p_array_length))dlsym(g_unity, "il2cpp_array_length");
        p_string_length = (typeof(p_string_length))dlsym(g_unity, "il2cpp_string_length");
        p_string_chars = (typeof(p_string_chars))dlsym(g_unity, "il2cpp_string_chars");
        p_class_get_methods = (typeof(p_class_get_methods))dlsym(g_unity, "il2cpp_class_get_methods");
        p_method_get_name = (typeof(p_method_get_name))dlsym(g_unity, "il2cpp_method_get_name");
        p_method_get_param_count = (typeof(p_method_get_param_count))dlsym(g_unity, "il2cpp_method_get_param_count");
        p_runtime_class_init = (typeof(p_runtime_class_init))dlsym(g_unity, "il2cpp_runtime_class_init");
    }
    return p_domain_get && p_thread_attach && p_class_from_name && p_domain_get_assemblies &&
           p_assembly_get_image && p_image_get_name && p_class_get_method_from_name &&
           p_class_get_name && p_class_get_type && p_type_get_object && p_array_length &&
           p_string_length && p_string_chars;
}

static void *find_class(const char *imgsub, const char *ns, const char *name) {
    void *domain = p_domain_get();
    if (!domain) return nullptr;
    size_t n = 0;
    void **asmv = (void **)p_domain_get_assemblies(domain, &n);
    if (!asmv) return nullptr;
    for (size_t i = 0; i < n; i++) {
        void *img = p_assembly_get_image(asmv[i]);
        const char *in = p_image_get_name(img);
        if (in && strstr(in, imgsub)) {
            void *cls = p_class_from_name(img, ns, name);
            if (cls) return cls;
        }
    }
    return nullptr;
}

static void *get_method(void *cls, const char *name, int argc) {
    if (!cls) return nullptr;
    return p_class_get_method_from_name(cls, name, argc);
}

static void *call_obj(void *method, void *obj) {
    if (!method) return nullptr;
    void *fn = *(void **)method;
    if (!fn) return nullptr;
    typedef void *(*fn_t)(void *, void *);
    return ((fn_t)fn)(obj, method);
}

static void call_set_float(void *method, void *obj, float value) {
    if (!method) return;
    void *fn = *(void **)method;
    if (!fn) return;
    typedef void (*fn_t)(void *, float, void *);
    ((fn_t)fn)(obj, value, method);
}
static float call_get_float(void *method, void *obj) {
    if (!method) return -1.0f;
    void *fn = *(void **)method;
    if (!fn) return -1.0f;
    typedef float (*fn_t)(void *, void *);
    return ((fn_t)fn)(obj, method);
}

static bool is_head_name(void *strObj) {
    if (!strObj) return false;
    int32_t len = p_string_length(strObj);
    if (len <= 0 || len > 64) return false;
    uint16_t *chars = (uint16_t *)p_string_chars(strObj);
    if (!chars) return false;
    char buf[65];
    int n = 0;
    for (int i = 0; i < len && i < 64; i++) {
        uint16_t c = chars[i];
        buf[n++] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : (char)c;
    }
    buf[n] = 0;
    if (strstr(buf, "head")) return true;
    return false;
}

static int g_pass = 0;

static void apply_once(void) {
    g_pass++;
    if (!g_findM || !g_capsuleCls || !p_type_get_object || !g_getTransformM) return;
    void *typeObj = p_type_get_object(p_class_get_type(g_capsuleCls));
    if (!typeObj) return;
    void *findFn = *(void **)g_findM;
    if (!findFn) return;
    typedef void *(*find_t)(void *, void *);
    void *arr = ((find_t)findFn)(typeObj, g_findM);
    if (!arr) return;
    int32_t n = p_array_length(arr);
    void **items = (void **)((uint8_t *)arr + 0x20);
    int hits = 0;
    for (int32_t i = 0; i < n && i < 1000; i++) {
        void *obj = items[i];
        if (!obj) continue;
        void *tr = call_obj(g_getTransformM, obj);
        void *nm = tr ? call_obj(g_getNameM, tr) : nullptr;
        if (is_head_name(nm)) {
            static int g_logged_orig = 0;
            if (g_logged_orig < 4 && g_getRadiusM && g_getHeightM) {
                g_logged_orig++;
                NSLog(@"FFHBORIG pass=%d radius=%.4f height=%.4f", g_pass, call_get_float(g_getRadiusM, obj), call_get_float(g_getHeightM, obj));
            }
            call_set_float(g_setRadiusM, obj, kHeadRadius);
            call_set_float(g_setHeightM, obj, kHeadHeight);
            hits++;
        }
    }
    if (hits > 0 || (g_pass % 15) == 0) {
        NSLog(@"FFHB pass=%d capsules=%d hits=%d", g_pass, n, hits);
    }
}

static void *g_rmtCls = nullptr;
static void *g_orig_TF = nullptr;
static void *g_orig_TB = nullptr;

static NSString *ff_hexstr(const uint8_t *b, size_t n) {
    static const char *hx = "0123456789abcdef";
    char *tmp = (char *)malloc(n * 2 + 1);
    if (!tmp) return @"?";
    for (size_t i = 0; i < n; i++) { tmp[i * 2] = hx[b[i] >> 4]; tmp[i * 2 + 1] = hx[b[i] & 15]; }
    tmp[n * 2] = 0;
    NSString *s = [NSString stringWithUTF8String:tmp];
    free(tmp);
    return s;
}

static void ff_dump_bytes(NSString *tag, const uint8_t *p, int32_t cnt) {
    if (!p || cnt <= 0) return;
    if (cnt > 1800) cnt = 1800;
    int32_t pos = 0;
    while (pos < cnt) {
        int32_t chunk = cnt - pos > 220 ? 220 : cnt - pos;
        fflog([NSString stringWithFormat:@"%@[%d+%d/%d] %@", tag, pos, chunk, cnt, ff_hexstr(p + pos, (size_t)chunk)]);
        pos += chunk;
    }
}

static BOOL ff_probably_proto(const uint8_t *b, int32_t n) {
    if (!b || n < 4) return NO;
    int32_t p = 0, fields = 0;
    while (p < n && fields < 600) {
        uint64_t key = 0; int sh = 0;
        while (p < n) {
            uint8_t c = b[p++];
            key |= (uint64_t)(c & 0x7f) << sh;
            if (!(c & 0x80)) break;
            sh += 7; if (sh > 63) return NO;
        }
        uint32_t fn = (uint32_t)(key >> 3), wt = (uint32_t)(key & 7);
        if (fn == 0 || fn > 5000) return NO;
        if (wt == 0) {
            int s2 = 0;
            while (p < n) { uint8_t c = b[p++]; if (!(c & 0x80)) break; if (++s2 > 9) return NO; }
        } else if (wt == 1) { if (p + 8 > n) return NO; p += 8; }
        else if (wt == 5) { if (p + 4 > n) return NO; p += 4; }
        else if (wt == 2) {
            uint64_t l = 0; int s3 = 0;
            while (p < n) {
                uint8_t c = b[p++];
                l |= (uint64_t)(c & 0x7f) << s3;
                if (!(c & 0x80)) break;
                s3 += 7; if (s3 > 28) return NO;
            }
            if (l > (uint64_t)(n - p)) return NO;
            p += (int32_t)l;
        } else return NO;
        fields++;
    }
    return (p == n && fields >= 1) ? YES : NO;
}

static void ff_sanitize_plain(uint8_t *p, int32_t n) {
    if (1) return; // GGRE field is required by server; disabling removal
    if (kDiagMode != 1) return;
    for (int32_t i = 2; i + 6 <= n; i++) {
        if (p[i] == 0xd4 && p[i+1] == 0x03 && p[i+2] == 'G' && p[i+3] == 'G' && p[i+4] == 'R' && p[i+5] == 'E') {
            uint8_t a = p[i-2], b = p[i-1];
            if ((a == 0xe2 && b == 0x06) || (a == 0xb2 && b == 0x01)) {
                p[i-2] = 0xd2; p[i-1] = 0x29; // field 666 (unknown) instead of field 108 / field 22
                fflog([NSString stringWithFormat:@"SANITIZE GGRE tag@%d (%02x%02x) -> field666", i-2, a, b]);
            }
        }
    }
}

static void *(*p_object_get_class)(void *) = NULL;
static void *(*p_class_get_fields)(void *, void **) = NULL;
static const char *(*p_field_get_name)(const void *) = NULL;
static size_t (*p_field_get_offset)(const void *) = NULL;
static void *(*p_field_get_type)(const void *) = NULL;
static char *(*p_type_get_name)(const void *) = NULL;
static void ff_dump_rmt(void *self) {
    if (!self || !g_unity) return;
    static void *seen[4]; static int ns = 0;
    for (int i = 0; i < ns; i++) if (seen[i] == self) return;
    if (ns >= 4) return;
    seen[ns++] = self;
    if (!p_object_get_class) p_object_get_class = (void *(*)(void *))dlsym(g_unity, "il2cpp_object_get_class");
    if (!p_class_get_fields) p_class_get_fields = (void *(*)(void *, void **))dlsym(g_unity, "il2cpp_class_get_fields");
    if (!p_field_get_name) p_field_get_name = (const char *(*)(const void *))dlsym(g_unity, "il2cpp_field_get_name");
    if (!p_field_get_offset) p_field_get_offset = (size_t (*)(const void *))dlsym(g_unity, "il2cpp_field_get_offset");
    if (!p_field_get_type) p_field_get_type = (void *(*)(const void *))dlsym(g_unity, "il2cpp_field_get_type");
    if (!p_type_get_name) p_type_get_name = (char *(*)(const void *))dlsym(g_unity, "il2cpp_type_get_name");
    void *kls = p_object_get_class ? p_object_get_class(self) : NULL;
    const char *kname = (kls && p_class_get_name) ? p_class_get_name(kls) : "?";
    fflog([NSString stringWithFormat:@"RMT cls=%s self=%p", kname, self]);
    if (!kls || !p_class_get_fields || !p_field_get_name || !p_field_get_offset) return;
    void *it = NULL, *f = NULL; int n = 0;
    while ((f = p_class_get_fields(kls, &it)) && n < 120) {
        n++;
        const char *fn = p_field_get_name(f); size_t fo = p_field_get_offset(f);
        const char *tn = "?";
        if (p_field_get_type && p_type_get_name) { char *t = p_type_get_name(p_field_get_type(f)); if (t) tn = t; }
        if (strstr(fn, "key") || strstr(fn, "Key") || strstr(fn, "IV") || strstr(fn, "Iv") || strstr(fn, "exp") || strstr(fn, "Exp") || strstr(fn, "key") || strstr(fn, "Index")) {
            fflog([NSString stringWithFormat:@"RMTFIELD %s off=0x%zx type=%s", fn, fo, tn]);
            if (strstr(tn, "Byte[]") || strstr(tn, "Int32[]") || strstr(tn, "UInt32[]")) {
                void *arr = *(void **)((uint8_t *)self + fo);
                if (arr) {
                    int32_t l = p_array_length ? p_array_length(arr) : 0;
                    if (l > 0 && l <= 256) {
                        int bytes = (strstr(tn, "Byte[]") ? l : l * 4);
                        if (bytes <= 1024) ff_dump_bytes([NSString stringWithFormat:@"RMTARR %s len=%d", fn, l], (uint8_t *)arr + 0x20, bytes);
                    }
                }
            }
        }
    }
}

static int g_tf_id = 0, g_tb_id = 0, g_tf_logs = 0, g_tb_logs = 0;

static void *ff_hook_TF(void *self, void *inputBuffer, int32_t inputOffset, int32_t inputCount, void *method) {
    int id = ++g_tf_id;
    ff_dump_rmt(self);
    uint8_t *inPtr = nullptr; int32_t inLen = 0;
    if (inputBuffer) {
        int32_t alen = *(int32_t *)((uint8_t *)inputBuffer + 0x18);
        if (inputOffset >= 0 && inputCount > 0 && inputOffset + inputCount <= alen) {
            inPtr = (uint8_t *)inputBuffer + 0x20 + inputOffset; inLen = inputCount;
        }
    }
    if (inLen >= 1 && inLen <= 1800) {
        @autoreleasepool {
            BOOL zero16 = (inLen == 16);
            if (zero16) for (int i = 0; i < 16; i++) if (inPtr[i]) { zero16 = NO; break; }
            ff_sanitize_plain(inPtr, inLen);
            if (!zero16 && g_tf_logs < 260) {
                g_tf_logs++;
                ff_dump_bytes([NSString stringWithFormat:@"MGTF in#%d/%d", id, inLen], inPtr, inLen);
            }
        }
    }
    typedef void *(*fn_t)(void *, void *, int32_t, int32_t, void *);
    if (!g_orig_TF) return nullptr;
    void *out = ((fn_t)g_orig_TF)(self, inputBuffer, inputOffset, inputCount, method);
    if (out) {
        int32_t olen = *(int32_t *)((uint8_t *)out + 0x18);
        uint8_t *op = (uint8_t *)out + 0x20;
        if (olen >= 8 && olen <= 1800 && g_tf_logs < 260) {
            @autoreleasepool {
                if (ff_probably_proto(op, olen)) {
                    g_tf_logs++;
                    ff_dump_bytes([NSString stringWithFormat:@"MGTF out#%d/%d", id, olen], op, olen);
                }
            }
        }
    }
    return out;
}

static int32_t ff_hook_TB(void *self, void *inputBuffer, int32_t inputOffset, int32_t inputCount, void *outputBuffer, int32_t outputOffset, void *method) {
    int id = ++g_tb_id;
    ff_dump_rmt(self);
    uint8_t *inPtr = nullptr; int32_t inLen = 0;
    if (inputBuffer) {
        int32_t alen = *(int32_t *)((uint8_t *)inputBuffer + 0x18);
        if (inputOffset >= 0 && inputCount > 0 && inputOffset + inputCount <= alen) {
            inPtr = (uint8_t *)inputBuffer + 0x20 + inputOffset; inLen = inputCount;
        }
    }
    if (inLen >= 8 && inLen <= 1800) {
        @autoreleasepool {
            ff_sanitize_plain(inPtr, inLen);
            if (g_tb_logs < 260) {
                g_tb_logs++;
                ff_dump_bytes([NSString stringWithFormat:@"MGTB in#%d/%d", id, inLen], inPtr, inLen);
            }
        }
    }
    typedef int32_t (*fn_t)(void *, void *, int32_t, int32_t, void *, int32_t, void *);
    if (!g_orig_TB) return 0;
    int32_t r = ((fn_t)g_orig_TB)(self, inputBuffer, inputOffset, inputCount, outputBuffer, outputOffset, method);
    if (r >= 8 && outputBuffer && g_tb_logs < 260) {
        int32_t oalen = *(int32_t *)((uint8_t *)outputBuffer + 0x18);
        if (outputOffset >= 0 && outputOffset + r <= oalen) {
            uint8_t *op = (uint8_t *)outputBuffer + 0x20 + outputOffset;
            @autoreleasepool {
                if (ff_probably_proto(op, r)) {
                    g_tb_logs++;
                    ff_dump_bytes([NSString stringWithFormat:@"MGTB out#%d/%d", id, r], op, r);
                }
            }
        }
    }
    return r;
}

static size_t ff_patch_slot(void *cls, void *mi, void *hook, void **origOut, const char *name) {
    if (!cls || !mi || !hook || !p_method_get_name) return 0;
    void *mp = *(void **)mi;
    void *vmp = *(void **)((uint8_t *)mi + 8);
    size_t found = 0;
    for (uintptr_t off = 0x100; off < 0x500; off += 8) {
        void **w = (void **)((uint8_t *)cls + off);
        if (w[1] == mi && (w[0] == mp || w[0] == vmp)) {
            uintptr_t page = (uintptr_t)w & ~(uintptr_t)0x3fff;
            int rc = mprotect((void *)page, 0x8000, PROT_READ | PROT_WRITE);
            fflog([NSString stringWithFormat:@"MGHOOK patch %s off=0x%lx w0=%p w1=%p mprotect=%d", name, (unsigned long)off, w[0], w[1], rc]);
            if (origOut) *origOut = w[0];
            w[0] = hook;
            __builtin___clear_cache((char *)w, (char *)w + 16);
            found = off;
        }
    }
    return found;
}

static void ff_install_crypto_hooks(void) {
    g_rmtCls = find_class("mscorlib.dll", "System.Security.Cryptography", "RijndaelManagedTransform");
    if (!g_rmtCls) g_rmtCls = find_class("mscorlib", "System.Security.Cryptography", "RijndaelManagedTransform");
    fflog([NSString stringWithFormat:@"MGHOOK cls=%p", g_rmtCls]);
    if (!g_rmtCls) return;
    if (p_runtime_class_init) p_runtime_class_init(g_rmtCls);
    if (!p_class_get_methods || !p_method_get_name || !p_method_get_param_count) return;
    void *iter = nullptr, *m = nullptr;
    void *miTF = nullptr, *miTB = nullptr;
    while ((m = p_class_get_methods(g_rmtCls, &iter))) {
        const char *nm = p_method_get_name(m);
        if (!nm) continue;
        int32_t pc = p_method_get_param_count(m);
        if (!strcmp(nm, "TransformFinalBlock") && pc == 3) miTF = m;
        if (!strcmp(nm, "TransformBlock") && pc == 5) miTB = m;
    }
    fflog([NSString stringWithFormat:@"MGHOOK miTF=%p miTB=%p", miTF, miTB]);
    size_t a = ff_patch_slot(g_rmtCls, miTF, (void *)&ff_hook_TF, &g_orig_TF, "TransformFinalBlock");
    size_t b = ff_patch_slot(g_rmtCls, miTB, (void *)&ff_hook_TB, &g_orig_TB, "TransformBlock");
    fflog([NSString stringWithFormat:@"MGHOOK patched TF=%lu TB=%lu origTF=%p origTB=%p", (unsigned long)a, (unsigned long)b, g_orig_TF, g_orig_TB]);
}

static int g_keys_scanned = 0;
static time_t g_bundle_ts = 0;
static time_t g_last_scan_ts = 0;
static void ff_scan_log_window(const char *tag, const uint8_t *p, size_t len) {
    if (len > 1300) len = 1300;
    char *asc = (char *)malloc(len + 1);
    if (asc) {
        for (size_t i = 0; i < len; i++) { uint8_t c = p[i]; asc[i] = (c >= 32 && c < 127) ? (char)c : '.'; }
        asc[len] = 0;
        NSString *a = [NSString stringWithUTF8String:asc];
        if (a) fflog([NSString stringWithFormat:@"KEYASC %s %@", tag, a]);
        free(asc);
    }
    size_t pos = 0;
    while (pos < len) {
        size_t chunk = len - pos > 200 ? 200 : len - pos;
        fflog([NSString stringWithFormat:@"KEYHEX %s [%zu+%zu/%zu] %@", tag, pos, chunk, len, ff_hexstr(p + pos, chunk)]);
        pos += chunk;
    }
}

static volatile int g_scan_busy = 0;
static void ff_scan_rw_keys(NSString *tag) {
    if (__sync_lock_test_and_set(&g_scan_busy, 1)) { fflog([NSString stringWithFormat:@"KEYSCAN %@ SKIP busy", tag]); return; }
    g_keys_scanned++;
    fflog([NSString stringWithFormat:@"KEYSCAN %@ START (#%d) rev", tag, g_keys_scanned]);
    @autoreleasepool {
        static const char *needles[] = {"thSigMatch", "nRoot", "verifyUrl", "comSigVer", NULL};
        typedef struct { vm_address_t a; vm_size_t s; } ffreg_t;
        ffreg_t *regs = (ffreg_t *)malloc(sizeof(ffreg_t) * 4096);
        int nregs = 0;
        if (regs) {
            vm_address_t addr = 0;
            while (nregs < 4096) {
                vm_size_t size = 0;
                vm_region_basic_info_data_64_t info; mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t object_name = MACH_PORT_NULL;
                kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &object_name);
                if (kr != KERN_SUCCESS || size == 0) break;
                if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE) && size > 0x1000 && size <= (vm_size_t)160 * 1024 * 1024) {
                    regs[nregs].a = addr; regs[nregs].s = size; nregs++;
                }
                addr += size;
            }
        }
        vm_size_t scanned = 0; int wins = 0, hits = 0, statics = 0;
        for (int ri = nregs - 1; ri >= 0 && scanned < (vm_size_t)1600 * 1024 * 1024; ri--) {
            vm_address_t addr = regs[ri].a; vm_size_t size = regs[ri].s;
            const uint8_t *p = (const uint8_t *)(uintptr_t)addr;
            size_t probe = size < 65536 ? (size_t)size : 65536;
            BOOL skip = memmem(p, probe, "Assembly-CSharp", 15) != NULL || memmem(p, probe, "global-metadata", 15) != NULL;
            if (skip) continue;
            for (int ni = 0; needles[ni]; ni++) {
                const char *nd = needles[ni]; size_t nl = strlen(nd);
                const uint8_t *cur = p; size_t rem = (size_t)size;
                while (rem > nl && wins < 40) {
                    const uint8_t *hit = (const uint8_t *)memmem(cur, rem, nd, nl);
                    if (!hit) break;
                    vm_size_t off = (vm_size_t)(hit - p);
                    hits++;
                    vm_size_t c0 = off > 300 ? off - 300 : 0;
                    vm_size_t c1 = off + 700 < size ? off + 700 : size;
                    BOOL isStatic = memmem(p + c0, (size_t)(c1 - c0), "currentOffset", 13) != NULL || memmem(p + c0, (size_t)(c1 - c0), "nRoot.nSimu", 11) != NULL;
                    if (isStatic) statics++;
                    else if (wins < 40) {
                        vm_size_t lo = off > 300 ? off - 300 : 0;
                        vm_size_t hi = off + 900 < size ? off + 900 : size;
                        size_t wlen = (size_t)(hi - lo); if (wlen > 1200) wlen = 1200;
                        fflog([NSString stringWithFormat:@"KEYSCAN %@ LIVE needle=%s at=0x%llx reg=0x%llx/0x%llx", tag, nd, (unsigned long long)(addr + off), (unsigned long long)addr, (unsigned long long)size]);
                        ff_scan_log_window(nd, p + lo, wlen);
                        wins++;
                    }
                    size_t adv = (size_t)(hit - cur) + nl; if (adv >= rem) break; cur += adv; rem -= adv;
                }
            }
            scanned += size;
        }
        if (regs) free(regs);
        fflog([NSString stringWithFormat:@"KEYSCAN %@ done hits=%d static=%d logged=%d scanned=%luMB", tag, hits, statics, wins, (unsigned long)(scanned >> 20)]);
    }
    __sync_lock_release(&g_scan_busy);
}

static void *ff_scan_delayed_thread(void *arg) {
    int ms = (int)(intptr_t)arg;
    usleep((useconds_t)ms * 1000);
    @autoreleasepool { ff_scan_rw_keys([NSString stringWithFormat:@"delayed%ums", ms]); }
    return NULL;
}
static void ff_scan_later(int ms) {
    pthread_t t; pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    pthread_create(&t, &at, ff_scan_delayed_thread, (void *)(intptr_t)ms); pthread_attr_destroy(&at);
}

static IMP g_orig_GGP = NULL;
static Class g_ggp_cls = Nil; static SEL g_ggp_sel = NULL; static BOOL g_ggp_isClass = NO;
static id ff_GGP_getFFSecurityInfo(id self, SEL _cmd) {
    id r = g_orig_GGP ? ((id (*)(id, SEL))g_orig_GGP)(self, _cmd) : nil;
    @autoreleasepool {
        NSString *desc = r ? [r description] : @"nil";
        if (desc.length > 1600) desc = [NSString stringWithFormat:@"%@...(len=%lu)", [desc substringToIndex:1600], (unsigned long)[r description].length];
        fflog([NSString stringWithFormat:@"GGSEC class=%@ ret=%@", r ? NSStringFromClass([r class]) : @"nil", desc]);
    }
    return r;
}

static void ff_hook_ggp(void) {
    if (g_orig_GGP) return;
    Class cls = objc_getClass("GGP_Info");
    if (!cls) return;
    SEL sel = sel_registerName("GGP_getFFSecurityInfo");
    Method m = class_getInstanceMethod(cls, sel); BOOL isCls = NO;
    if (!m) { m = class_getClassMethod(cls, sel); isCls = YES; }
    if (!m) { fflog(@"GGSEC method not found"); return; }
    const char *types = method_getTypeEncoding(m);
    g_ggp_cls = cls; g_ggp_sel = sel; g_ggp_isClass = isCls;
    IMP imp = method_getImplementation(m);
    Dl_info di; const char *base = "?"; uintptr_t off = 0;
    if (dladdr((void *)imp, &di) && di.dli_fbase) { base = di.dli_fname ? strrchr(di.dli_fname, '/') + 1 : "?"; off = (uintptr_t)imp - (uintptr_t)di.dli_fbase; }
    fflog([NSString stringWithFormat:@"GGSEC hooking %s isClass=%d types=%s imp=%s+0x%lx", class_getName(cls), (int)isCls, types ? types : "?", base, (unsigned long)off]);
    g_orig_GGP = method_setImplementation(m, (IMP)ff_GGP_getFFSecurityInfo);
}

static BOOL ff_name_hit(const char *n) {
    if (!n) return NO;
    if (strncmp(n, "GGP", 3) == 0) return YES;
    if (strstr(n, "FairGuard") || strstr(n, "FGiOS") || strstr(n, "FFSecurity") || strstr(n, "FFSec")) return YES;
    return NO;
}
static void ff_dump_objc_api(void) {
    @autoreleasepool {
        int n = objc_getClassList(NULL, 0);
        if (n <= 0) return;
        Class *classes = (Class *)malloc(sizeof(Class) * (size_t)n);
        if (!classes) return;
        n = objc_getClassList(classes, n);
        int logged = 0, hitclasses = 0;
        for (int i = 0; i < n && hitclasses < 60; i++) {
            Class c = classes[i];
            const char *cn = class_getName(c);
            if (!cn) continue;
            BOOL clsHit = ff_name_hit(cn);
            BOOL any = NO;
            unsigned mc = 0; Method *ms = class_copyMethodList(c, &mc);
            for (unsigned j = 0; j < mc; j++) { const char *mn = sel_getName(method_getName(ms[j])); if (clsHit || ff_name_hit(mn)) { any = YES; } }
            if (ms) free(ms);
            Class meta = object_getClass(c);
            if (meta) {
                unsigned mcm = 0; Method *msm = (meta != c) ? class_copyMethodList(meta, &mcm) : NULL;
                for (unsigned j = 0; j < mcm; j++) { const char *mn = sel_getName(method_getName(msm[j])); if (clsHit || ff_name_hit(mn)) { any = YES; } }
                if (msm) free(msm);
            }
            if (!any) continue;
            hitclasses++;
            NSString *nm = [NSString stringWithUTF8String:cn];
            NSMutableString *line = [NSMutableString stringWithFormat:@"OBJC %@ :", nm];
            unsigned c1 = 0; Method *m1 = class_copyMethodList(c, &c1);
            for (unsigned j = 0; j < c1 && j < 30; j++) { const char *mn = sel_getName(method_getName(m1[j])); if (clsHit || ff_name_hit(mn)) [line appendFormat:@" -%s", mn]; }
            if (m1) free(m1);
            if (meta && meta != c) {
                unsigned c2 = 0; Method *m2 = class_copyMethodList(meta, &c2);
                for (unsigned j = 0; j < c2 && j < 30; j++) { const char *mn = sel_getName(method_getName(m2[j])); if (clsHit || ff_name_hit(mn)) [line appendFormat:@" +%s", mn]; }
                if (m2) free(m2);
            }
            if (line.length > 1000) line = [[line substringToIndex:1000] mutableCopy];
            fflog(line);
        }
        free(classes);
        fflog([NSString stringWithFormat:@"OBJCDUMP done classes=%d hits=%d", n, hitclasses]);
    }
}
static void *ggp_dump_thread(void *) {
    sleep(14);
    if (p_domain_get && p_thread_attach) { void *dd = p_domain_get(); if (dd) p_thread_attach(dd); }
    ff_dump_objc_api();
    return NULL;
}

static void *ggp_call_thread(void *) {
    sleep(22);
    if (!g_orig_GGP || !g_ggp_cls) { fflog(@"GGPCALL no hook"); return NULL; }
    for (int it = 0; it < 3; it++) {
        @autoreleasepool {
            @try {
                id recv = g_ggp_isClass ? (id)g_ggp_cls : (id)[[g_ggp_cls alloc] init];
                id r = ((id (*)(id, SEL))g_orig_GGP)(recv, g_ggp_sel);
                NSString *desc = r ? [NSString stringWithFormat:@"%@", r] : @"nil";
                NSUInteger total = desc.length;
                fflog([NSString stringWithFormat:@"GGPCALL#%d len=%lu cls=%@", it + 1, (unsigned long)total, r ? NSStringFromClass([r class]) : @"nil"]);
                NSUInteger pos = 0;
                while (pos < total) {
                    NSUInteger ch = total - pos > 170 ? 170 : total - pos;
                    fflog([NSString stringWithFormat:@"GGPRET#%d [%lu+%lu/%lu] %@", it + 1, (unsigned long)pos, (unsigned long)ch, (unsigned long)total, [desc substringWithRange:NSMakeRange(pos, ch)]]);
                    pos += ch;
                }
            } @catch (NSException *e) { fflog([NSString stringWithFormat:@"GGPCALL exc %@", e]); }
        }
        sleep(2);
    }
    return NULL;
}

static void *ggp_watch_thread(void *) {
    for (int i = 0; i < 600 && !g_orig_GGP; i++) {
        @autoreleasepool { ff_hook_ggp(); }
        if (g_orig_GGP) break;
        usleep(10000);
    }
    return nullptr;
}

static void ff_resolve_call_targets(void) {
    @autoreleasepool {
        static const uint32_t tgts[] = {0x89a5a04,0x21f970c,0x21f948c,0x5dd7cc,0x2ab3e7c,0x16306b0,0x4a32dd4,0x210d930,0x89a81d4,0x1436fc4,0x8b96e90,0x210da38,0x4a32e84,0x21f9840,0x8d9624c,0x8ad647c,0x899503c,0x1603380,0x21fd920,0x85c97b0,0x79e022c,0x16308d8,0x860ba18,0x71b707c,0x153795c,0x2ab3088,0x8b8f5b4,0x1630754,0x8bae638,0x21fabf4,0x21fe9a8,0x54e370c,0x8bc238c,0x8b79394,0x8b8d5f0,0x89a5530,0x21fcb80,0x8bf40cc,0x89a4bec,0x89c4a60,0x4a2de74,0x4a3332c,0x4a27098,0};
        const int nt = (int)(sizeof(tgts)/sizeof(tgts[0]));
        typedef void *(*cls_fn_t)(void *, size_t);
        cls_fn_t img_class = (cls_fn_t)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class");
        size_t (*img_class_count)(void *) = (size_t (*)(void *))dlsym(RTLD_DEFAULT, "il2cpp_image_get_class_count");
        Dl_info udi; uintptr_t ubase = 0;
        if (p_class_from_name && dladdr((void*)p_class_from_name, &udi) && udi.dli_fbase) ubase = (uintptr_t)udi.dli_fbase;
        fflog([NSString stringWithFormat:@"MMAP base=0x%lx img_class=%p count=%p", (unsigned long)ubase, img_class, img_class_count]);
        if (!ubase || !img_class || !img_class_count || !p_domain_get_assemblies || !p_assembly_get_image) return;
        size_t na = 0; void **av = (void **)p_domain_get_assemblies(p_domain_get(), &na);
        int found = 0;
        for (size_t ai = 0; ai < na; ai++) {
            void *img = p_assembly_get_image(av[ai]);
            if (!img) continue;
            size_t nc = img_class_count(img);
            for (size_t ci = 0; ci < nc; ci++) {
                void *cls = img_class(img, ci);
                if (!cls) continue;
                const char *cn = p_class_get_name ? p_class_get_name(cls) : "?";
                if (cn && (strcmp(cn, "DAPAGLLINEL") == 0 || strcmp(cn, "CLFIIKMGKHI") == 0)) {
                    fflog([NSString stringWithFormat:@"DAPCLS %s cls=%p", cn, cls]);
                    void *it2 = nullptr, *m2 = nullptr;
                    while (p_class_get_methods && (m2 = p_class_get_methods(cls, &it2))) {
                        void *mp2 = *(void **)m2;
                        uintptr_t o2 = (uintptr_t)mp2 - ubase;
                        const char *mn2 = p_method_get_name ? p_method_get_name(m2) : "?";
                        fflog([NSString stringWithFormat:@"DAPM %s::%s ptr=0x%lx", cn, mn2, (unsigned long)o2]);
                    }
                }
                void *iter = nullptr, *mi = nullptr;
                while (p_class_get_methods && (mi = p_class_get_methods(cls, &iter))) {
                    void *mp = *(void **)mi;
                    if (!mp) continue;
                    uintptr_t o = (uintptr_t)mp - ubase;
                    if (o > 0xffffffffULL) continue;
                    for (int ti = 0; ti < nt; ti++) if ((uint32_t)o == tgts[ti]) {
                        const char *mn = p_method_get_name ? p_method_get_name(mi) : "?";
                        fflog([NSString stringWithFormat:@"MMAP 0x%x => %s::%s", (unsigned)o, cn, mn]);
                        found++;
                        break;
                    }
                }
            }
        }
        fflog([NSString stringWithFormat:@"MMAP done found=%d", found]);
    }
}

static void *init_thread(void *) {
    sleep(6);
    while (!resolve_api()) usleep(200000);
    void *domain = p_domain_get();
    if (domain && p_thread_attach) p_thread_attach(domain);
    ff_resolve_call_targets();
    {
        @autoreleasepool {
            {
                size_t nn = 0; void **av = (void **)p_domain_get_assemblies(domain, &nn);
                NSMutableString *imgs = [NSMutableString string];
                for (size_t ii = 0; ii < nn && ii < 80; ii++) { const char *inm = p_image_get_name(p_assembly_get_image(av[ii])); if (inm) [imgs appendFormat:@"%s,", inm]; }
                fflog([NSString stringWithFormat:@"IMAGES n=%zu %@", nn, imgs]);
            }
            void *ucls = nullptr;
            { size_t nn2 = 0; void **avv = (void **)p_domain_get_assemblies(domain, &nn2); if (avv && nn2 > 0) ucls = p_class_from_name(p_assembly_get_image(avv[0]), "COW", "UIModelLogin"); }
            if (!ucls) ucls = find_class("Assembly-CSharp", "COW", "UIModelLogin");
            if (!ucls) ucls = find_class("Assembly-CSharp.dll", "", "COW.UIModelLogin");
            fflog([NSString stringWithFormat:@"UML cls=%p", ucls]);
            if (ucls && p_class_get_methods && p_method_get_name) {
                void *iter = nullptr, *mi = nullptr; int shown = 0, total = 0;
                while ((mi = p_class_get_methods(ucls, &iter))) {
                    const char *nm = p_method_get_name(mi);
                    if (!nm) continue;
                    total++;
                    if (strstr(nm, "GGP") || strcasestr(nm, "hack") || strstr(nm, "Gin")) {
                        void *mp = *(void **)mi;
                        Dl_info di; uintptr_t off = 0; const char *base = "?";
                        if (mp && dladdr(mp, &di) && di.dli_fbase) { const char *fn = di.dli_fname ? di.dli_fname : "?"; const char *sl = strrchr(fn, '/'); base = sl ? sl + 1 : fn; off = (uintptr_t)mp - (uintptr_t)di.dli_fbase; }
                        if (shown < 40) { shown++; fflog([NSString stringWithFormat:@"UMLM mi=%p ptr=%p %s+0x%lx %s", mi, mp, base, (unsigned long)off, nm]); }
                    }
                }
                fflog([NSString stringWithFormat:@"UMLM total=%d shown=%d", total, shown]);
            }
        }
    }
    ff_hook_ggp();
    ff_install_crypto_hooks();

    g_objectCls = find_class("UnityEngine.CoreModule.dll", "UnityEngine", "Object");
    if (!g_objectCls) g_objectCls = find_class("UnityEngine.dll", "UnityEngine", "Object");
    g_capsuleCls = find_class("UnityEngine.PhysicsModule.dll", "UnityEngine", "CapsuleCollider");
    if (!g_capsuleCls) g_capsuleCls = find_class("UnityEngine.dll", "UnityEngine", "CapsuleCollider");
    void *compCls = find_class("UnityEngine.CoreModule.dll", "UnityEngine", "Component");
    if (!compCls) compCls = find_class("UnityEngine.dll", "UnityEngine", "Component");

    g_getNameM = get_method(g_objectCls, "get_name", 0);
    g_getTransformM = get_method(compCls ? compCls : g_capsuleCls, "get_transform", 0);
    g_setRadiusM = get_method(g_capsuleCls, "set_radius", 1);
    g_setHeightM = get_method(g_capsuleCls, "set_height", 1);
    g_getRadiusM = get_method(g_capsuleCls, "get_radius", 0);
    g_getHeightM = get_method(g_capsuleCls, "get_height", 0);
    g_findM = get_method(g_objectCls, "FindObjectsOfType", 1);
    NSLog(@"FFHB init obj=%p capsule=%p name=%p tr=%p find=%p sr=%p sh=%p",
          g_objectCls, g_capsuleCls, g_getNameM, g_getTransformM, g_findM, g_setRadiusM, g_setHeightM);
    if (!g_getNameM || !g_getTransformM || !g_findM || !g_setRadiusM || !g_setHeightM) return nullptr;

    dispatch_async(dispatch_get_main_queue(), ^{
        __block void (^run)(void);
        run = ^{
            @autoreleasepool { apply_once(); }
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ run(); });
        };
        run();
    });
    return nullptr;
}

static void fflog(NSString *s) {
    os_log(OS_LOG_DEFAULT, "FFPOST %{public}@", s);
}

static void ff_log_block(NSString *tag, id block) {
    if (!block) { fflog([NSString stringWithFormat:@"BLOCK %@ nil", tag]); return; }
    @try {
        uintptr_t *w = (uintptr_t *)(__bridge void *)block;
        uintptr_t isa = w[0], invoke = w[2];
        Dl_info di;
        NSString *loc = @"?";
        if (dladdr((void *)invoke, &di) && di.dli_fname) {
            NSString *path = [NSString stringWithUTF8String:di.dli_fname];
            loc = [NSString stringWithFormat:@"%@+0x%lx", path.lastPathComponent, (unsigned long)(invoke - (uintptr_t)di.dli_fbase)];
        }
        fflog([NSString stringWithFormat:@"BLOCK %@ isa=0x%lx invoke=0x%lx %@", tag, (unsigned long)isa, (unsigned long)invoke, loc]);
    } @catch (NSException *e) {}
}

static void ff_log_stack(NSString *tag) {
    @try {
        NSArray<NSNumber *> *addrs = [NSThread callStackReturnAddresses];
        NSMutableArray<NSString *> *parts = [NSMutableArray array];
        NSUInteger lim = addrs.count < 20 ? addrs.count : 20;
        for (NSUInteger i = 0; i < lim; i++) {
            void *a = (void *)(uintptr_t)addrs[i].unsignedLongLongValue;
            Dl_info di;
            if (dladdr(a, &di) && di.dli_fname) {
                NSString *path = [NSString stringWithUTF8String:di.dli_fname];
                NSString *name = path.lastPathComponent;
                uintptr_t off = (uintptr_t)a - (uintptr_t)di.dli_fbase;
                [parts addObject:[NSString stringWithFormat:@"%@+0x%lx", name, (unsigned long)off]];
            }
        }
        fflog([NSString stringWithFormat:@"STACK %@: %@", tag, [parts componentsJoinedByString:@" <- "]]);
    } @catch (NSException *e) {}
}

static time_t g_t0 = 0;
static int ff_uptime(void) { return g_t0 ? (int)(time(NULL) - g_t0) : 0; }
static const char *g_needles[] = {"\"thSigMatch\"","\"nRoot\"","\"defense\"","\"nResign\"",NULL};
static const uint8_t g_hexpat[3][4] = {{0xd3,0xf9,0x48,0xa2},{0xdb,0x34,0x92,0x3e},{0xc5,0x6f,0xb7,0x3a}};
static int ff_patch_json_buf(char *js, size_t avail, char *out, size_t *outLen) {
    size_t jl = 0;
    for (size_t k = 1; k < 600 && k < avail; k++) { if (js[k] == '}') jl = k + 1; }
    if (jl < 40 || jl > 512) return 0;
    char *bd = (char *)memmem(js, jl, "\"bd\":\"", 6);
    if (!bd) return 0;
    char *vs = bd + 6;
    char *ve = (char *)memchr(vs, '"', (size_t)(js + jl - vs));
    if (!ve) return 0;
    size_t curLen = (size_t)(ve - vs);
    const char *nv = "com.dts.freefireth"; size_t nvl = 18;
    if (curLen < nvl) return 0;
    size_t prefixLen = (size_t)(vs - js);
    size_t restStart = (size_t)(ve - js) + 1;
    size_t rest = jl - restStart;
    if (prefixLen + nvl + rest > jl) return 0;
    size_t pos = 0;
    memcpy(out, js, prefixLen); pos += prefixLen;
    memcpy(out + pos, nv, nvl); pos += nvl;
    memcpy(out + pos, js + restStart, rest); pos += rest;
    while (pos < jl) out[pos++] = ' ';
    *outLen = jl;
    return 1;
}
static int ff_safe_scan_pass(NSString *tag) {
    static int busy = 0;
    if (__sync_lock_test_and_set(&busy, 1)) return -1;
    Dl_info sdi; uintptr_t lo = 0, hi = 0;
    if (dladdr((void *)&ff_safe_scan_pass, &sdi) && sdi.dli_fbase) { lo = (uintptr_t)sdi.dli_fbase; hi = lo + 16u * 1024u * 1024u; }
    uint8_t *buf = (uint8_t *)malloc(1 << 20);
    if (!buf) { __sync_lock_release(&busy); return -1; }
    struct timespec t0, t1; clock_gettime(CLOCK_MONOTONIC, &t0);
    vm_address_t addr = 0; int hits = 0; long scanned = 0;
    while (hits < 12) {
        vm_size_t size = 0; vm_region_basic_info_data_64_t info; mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t obj = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &obj);
        if (kr != KERN_SUCCESS || size == 0) break;
        if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE) && size >= 0x1000 && size < (vm_size_t)(1200ull * 1024 * 1024)) {
            uintptr_t start = (uintptr_t)addr, end = start + size;
            if (!(hi && start < hi && end > lo)) {
                size_t pos = 0;
                while (pos < (size_t)size && hits < 12) {
                    size_t chunk = ((size_t)size - pos) > (1u << 20) ? (1u << 20) : ((size_t)size - pos);
                    vm_size_t outsz = 0;
                    kern_return_t rr = vm_read_overwrite(mach_task_self(), (vm_address_t)(start + pos), (vm_size_t)chunk, (vm_address_t)buf, &outsz);
                    if (rr == KERN_SUCCESS && outsz >= 12) {
                        size_t p2 = 0;
                        while (p2 + 12 <= (size_t)outsz && hits < 12) {
                            uint8_t *q = (uint8_t *)memchr(buf + p2, '{', (size_t)outsz - p2 - 10);
                            if (!q) break;
                            size_t off = (size_t)(q - buf);
                            if (!memcmp(q, "{\"fg_ver\":", 10)) {
                                hits++;
                                size_t wlo = off > 700 ? off - 700 : 0;
                                size_t whi = (off + 900 < (size_t)outsz) ? off + 900 : (size_t)outsz;
                                uintptr_t gaddr = start + pos + off;
                                fflog([NSString stringWithFormat:@"SAFESNAP %@ #%d addr=0x%llx wlen=%zu up=%d", tag, hits, (unsigned long long)gaddr, whi - wlo, ff_uptime()]);
                                ff_dump_bytes([NSString stringWithFormat:@"SAFESNAPHEX %@ #%d", tag, hits], buf + wlo, (int32_t)(whi - wlo));
                                char tmp[600]; size_t jl = 0;
                                if (ff_patch_json_buf((char *)q, (size_t)outsz - off, tmp, &jl)) {
                                    memcpy((void *)gaddr, tmp, jl);
                                    fflog([NSString stringWithFormat:@"SAFEPATCH %@ #%d addr=0x%llx jl=%zu up=%d", tag, hits, (unsigned long long)gaddr, jl, ff_uptime()]);
                                }
                            }
                            p2 = off + 1;
                        }
                    }
                    pos += chunk;
                }
                scanned += (long)(size >> 20);
            }
        }
        addr += size;
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (long)((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000);
    fflog([NSString stringWithFormat:@"SAFESNAP %@ done hits=%d scanned=%ldMB ms=%ld up=%d", tag, hits, scanned, ms, ff_uptime()]);
    free(buf);
    __sync_lock_release(&busy);
    return hits;
}
static void *ff_scan_loop_thread(void *arg) {
    long dms = (long)arg;
    if (dms > 0) usleep((useconds_t)(dms * 1000));
    for (int i = 0; i < 3; i++) {
        @autoreleasepool { ff_safe_scan_pass([NSString stringWithFormat:@"LOOP+%ld.%d", dms, i]); }
        usleep(120000);
    }
    return NULL;
}
static void *ff_safe_scan_thread(void *arg) {
    long dms = (long)arg;
    if (dms > 0) usleep((useconds_t)(dms * 1000));
    @autoreleasepool { ff_safe_scan_pass([NSString stringWithFormat:@"T+%ldms", dms]); }
    return NULL;
}
static void ff_kick_safe_scan(long delayms, const char *why) {
    static int calls = 0;
    if (calls >= 20) return;
    calls++;
    fflog([NSString stringWithFormat:@"SAFESNAP kick %s delay=%ldms", why, delayms]);
    pthread_t st; if (pthread_create(&st, NULL, ff_safe_scan_thread, (void *)delayms) == 0) pthread_detach(st);
}
static void ff_kick_scan_loop(long delayms, const char *why) {
    fflog([NSString stringWithFormat:@"SAFESNAP kickloop %s delay=%ldms", why, delayms]);
    pthread_t st; if (pthread_create(&st, NULL, ff_scan_loop_thread, (void *)delayms) == 0) pthread_detach(st);
}

static int ff_have_win = 0;
static const uint8_t *ff_find4(const uint8_t *p, size_t n, const uint8_t pat[4]) {
    if (n < 8) return NULL;
    const uint8_t *q = p, *end = p + n - 3;
    while (q < end) {
        const uint8_t *h = (const uint8_t *)memchr(q, pat[0], (size_t)(end - q));
        if (!h) return NULL;
        if (h[1] == pat[1] && h[2] == pat[2] && h[3] == pat[3]) return h;
        q = h + 1;
    }
    return NULL;
}
static void ff_scan_window(NSString *kind, const char *detail, const uint8_t *p, size_t size, size_t off, uintptr_t base, NSString *tag) {
    size_t wlo = off > 900 ? off - 900 : 0;
    size_t wlen = (size - wlo) > 1800 ? 1800 : (size - wlo);
    fflog([NSString stringWithFormat:@"MSCAN %@ %s addr=0x%llx win=%zu up=%d", tag, detail, (unsigned long long)(base + off), wlen, ff_uptime()]);
    ff_dump_bytes([NSString stringWithFormat:@"%@HEX %@", kind, tag], p + wlo, (int32_t)wlen);
}
static void ff_fast_scan(NSString *tag) {
    static int busy = 0;
    if (__sync_lock_test_and_set(&busy, 1)) return;
    Dl_info sdi; uintptr_t lo = 0, hi = 0;
    if (dladdr((void *)&ff_fast_scan, &sdi) && sdi.dli_fbase) { lo = (uintptr_t)sdi.dli_fbase; hi = lo + 16u * 1024u * 1024u; }
    static struct { uintptr_t st; size_t sz; int pr; } regs[8192]; int nr = 0;
    vm_address_t addr = 0;
    while (nr < 8192) {
        vm_size_t size = 0; vm_region_basic_info_data_64_t info; mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t obj = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &obj);
        if (kr != KERN_SUCCESS || size == 0) break;
        if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE) && size >= 0x400 && size < (vm_size_t)(1200ull * 1024 * 1024)) {
            uintptr_t start = (uintptr_t)addr, end = start + size;
            if (!(hi && start < hi && end > lo)) regs[nr].st = start, regs[nr].sz = (size_t)size, regs[nr].pr = (start >= 0x100000000ull && start < 0x200000000ull) ? 0 : 1, nr++;
        }
        addr += size;
    }
    struct timespec t0, t1; clock_gettime(CLOCK_MONOTONIC, &t0);
    long scanned = 0; int hits = 0;
    for (int pass = 0; pass < 16 && !ff_have_win && (pass < 3 || (int)(ff_uptime()) < 140); pass++) {
        long pmb = 0; int seq = pass & 1;
        for (int pi = 0; pi < 2 && !ff_have_win; pi++) {
            int pr = (pi == 0) ? seq : 1 - seq;
            for (int r = 0; r < nr && !ff_have_win; r++) {
                if (regs[r].pr != pr) continue;
                const uint8_t *p = (const uint8_t *)regs[r].st; size_t sz = regs[r].sz;
                pmb += (long)(sz >> 20); scanned += (long)(sz >> 20);
                for (int hp = 0; hp < 3 && !ff_have_win; hp++) {
                    const uint8_t *hit = ff_find4(p, sz, g_hexpat[hp]);
                    if (hit) {
                        char nm[24]; snprintf(nm, sizeof(nm), "pat%02x%02x%02x%02x", g_hexpat[hp][0], g_hexpat[hp][1], g_hexpat[hp][2], g_hexpat[hp][3]);
                        hits++; fflog([NSString stringWithFormat:@"MSCANHIT %@ %s rbase=0x%lx pass=%d", tag, nm, (unsigned long)regs[r].st, pass]);
                        ff_scan_window(@"MSCANP", nm, p, sz, (size_t)(hit - p), regs[r].st, tag);
                        ff_have_win = 1;
                    }
                }
            }
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        long ms = (long)((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000);
        fflog([NSString stringWithFormat:@"MSCANF %@ pass=%d hits=%d regs=%d mb=%ld totalMB=%ld ms=%ld up=%d", tag, pass, hits, nr, pmb, scanned, ms, ff_uptime()]);
        if (hits) break;
        usleep(120000);
    }
    __sync_lock_release(&busy);
}
static void *ff_scan_thread(void *arg) {
    const char *tag = (const char *)arg;
    { @autoreleasepool { ff_fast_scan([NSString stringWithFormat:@"%s", tag]); } }
    return NULL;
}

static int g_redir_fds[64]; static int g_redir_n = 0;
static int (*orig_connect)(int, const struct sockaddr *, socklen_t) = NULL;
static int my_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (addr && (addr->sa_family == AF_INET || addr->sa_family == AF_INET6)) {
        static int c = 0;
        if (c < 200) {
            c++;
            char buf[80] = {0}; int port = 0;
            if (addr->sa_family == AF_INET) {
                const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
                inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf)); port = ntohs(sin->sin_port);
            } else {
                const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)addr;
                inet_ntop(AF_INET6, &s6->sin6_addr, buf, sizeof(buf)); port = ntohs(s6->sin6_port);
            }
            void *ra = __builtin_return_address(0);
            Dl_info di; const char *base = "?"; uintptr_t off = 0;
            if (ra && dladdr(ra, &di) && di.dli_fbase) {
                const char *fn = di.dli_fname ? di.dli_fname : "?";
                const char *sl = strrchr(fn, '/'); base = sl ? sl + 1 : fn;
                off = (uintptr_t)ra - (uintptr_t)di.dli_fbase;
            }
            fflog([NSString stringWithFormat:@"CONNECT fd=%d %s:%d via %s+0x%lx", sockfd, buf, port, base, (unsigned long)off]);
            if (addr->sa_family == AF_INET && port == 443) {
                const struct sockaddr_in *sin0 = (const struct sockaddr_in *)addr;
                uint32_t ip4 = ntohl(sin0->sin_addr.s_addr);
                if ((ip4 >> 16) == 0xCA51 && ((ip4 >> 8) & 0xff) == 0x60) {
                    static struct sockaddr_in sin_mitm;
                    sin_mitm = *sin0;
                    sin_mitm.sin_addr.s_addr = htonl(0x5975AC15);
                    fflog([NSString stringWithFormat:@"FFMITM redirect fd=%d %s:%d -> 89.117.172.21:443", sockfd, buf, port]);
                    if (g_redir_n < 64) g_redir_fds[g_redir_n++] = sockfd;
                    ff_kick_safe_scan(0, "FFMITM");
                    addr = (const struct sockaddr *)&sin_mitm;
                }
            }
            if (addr->sa_family == AF_INET && port == 443 && ((((uint32_t)ntohl(((const struct sockaddr_in *)addr)->sin_addr.s_addr)) >> 16) == 0xCA51)) {
                time_t now = time(NULL);
                if (0 && g_bundle_ts && now >= g_bundle_ts && now - g_bundle_ts <= 6 && now - g_last_scan_ts >= 2) { g_last_scan_ts = now; ff_scan_later(10); }
            }
        }
    }
    if (!orig_connect) orig_connect = (typeof(orig_connect))dlsym(RTLD_DEFAULT, "connect");
    return orig_connect ? orig_connect(sockfd, addr, addrlen) : -1;
}

static ssize_t (*orig_send)(int, const void *, size_t, int) = NULL;
static ssize_t (*orig_write)(int, const void *, size_t) = NULL;
static int ff_is_redir_fd(int fd) { for (int i = 0; i < g_redir_n; i++) if (g_redir_fds[i] == fd) return 1; return 0; }
static int ff_caller_is_fg_tls(void) {
    void *ra = __builtin_return_address(0);
    Dl_info di;
    if (ra && dladdr(ra, &di) && di.dli_fbase) {
        uintptr_t off = (uintptr_t)ra - (uintptr_t)di.dli_fbase;
        if (off == 0x923c3d4) return 1;
    }
    return 0;
}
static ssize_t my_send(int fd, const void *buf, size_t len, int flags) {
    if (!orig_send) orig_send = (typeof(orig_send))dlsym(RTLD_DEFAULT, "send");
    if (ff_is_redir_fd(fd) && len > 100 && ff_caller_is_fg_tls()) {
        static int sc = 0;
        if (sc < 40) { sc++; ff_log_stack([NSString stringWithFormat:@"SENDSTACK fd=%d len=%zu", fd, len]); }
    }
    return orig_send ? orig_send(fd, buf, len, flags) : -1;
}
static ssize_t my_write(int fd, const void *buf, size_t len) {
    if (!orig_write) orig_write = (typeof(orig_write))dlsym(RTLD_DEFAULT, "write");
    if (ff_is_redir_fd(fd) && len > 100 && ff_caller_is_fg_tls()) {
        static int wc = 0;
        if (wc < 40) { wc++; ff_log_stack([NSString stringWithFormat:@"WRITESTACK fd=%d len=%zu", fd, len]); }
    }
    return orig_write ? orig_write(fd, buf, len) : -1;
}

static CCCryptorStatus (*orig_CCCrypt)(CCOperation, CCAlgorithm, CCOptions, const void *, size_t, const void *, const void *, size_t, void *, size_t, size_t *) = NULL;
static CCCryptorStatus my_CCCrypt(CCOperation op, CCAlgorithm alg, CCOptions options, const void *key, size_t keyLength, const void *iv, const void *dataIn, size_t dataInLength, void *dataOut, size_t dataOutAvailable, size_t *dataOutMoved) {
    static int logged = 0;
    if (logged < 80 && (op == kCCEncrypt || op == kCCDecrypt) && key && keyLength >= 16 && dataIn && dataInLength >= 16) {
        static const uint8_t afkey[16] = {0x4f,0xb5,0x33,0xb1,0x36,0xef,0x44,0x78,0x0f,0xb3,0x74,0x72,0x16,0x24,0xba,0x58};
        if (memcmp(key, afkey, 16) != 0) {
            logged++;
            char khex[40] = {0}, ihex[40] = {0}, phex[97] = {0};
            for (size_t i = 0; i < keyLength && i < 16; i++) snprintf(khex + i * 2, 3, "%02x", ((const uint8_t *)key)[i]);
            if (iv) for (int i = 0; i < 16; i++) snprintf(ihex + i * 2, 3, "%02x", ((const uint8_t *)iv)[i]);
            size_t plen = dataInLength < 48 ? dataInLength : 48;
            for (size_t i = 0; i < plen; i++) snprintf(phex + i * 2, 3, "%02x", ((const uint8_t *)dataIn)[i]);
            void *ra = __builtin_return_address(0); Dl_info di; const char *base = "?"; uintptr_t off = 0;
            if (ra && dladdr(ra, &di) && di.dli_fbase) { const char *fn = di.dli_fname ? di.dli_fname : "?"; const char *sl = strrchr(fn, '/'); base = sl ? sl + 1 : fn; off = (uintptr_t)ra - (uintptr_t)di.dli_fbase; }
            fflog([NSString stringWithFormat:@"CCCrypt op=%d alg=%u opt=%u klen=%zu key=%s iv=%s inlen=%zu head=%s @%s+0x%lx", (int)op, (unsigned)alg, (unsigned)options, keyLength, khex, ihex, dataInLength, phex, base, (unsigned long)off]);
        }
    }
    int bigcc = 0;
    if (bigcc) {
        void *ra = __builtin_return_address(0); Dl_info di; const char *base = "?"; uintptr_t off = 0;
        if (ra && dladdr(ra, &di) && di.dli_fbase) { const char *fn = di.dli_fname ? di.dli_fname : "?"; const char *sl = strrchr(fn, '/'); base = sl ? sl + 1 : fn; off = (uintptr_t)ra - (uintptr_t)di.dli_fbase; }
        char bh[65] = {0}; for (int i = 0; i < 16 && i < (int)(dataInLength < 32 ? dataInLength : 32); i++) snprintf(bh + i * 2, 3, "%02x", ((const uint8_t *)dataIn)[i]);
        fflog([NSString stringWithFormat:@"CRYPTBIG op=%d alg=%u opt=%u klen=%zu inlen=%zu head=%s @%s+0x%lx", (int)op, (unsigned)alg, (unsigned)options, keyLength, dataInLength, bh, base, (unsigned long)off]);
    }
    if (!orig_CCCrypt) orig_CCCrypt = (typeof(orig_CCCrypt))dlsym(RTLD_DEFAULT, "CCCrypt");
    if (!orig_CCCrypt) return kCCParamError;
    CCCryptorStatus rc = orig_CCCrypt(op, alg, options, key, keyLength, iv, dataIn, dataInLength, dataOut, dataOutAvailable, dataOutMoved);
    if (bigcc && rc == 0 && dataOut && dataOutMoved && *dataOutMoved > 0) {
        size_t om = *dataOutMoved; if (om > 1400) om = 1400;
        fflog([NSString stringWithFormat:@"CRYPTBIGOUT op=%d moved=%zu", (int)op, (size_t)*dataOutMoved]);
        ff_dump_bytes(@"CRYPTBIGOUTHEX", (const uint8_t *)dataOut, (int32_t)om);
    }
    return rc;
}

static NSString *ff_hex(const uint8_t *b, size_t n) {
    static const char *hx = "0123456789abcdef";
    char *tmp = (char *)malloc(n * 2 + 1);
    if (!tmp) return @"?";
    for (size_t i = 0; i < n; i++) { tmp[i * 2] = hx[b[i] >> 4]; tmp[i * 2 + 1] = hx[b[i] & 15]; }
    tmp[n * 2] = 0;
    NSString *s = [NSString stringWithUTF8String:tmp];
    free(tmp);
    return s;
}

static int g_scan_count = 0;
static void ff_heap_scan(NSString *tag) {
    if (g_scan_count >= 30) return;
    g_scan_count++;
    vm_address_t addr = 0;
    vm_size_t scanned = 0;
    int found = 0;
    while (found < 4 && scanned < (vm_size_t)2600 * 1024 * 1024) {
        vm_size_t size = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object_name = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &object_name);
        if (kr != KERN_SUCCESS || size == 0) break;
        if ((info.protection & VM_PROT_READ) && size > 0x1000 && size < (vm_size_t)600 * 1024 * 1024) {
            const uint8_t *p = (const uint8_t *)(uintptr_t)addr;
            vm_size_t pos = 0;
            while (pos + 16 < size && found < 4) {
                const uint8_t *hit = (const uint8_t *)memmem(p + pos, (size_t)(size - pos), "free fire", 9);
                if (!hit) break;
                vm_size_t off = (vm_size_t)(hit - p);
                vm_size_t wlo = off > 700 ? off - 700 : 0;
                vm_size_t whi = off + 900 < size ? off + 900 : size;
                size_t wlen = (size_t)(whi - wlo);
                const uint8_t *w = p + wlo;
                if (memmem(w, wlen, "Handheld", 8) || memmem(w, wlen, "WIFI", 4) || memmem(w, wlen, "WLAN", 4)) {
                    found++;
                    fflog([NSString stringWithFormat:@"SCAN %@ hit%d off=%lu len=%zu data=%@", tag, found, (unsigned long)(addr + off), wlen, ff_hex(w, wlen < 1400 ? wlen : 1400)]);
                }
                pos = off + 1;
            }
            scanned += size;
        }
        addr += size;
    }
    fflog([NSString stringWithFormat:@"SCAN %@ done found=%d scanned=%luMB regions_addr=0x%llx", tag, found, (unsigned long)(scanned >> 20), (unsigned long long)addr]);
}

static CCCryptorStatus (*orig_Create)(CCOperation, CCAlgorithm, CCOptions, const void *, size_t, const void *, CCCryptorRef *) = NULL;
static CCCryptorStatus my_Create(CCOperation op, CCAlgorithm alg, CCOptions options, const void *key, size_t keyLength, const void *iv, CCCryptorRef *ref) {
    static int cnt = 0;
    if (cnt < 30) {
        cnt++;
        char khex[40] = {0}, ihex[40] = {0};
        if (key) for (size_t i = 0; i < keyLength && i < 16; i++) snprintf(khex + i * 2, 3, "%02x", ((const uint8_t *)key)[i]);
        if (iv) for (int i = 0; i < 16; i++) snprintf(ihex + i * 2, 3, "%02x", ((const uint8_t *)iv)[i]);
        fflog([NSString stringWithFormat:@"CRYPTORCREATE op=%d alg=%u opt=%u key=%s iv=%s", (int)op, (unsigned)alg, (unsigned)options, khex, ihex]);
    }
    if (!orig_Create) orig_Create = (typeof(orig_Create))dlsym(RTLD_DEFAULT, "CCCryptorCreate");
    if (!orig_Create) return kCCParamError;
    return orig_Create(op, alg, options, key, keyLength, iv, ref);
}
static CCCryptorStatus (*orig_CreateMode)(CCOperation, CCMode, CCAlgorithm, CCPadding, const void *, const void *, size_t, const void *, size_t, int, CCModeOptions, CCCryptorRef *) = NULL;
static CCCryptorStatus my_CreateMode(CCOperation op, CCMode mode, CCAlgorithm alg, CCPadding padding, const void *iv, const void *key, size_t keyLength, const void *tweak, size_t tweakLength, int numRounds, CCModeOptions options, CCCryptorRef *ref) {
    static int cnt = 0;
    if (cnt < 30) {
        cnt++;
        char khex[40] = {0}, ihex[40] = {0};
        if (key) for (size_t i = 0; i < keyLength && i < 16; i++) snprintf(khex + i * 2, 3, "%02x", ((const uint8_t *)key)[i]);
        if (iv) for (int i = 0; i < 16; i++) snprintf(ihex + i * 2, 3, "%02x", ((const uint8_t *)iv)[i]);
        fflog([NSString stringWithFormat:@"CRYPTORMODE op=%d mode=%u alg=%u pad=%u key=%s iv=%s", (int)op, (unsigned)mode, (unsigned)alg, (unsigned)padding, khex, ihex]);
    }
    if (!orig_CreateMode) orig_CreateMode = (typeof(orig_CreateMode))dlsym(RTLD_DEFAULT, "CCCryptorCreateWithMode");
    if (!orig_CreateMode) return kCCParamError;
    return orig_CreateMode(op, mode, alg, padding, iv, key, keyLength, tweak, tweakLength, numRounds, options, ref);
}
static CCCryptorStatus (*orig_Update)(CCCryptorRef, const void *, size_t, void *, size_t, size_t *) = NULL;
static CCCryptorStatus my_Update(CCCryptorRef ref, const void *dataIn, size_t dataInLength, void *dataOut, size_t dataOutAvailable, size_t *dataOutMoved) {
    static int cnt = 0;
    if (cnt < 60 && dataInLength >= 300) {
        cnt++;
        fflog([NSString stringWithFormat:@"CRYPTORUPDATE ref=%p inlen=%zu", ref, dataInLength]);
    }
    if (!orig_Update) orig_Update = (typeof(orig_Update))dlsym(RTLD_DEFAULT, "CCCryptorUpdate");
    if (!orig_Update) return kCCParamError;
    return orig_Update(ref, dataIn, dataInLength, dataOut, dataOutAvailable, dataOutMoved);
}

static CCCryptorStatus (*orig_Final)(CCCryptorRef, void *, size_t, size_t *) = NULL;
static CCCryptorStatus my_Final(CCCryptorRef ref, void *dataOut, size_t dataOutAvailable, size_t *dataOutMoved) {
    static int cnt = 0; void *ra = __builtin_return_address(0); Dl_info di; const char *base = "?"; uintptr_t off = 0;
    if (ra && dladdr(ra, &di) && di.dli_fbase) { const char *fn = di.dli_fname ? di.dli_fname : "?"; const char *sl = strrchr(fn, '/'); base = sl ? sl + 1 : fn; off = (uintptr_t)ra - (uintptr_t)di.dli_fbase; }
    if (cnt < 40) { cnt++; fflog([NSString stringWithFormat:@"CRYPTORFINAL ref=%p @%s+0x%lx", ref, base, (unsigned long)off]); }
    if (!orig_Final) orig_Final = (typeof(orig_Final))dlsym(RTLD_DEFAULT, "CCCryptorFinal");
    return orig_Final ? orig_Final(ref, dataOut, dataOutAvailable, dataOutMoved) : kCCParamError;
}
static CCCryptorStatus (*orig_Release)(CCCryptorRef) = NULL;
static CCCryptorStatus my_Release(CCCryptorRef ref) {
    if (!orig_Release) orig_Release = (typeof(orig_Release))dlsym(RTLD_DEFAULT, "CCCryptorRelease");
    return orig_Release ? orig_Release(ref) : kCCParamError;
}
static void (*orig_CCHmac)(CCHmacAlgorithm, const void *, size_t, const void *, size_t, void *) = NULL;
static void my_CCHmac(CCHmacAlgorithm alg, const void *key, size_t klen, const void *data, size_t dlen, void *macOut) {
    static int cnt = 0;
    if (cnt < 40) { cnt++; void *ra = __builtin_return_address(0); Dl_info di; const char *base = "?"; uintptr_t off = 0;
        if (ra && dladdr(ra, &di) && di.dli_fbase) { const char *fn = di.dli_fname ? di.dli_fname : "?"; const char *sl = strrchr(fn, '/'); base = sl ? sl + 1 : fn; off = (uintptr_t)ra - (uintptr_t)di.dli_fbase; }
        char khex[81] = {0}, dhex[81] = {0};
        if (key) for (size_t i = 0; i < klen && i < 32; i++) snprintf(khex + i * 2, 3, "%02x", ((const uint8_t *)key)[i]);
        if (data) for (size_t i = 0; i < dlen && i < 32; i++) snprintf(dhex + i * 2, 3, "%02x", ((const uint8_t *)data)[i]);
        fflog([NSString stringWithFormat:@"CCHMAC alg=%d klen=%zu key=%s dlen=%zu head=%s @%s+0x%lx", (int)alg, klen, khex, dlen, dhex, base, (unsigned long)off]); }
    if (!orig_CCHmac) orig_CCHmac = (typeof(orig_CCHmac))dlsym(RTLD_DEFAULT, "CCHmac");
    if (orig_CCHmac) orig_CCHmac(alg, key, klen, data, dlen, macOut);
}
static int (*orig_PBKDF)(CCPBKDFAlgorithm, const char *, size_t, const uint8_t *, size_t, CCPseudoRandomAlgorithm, unsigned, uint8_t *, size_t) = NULL;
static int my_PBKDF(CCPBKDFAlgorithm alg, const char *pw, size_t pwlen, const uint8_t *salt, size_t saltlen, CCPseudoRandomAlgorithm prf, unsigned rounds, uint8_t *dk, size_t dklen) {
    static int cnt = 0;
    if (cnt < 30) { cnt++; void *ra = __builtin_return_address(0); Dl_info di; const char *base = "?"; uintptr_t off = 0;
        if (ra && dladdr(ra, &di) && di.dli_fbase) { const char *fn = di.dli_fname ? di.dli_fname : "?"; const char *sl = strrchr(fn, '/'); base = sl ? sl + 1 : fn; off = (uintptr_t)ra - (uintptr_t)di.dli_fbase; }
        fflog([NSString stringWithFormat:@"PBKDF alg=%d pwlen=%zu rounds=%u saltlen=%zu dklen=%zu @%s+0x%lx", (int)alg, pwlen, rounds, saltlen, dklen, base, (unsigned long)off]); }
    if (!orig_PBKDF) orig_PBKDF = (typeof(orig_PBKDF))dlsym(RTLD_DEFAULT, "CCKeyDerivationPBKDF");
    return orig_PBKDF ? orig_PBKDF(alg, pw, pwlen, salt, saltlen, prf, rounds, dk, dklen) : -1;
}

static BOOL ff_should_fake(NSURLRequest *req) {
    if (1) return NO;
    return NO;
}

@interface FFFakeTask : NSURLSessionDataTask
@end
@implementation FFFakeTask
- (NSURLSession *)ff_session { return objc_getAssociatedObject(self, "ff_session"); }
- (NSURLRequest *)ff_request { return objc_getAssociatedObject(self, "ff_request"); }
- (NSURLRequest *)originalRequest { return [self ff_request]; }
- (NSURLRequest *)currentRequest { return [self ff_request]; }
- (NSURLSessionTaskState)state { return NSURLSessionTaskStateCompleted; }
- (NSUInteger)taskIdentifier { return 424242; }
- (NSError *)error { return nil; }
- (NSURLResponse *)response { return nil; }
- (NSUInteger)countOfBytesReceived { return 0; }
- (NSUInteger)countOfBytesExpectedToReceive { return 0; }
- (void)suspend {}
- (void)cancel {}
- (void)ff_setCompletion:(void (^)(NSData *, NSURLResponse *, NSError *))completion {
    if (completion && ![self ff_isFakeMarked]) {
        objc_setAssociatedObject(self, "ff_completion", [completion copy], OBJC_ASSOCIATION_COPY_NONATOMIC);
        objc_setAssociatedObject(self, "ff_fake_mark", @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
}
- (void)ff_setCompletionForce:(void (^)(NSData *, NSURLResponse *, NSError *))completion {
    if (completion) objc_setAssociatedObject(self, "ff_completion", [completion copy], OBJC_ASSOCIATION_COPY_NONATOMIC);
}
- (BOOL)ff_isFakeMarked { return objc_getAssociatedObject(self, "ff_fake_mark") != nil; }
- (void)ff_setRawCompletion:(void (^)(NSData *, NSURLResponse *, NSError *))completion {
    objc_setAssociatedObject(self, "ff_completion", completion, OBJC_ASSOCIATION_COPY_NONATOMIC);
}
- (void)resume {
    NSURLSession *session = [self ff_session];
    NSURLRequest *req = [self ff_request];
    if (!session || !req) return;
    FFFakeTask *strongSelf = self;
    void (^work)(void) = ^{
        NSHTTPURLResponse *resp = [[NSHTTPURLResponse alloc] initWithURL:req.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{@"Content-Length": @"0", @"Content-Type": @"application/octet-stream"}];
        objc_setAssociatedObject(strongSelf, "ff_response", resp, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        void (^completion)(NSData *, NSURLResponse *, NSError *) = objc_getAssociatedObject(strongSelf, "ff_completion");
        if (completion) {
            fflog([NSString stringWithFormat:@"FAKE completionHandler %@", req.URL.absoluteString]);
            completion([NSData data], resp, nil);
            return;
        }
        id delegate = session.delegate;
        fflog([NSString stringWithFormat:@"FAKE complete %@ delegate=%@", req.URL.absoluteString, delegate ? NSStringFromClass([delegate class]) : @"nil"]);
        SEL selResp = @selector(URLSession:dataTask:didReceiveResponse:completionHandler:);
        SEL selData = @selector(URLSession:dataTask:didReceiveData:);
        SEL selDone = @selector(URLSession:task:didCompleteWithError:);
        void (^finish)(void) = ^{
            if (delegate && [delegate respondsToSelector:selData]) {
                typedef void (*fn_t)(id, SEL, NSURLSession *, NSURLSessionDataTask *, NSData *);
                ((fn_t)objc_msgSend)(delegate, selData, session, strongSelf, [NSData data]);
            }
            if (delegate && [delegate respondsToSelector:selDone]) {
                typedef void (*fn_t)(id, SEL, NSURLSession *, NSURLSessionTask *, NSError *);
                ((fn_t)objc_msgSend)(delegate, selDone, session, strongSelf, nil);
            }
        };
        if (delegate && [delegate respondsToSelector:selResp]) {
            void (^cb)(NSURLSessionResponseDisposition) = ^(NSURLSessionResponseDisposition disp) { finish(); };
            typedef void (*fn_t)(id, SEL, NSURLSession *, NSURLSessionDataTask *, NSURLResponse *, void (^)(NSURLSessionResponseDisposition));
            ((fn_t)objc_msgSend)(delegate, selResp, session, strongSelf, resp, cb);
        } else {
            finish();
        }
    };
    if (session.delegateQueue) [session.delegateQueue addOperationWithBlock:work];
    else dispatch_async(dispatch_get_main_queue(), work);
}
- (NSURLResponse *)ff_response { return objc_getAssociatedObject(self, "ff_response"); }
@end

static NSURLSessionDataTask *ff_make_fake_task(NSURLSession *session, NSURLRequest *request) {
    FFFakeTask *t = (FFFakeTask *)class_createInstance([FFFakeTask class], 0);
    objc_setAssociatedObject(t, "ff_session", session, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(t, "ff_request", request, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    return t;
}

static NSString *ff_preview_data(NSData *data) {
    if (!data) return @"nil";
    NSUInteger n = data.length;
    if (n == 0) return @"<empty>";
    NSUInteger lim = n < 1200 ? n : 1200;
    const uint8_t *b = (const uint8_t *)data.bytes;
    BOOL text = YES;
    for (NSUInteger i = 0; i < lim; i++) {
        uint8_t c = b[i];
        if (c != 9 && c != 10 && c != 13 && (c < 32 || c > 126)) { text = NO; break; }
    }
    if (text) {
        NSString *s = [[NSString alloc] initWithBytes:b length:lim encoding:NSUTF8StringEncoding];
        return s ?: @"?";
    }
    NSMutableString *hex = [NSMutableString string];
    for (NSUInteger i = 0; i < lim && i < 200; i++) [hex appendFormat:@"%02x", b[i]];
    return hex;
}

static void ff_dump_nsdata(NSString *tag, NSData *data) {
    if (!data) return;
    const uint8_t *b = (const uint8_t *)data.bytes;
    NSUInteger n = data.length;
    fflog([NSString stringWithFormat:@"FULL %@ len=%lu", tag, (unsigned long)n]);
    NSUInteger pos = 0;
    while (pos < n) {
        NSUInteger chunk = n - pos > 200 ? 200 : n - pos;
        fflog([NSString stringWithFormat:@"FULL %@ [%lu+%lu/%lu] %@", tag, (unsigned long)pos, (unsigned long)chunk, (unsigned long)n, ff_hexstr(b + pos, chunk)]);
        pos += chunk;
    }
}

static void ff_log_request(NSURLRequest *req, NSString *where) {
    @try {
        NSString *url = req.URL.absoluteString ?: @"?";
        NSData *body = req.HTTPBody;
        fflog([NSString stringWithFormat:@"REQ(%@) %@ %@ len=%lu body=%@", where, req.HTTPMethod ?: @"?", url, (unsigned long)body.length, ff_preview_data(body)]);
    } @catch (NSException *e) {}
}

static void ff_ms_check(NSString *s) {
    if (!s || s.length < 4 || s.length > 20000) return;
    @try {
        if ([s containsString:@"nRoot"] || [s containsString:@"thSigMatch"] || [s containsString:@"nRepack"] || [s containsString:@"nModify"] || [s containsString:@"rtIosPv"] || [s containsString:@"defense"] || [s containsString:@"fg_ver"] || [s containsString:@"\"jb\""]) {
            static int cnt = 0;
            if (cnt < 24) { cnt++; fflog([NSString stringWithFormat:@"MSSTR #%d len=%lu %@", cnt, (unsigned long)s.length, s.length > 1500 ? [s substringToIndex:1500] : s]); }
        }
    } @catch (NSException *e) {}
}
@implementation NSMutableString (FFLog)
- (void)ff_ms_appendString:(NSString *)aString { @try { ff_ms_check(aString); } @catch (NSException *e) {} [self ff_ms_appendString:aString]; }
- (void)ff_ms_appendFormat:(NSString *)format, ... {
    @try {
        if (format) {
            va_list ap; va_start(ap, format);
            NSString *s = nil;
            @try { s = [[NSString alloc] initWithFormat:format arguments:ap]; } @catch (NSException *e) { s = nil; }
            va_end(ap);
            if (s) { ff_ms_check(s); [self appendString:s]; }
        }
    } @catch (NSException *e) {}
}
- (void)ff_ms_setString:(NSString *)aString { @try { ff_ms_check(aString); } @catch (NSException *e) {} [self ff_ms_setString:aString]; }
@end

@implementation NSJSONSerialization (FFLog)
+ (NSData *)ff_dataWithJSONObject:(id)obj options:(NSJSONWritingOptions)opt error:(NSError **)err {
    @try {
        static int jc = 0;
        NSString *desc = [obj description];
        if (jc < 80) {
            jc++;
            fflog([NSString stringWithFormat:@"JSONCALL #%d len=%lu %@", jc, (unsigned long)desc.length, desc.length > 600 ? [desc substringToIndex:600] : desc]);
        }
        if ([desc containsString:@"nModify"] || [desc containsString:@"nResign"] || [desc containsString:@"nRepack"] || [desc containsString:@"thSigMatch"] || [desc containsString:@"nRoot"] || [desc containsString:@"defense"] || [desc containsString:@"cd"] ) {
            fflog([NSString stringWithFormat:@"JSONOUT %@", desc.length > 1800 ? [desc substringToIndex:1800] : desc]);
        }
    } @catch (NSException *e) {}
    return [self ff_dataWithJSONObject:obj options:opt error:err];
}
+ (BOOL)ff_writeJSONObject:(id)obj toStream:(NSOutputStream *)stream options:(NSJSONWritingOptions)opt error:(NSError **)err {
    @try {
        static int wc = 0;
        NSString *desc = [obj description];
        if (wc < 40) {
            wc++;
            fflog([NSString stringWithFormat:@"JSONW #%d len=%lu %@", wc, (unsigned long)desc.length, desc.length > 600 ? [desc substringToIndex:600] : desc]);
        }
    } @catch (NSException *e) {}
    return [self ff_writeJSONObject:obj toStream:stream options:opt error:err];
}
@end

@interface NSBundle (FFBundleID)
@end
@implementation NSBundle (FFBundleID)
- (NSString *)ff_bundleIdentifier {
    if (self == [NSBundle mainBundle]) {
        static int nb_logs = 0;
        if (nb_logs < 4) { nb_logs++; fflog([NSString stringWithFormat:@"NSBUNDLE bundleIdentifier -> official (call#%d)", nb_logs]); }
        return @"com.dts.freefireth";
    }
    return [self ff_bundleIdentifier];
}
- (id)ff_objectForInfoDictionaryKey:(NSString *)key {
    if (self == [NSBundle mainBundle] && key && [key isEqualToString:@"CFBundleIdentifier"]) {
        return @"com.dts.freefireth";
    }
    return [self ff_objectForInfoDictionaryKey:key];
}
- (NSDictionary *)ff_infoDictionary {
    NSDictionary *d = [self ff_infoDictionary];
    if (self == [NSBundle mainBundle] && [d isKindOfClass:[NSDictionary class]]) {
        static NSDictionary *fake = nil;
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            NSMutableDictionary *m = [d mutableCopy];
            if (m) { m[@"CFBundleIdentifier"] = @"com.dts.freefireth"; fake = [m copy]; }
        });
        if (fake) {
            static int id_logs = 0;
            if (id_logs < 4) { id_logs++; fflog([NSString stringWithFormat:@"NSBUNDLE infoDictionary -> official dict (call#%d)", id_logs]); }
            return fake;
        }
    }
    return d;
}
@end

@implementation NSMutableURLRequest (FFLog)
- (void)ff_setHTTPBody:(NSData *)body {
    @try {
        NSString *s = ff_preview_data(body);
        NSString *u = self.URL.absoluteString ?: @"";
        if (body.length > 0 && (self.URL == nil || [s containsString:@"nModify"] || [s containsString:@"dataReport"] || body.length > 200)) {
            fflog([NSString stringWithFormat:@"BODY %@ len=%lu %@", self.URL.absoluteString ?: @"?", (unsigned long)body.length, s]);
        }
        if ([u containsString:@"gin.freefiremobile.com"]) {
            ff_scan_h_fast("BODY", g_json_hint, 0);
            ff_dump_json_hint("BODY");
            ff_hunt_json("BODY", 1);
            ff_dump_nsdata(self.URL.path ?: @"?", body);
            ff_log_stack([NSString stringWithFormat:@"GINBODY %@", self.URL.path ?: @"?"]);
        } else if ([u containsString:@"CheckHackBehavior"]) {
            ff_dump_nsdata(@"CheckHackBehavior", body);
        }
    } @catch (NSException *e) {}
    [self ff_setHTTPBody:body];
}
@end

@implementation NSURLSession (FFLog)
- (NSURLSessionDataTask *)ff_dataTaskWithRequest:(NSURLRequest *)request completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    if (ff_should_fake(request)) {
        fflog([NSString stringWithFormat:@"INTERCEPT(completion) %@", request.URL.absoluteString]);
        FFFakeTask *t = (FFFakeTask *)ff_make_fake_task(self, request);
        objc_setAssociatedObject(t, "ff_completion", [completionHandler copy], OBJC_ASSOCIATION_COPY_NONATOMIC);
        return t;
    }
    ff_log_request(request, @"dataTask");
    return [self ff_dataTaskWithRequest:request completionHandler:completionHandler];
}
- (NSURLSessionDataTask *)ff_dataTaskWithRequest:(NSURLRequest *)request {
    if (ff_should_fake(request)) {
        fflog([NSString stringWithFormat:@"INTERCEPT %@", request.URL.absoluteString]);
        return ff_make_fake_task(self, request);
    }
    ff_log_request(request, @"dataTask1");
    return [self ff_dataTaskWithRequest:request];
}
- (NSURLSessionUploadTask *)ff_uploadTaskWithRequest:(NSURLRequest *)request fromData:(NSData *)bodyData completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    fflog([NSString stringWithFormat:@"UPLOAD %@ len=%lu body=%@", request.URL.absoluteString ?: @"?", (unsigned long)bodyData.length, ff_preview_data(bodyData)]);
    return [self ff_uploadTaskWithRequest:request fromData:bodyData completionHandler:completionHandler];
}
- (NSURLSessionUploadTask *)ff_uploadTaskWithRequest:(NSURLRequest *)request fromData:(NSData *)bodyData {
    fflog([NSString stringWithFormat:@"UPLOAD1 %@ len=%lu body=%@", request.URL.absoluteString ?: @"?", (unsigned long)bodyData.length, ff_preview_data(bodyData)]);
    return [self ff_uploadTaskWithRequest:request fromData:bodyData];
}
@end

@interface DCAppAttestService : NSObject
- (void)attestKey:(NSString *)keyID clientDataHash:(NSData *)hash completionHandler:(void (^)(NSData *attestationObject, NSError *error))completionHandler;
- (void)generateAssertion:(NSString *)keyID clientDataHash:(NSData *)hash completionHandler:(void (^)(NSData *assertionObject, NSError *error))completionHandler;
- (void)generateKeyWithCompletionHandler:(void (^)(NSString *keyID, NSError *error))completionHandler;
- (BOOL)isSupported;
@end
@interface DCAppAttestService (FFLog)
- (void)ff_attestKey:(NSString *)keyID clientDataHash:(NSData *)hash completionHandler:(void (^)(NSData *attestationObject, NSError *error))completionHandler;
- (void)ff_generateAssertion:(NSString *)keyID clientDataHash:(NSData *)hash completionHandler:(void (^)(NSData *assertionObject, NSError *error))completionHandler;
- (void)ff_generateKeyWithCompletionHandler:(void (^)(NSString *keyID, NSError *error))completionHandler;
@end
@implementation DCAppAttestService (FFLog)
- (void)ff_attestKey:(NSString *)keyID clientDataHash:(NSData *)hash completionHandler:(void (^)(NSData *attestationObject, NSError *error))completionHandler {
    ff_log_stack([NSString stringWithFormat:@"attestKey key=%@", keyID]);
    [self ff_attestKey:keyID clientDataHash:hash completionHandler:^(NSData *att, NSError *err) {
        fflog([NSString stringWithFormat:@"ATTEST result len=%lu err=%@", (unsigned long)att.length, err]);
        ff_log_block(@"attestKeyCB", completionHandler);
        fflog(@"ATTEST callback DROPPED (blocking FairGuard continuation)");
        // completionHandler(att, err);
    }];
}
- (void)ff_generateAssertion:(NSString *)keyID clientDataHash:(NSData *)hash completionHandler:(void (^)(NSData *assertionObject, NSError *error))completionHandler {
    ff_log_stack([NSString stringWithFormat:@"generateAssertion key=%@", keyID]);
    [self ff_generateAssertion:keyID clientDataHash:hash completionHandler:^(NSData *att, NSError *err) {
        fflog([NSString stringWithFormat:@"ASSERTION result len=%lu err=%@", (unsigned long)att.length, err]);
        ff_log_block(@"assertionCB", completionHandler);
        ff_log_stack(@"generateAssertion completion");
        if (completionHandler) completionHandler(att, err);
    }];
}
- (void)ff_generateKeyWithCompletionHandler:(void (^)(NSString *keyID, NSError *error))completionHandler {
    ff_log_stack(@"generateKey");
    [self ff_generateKeyWithCompletionHandler:^(NSString *keyID, NSError *err) {
        fflog([NSString stringWithFormat:@"GENKEY key=%@ err=%@", keyID, err]);
        ff_log_block(@"genKeyCB", completionHandler);
        if (completionHandler) completionHandler(keyID, err);
    }];
}
@end
@implementation NSURLConnection (FFLog)
+ (NSURLConnection *)ff_connectionWithRequest:(NSURLRequest *)request delegate:(id)delegate {
    ff_log_request(request, @"NSURLConn");
    return [self ff_connectionWithRequest:request delegate:delegate];
}
- (instancetype)ff_initWithRequest:(NSURLRequest *)request delegate:(id)delegate {
    ff_log_request(request, @"NSURLConnInit");
    return [self ff_initWithRequest:request delegate:delegate];
}
- (instancetype)ff_initWithRequest:(NSURLRequest *)request delegate:(id)delegate startImmediately:(BOOL)startImmediately {
    ff_log_request(request, @"NSURLConnInitStart");
    return [self ff_initWithRequest:request delegate:delegate startImmediately:startImmediately];
}
+ (void)ff_sendAsynchronousRequest:(NSURLRequest *)request queue:(NSOperationQueue *)queue completionHandler:(void (^)(NSURLResponse *, NSData *, NSError *))handler {
    ff_log_request(request, @"NSURLConnAsync");
    [self ff_sendAsynchronousRequest:request queue:queue completionHandler:^(NSURLResponse *resp, NSData *data, NSError *err) {
        fflog([NSString stringWithFormat:@"NSURLCONN RESP %@ status=%ld len=%lu err=%@", request.URL.absoluteString, (long)((NSHTTPURLResponse *)resp).statusCode, (unsigned long)data.length, err]);
        if (handler) handler(resp, data, err);
    }];
}
+ (NSData *)ff_sendSynchronousRequest:(NSURLRequest *)request returningResponse:(NSURLResponse *__autoreleasing *)response error:(NSError *__autoreleasing *)error {
    ff_log_request(request, @"NSURLConnSync");
    NSData *d = [self ff_sendSynchronousRequest:request returningResponse:response error:error];
    fflog([NSString stringWithFormat:@"NSURLCONN SYNC RESP %@ len=%lu", request.URL.absoluteString, (unsigned long)d.length]);
    return d;
}
@end

static const char *g_scinfo_names[] = {"FreeFire.sinf","FreeFire.supf","FreeFire.supp","FreeFireMAX.sinf","FreeFireMAX.supf","freefireth.supp","freefiremax.supp","Manifest.plist",NULL};
static const int g_scinfo_sizes[] = {512, 640, 768, 896, 1024, 1152, 1280, 425};
static pthread_mutex_t g_scinfo_mtx = PTHREAD_MUTEX_INITIALIZER;
static int ff_scinfo_index(const char *path) {
    if (!path) return -1;
    const char *b = strstr(path, "/SC_Info/");
    if (!b) return -1;
    const char *rel = b + strlen("/SC_Info/");
    char name[64]; size_t i = 0;
    while (rel[i] && rel[i] != '/' && i < sizeof(name) - 1) { name[i] = rel[i]; i++; }
    name[i] = 0;
    for (int k = 0; g_scinfo_names[k]; k++) if (!strcmp(name, g_scinfo_names[k])) return k;
    return -1;
}
static const char *ff_scinfo_virtual_path(int idx) {
    static char paths[8][256];
    if (idx < 0 || idx >= 8) return NULL;
    pthread_mutex_lock(&g_scinfo_mtx);
    if (!paths[idx][0]) {
        NSString *dir = NSTemporaryDirectory();
        NSString *fp = [dir stringByAppendingPathComponent:[NSString stringWithFormat:@"ffsi_%d_%s", idx, g_scinfo_names[idx]]];
        const char *cfp = fp.UTF8String;
        int fd = open(cfp, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (fd >= 0) {
            int sz = g_scinfo_sizes[idx];
            uint8_t *buf = (uint8_t *)malloc(sz);
            uint32_t x = 0x12345678u + (uint32_t)idx * 2654435761u;
            for (int j = 0; j < sz; j++) { x = x * 1664525u + 1013904223u; buf[j] = (uint8_t)(x >> 24); }
            if (idx == 7) { const char *pl = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>SinfVersion</key><integer>2</integer><key>SinfId</key><integer>1</integer></dict></plist>\n"; memset(buf, 0, sz); strncpy((char*)buf, pl, sz - 1); }
            else if (idx < 5) { const uint8_t hdr[8] = {0xfa,0xde,0x0c,0x02,0x00,0x00,0x00,0x01}; memcpy(buf, hdr, 8); }
            ssize_t wr = write(fd, buf, sz); (void)wr;
            free(buf);
            close(fd);
            snprintf(paths[idx], sizeof(paths[idx]), "%s", cfp);
        }
    }
    pthread_mutex_unlock(&g_scinfo_mtx);
    return paths[idx][0] ? paths[idx] : NULL;
}
static void ff_scinfo_log(const char *op, int idx, void *ra) {
    static int c = 0;
    if (c++ < 40) {
        Dl_info di; const char *base = "?"; uintptr_t off = 0;
        if (ra && dladdr(ra, &di) && di.dli_fbase) { const char *fn = di.dli_fname ? di.dli_fname : "?"; const char *sl = strrchr(fn, '/'); base = sl ? sl + 1 : fn; off = (uintptr_t)ra - (uintptr_t)di.dli_fbase; }
        fflog([NSString stringWithFormat:@"SCINFO %s %s via %s+0x%lx", op, g_scinfo_names[idx], base, (unsigned long)off]);
    }
}

static pthread_mutex_t g_og_mtx = PTHREAD_MUTEX_INITIALIZER;
static char g_orig_uf_path[600] = {0};
static char g_orig_ff_path[600] = {0};
static char g_fake_info_path[600] = {0};
static int g_fake_info_tried = 0;
static void ff_prepare_fake_info(void) {
    if (g_fake_info_path[0] || g_fake_info_tried) return;
    g_fake_info_tried = 1;
    @autoreleasepool {
        NSString *bp = [[NSBundle mainBundle] bundlePath];
        NSString *src = [bp stringByAppendingPathComponent:@"Info.plist"];
        NSData *d = [NSData dataWithContentsOfFile:src];
        if (!d) return;
        NSError *err = nil;
        id pl = [NSPropertyListSerialization propertyListWithData:d options:NSPropertyListMutableContainersAndLeaves format:NULL error:&err];
        if (![pl isKindOfClass:[NSMutableDictionary class]]) return;
        NSMutableDictionary *md = (NSMutableDictionary *)pl;
        [md setObject:@"com.dts.freefireth" forKey:@"CFBundleIdentifier"];
        NSData *out = [NSPropertyListSerialization dataWithPropertyList:md format:NSPropertyListBinaryFormat_v1_0 options:0 error:&err];
        if (!out) return;
        NSString *dst = [NSTemporaryDirectory() stringByAppendingPathComponent:@"ff_info_official.plist"];
        if ([out writeToFile:dst atomically:YES]) {
            snprintf(g_fake_info_path, sizeof(g_fake_info_path), "%s", dst.UTF8String);
            fflog([NSString stringWithFormat:@"INFOPLIST fake ready size=%lu -> %s", (unsigned long)out.length, g_fake_info_path]);
        } else {
            fflog(@"INFOPLIST fake write failed");
        }
    }
}
static const char *ff_restore_orig(const char *datName, char *out, size_t outn) {
    if (out[0]) return out;
    pthread_mutex_lock(&g_og_mtx);
    if (!out[0]) {
        @autoreleasepool {
            NSString *bp = [[NSBundle mainBundle] bundlePath];
            NSString *dat = [bp stringByAppendingPathComponent:[NSString stringWithUTF8String:datName]];
            NSString *rp = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"%s.real", datName]];
            FILE *(*rfopen)(const char *, const char *) = (FILE *(*)(const char *, const char *))dlsym(RTLD_DEFAULT, "fopen");
            FILE *fi = rfopen ? rfopen(dat.UTF8String, "rb") : NULL;
            FILE *fo = (fi && rfopen) ? rfopen(rp.UTF8String, "wb") : NULL;
            if (fi && fo) {
                if (fseek(fi, 16, SEEK_SET) == 0) {
                    uint8_t *buf = (uint8_t *)malloc(1 << 20);
                    if (buf) {
                        size_t rd;
                        while ((rd = fread(buf, 1, 1 << 20, fi)) > 0) fwrite(buf, 1, rd, fo);
                        free(buf);
                    }
                }
                fclose(fo); fclose(fi);
                snprintf(out, outn, "%s", rp.UTF8String);
                fflog([NSString stringWithFormat:@"ORIGRESTORE %s -> %s", datName, out]);
            } else {
                if (fi) fclose(fi);
                if (fo) fclose(fo);
            }
        }
    }
    pthread_mutex_unlock(&g_og_mtx);
    return out[0] ? out : NULL;
}
static void *ff_orig_restore_thread(void *) {
    sleep(3);
    @autoreleasepool {
        ff_restore_orig("orig_uf.dat", g_orig_uf_path, sizeof(g_orig_uf_path));
        ff_restore_orig("orig_ff.dat", g_orig_ff_path, sizeof(g_orig_ff_path));
        ff_prepare_fake_info();
    }
    return NULL;
}
static const char *ff_redir_path(const char *path, char *buf, size_t n) {
    if (!path) return path;
    const char *real = NULL;
    if (strstr(path, "Frameworks/UnityFramework.framework/UnityFramework")) real = ff_restore_orig("orig_uf.dat", g_orig_uf_path, sizeof(g_orig_uf_path));
    else if (strstr(path, "FreeFire.app/FreeFire")) real = ff_restore_orig("orig_ff.dat", g_orig_ff_path, sizeof(g_orig_ff_path));
    else if (strstr(path, "FreeFire.app/Info.plist")) { ff_prepare_fake_info(); if (g_fake_info_path[0]) real = g_fake_info_path; }
    if (!real) return path;
    snprintf(buf, n, "%s", real);
    return buf;
}

static void ff_probe_log(NSString *tag, void *ra, NSString *detail) {
    Dl_info di;
    const char *base = "?";
    uintptr_t off = 0;
    if (ra && dladdr(ra, &di) && di.dli_fbase) {
        const char *fn = di.dli_fname ? di.dli_fname : "?";
        const char *sl = strrchr(fn, '/');
        base = sl ? sl + 1 : fn;
        off = (uintptr_t)ra - (uintptr_t)di.dli_fbase;
    }
    fflog([NSString stringWithFormat:@"PROBE %@ @%s+0x%lx %@", tag, base, (unsigned long)off, detail]);
}

static BOOL ff_caller_unity(void *ra, uintptr_t *offOut) {
    Dl_info di;
    if (ra && dladdr(ra, &di) && di.dli_fname) {
        if (offOut) *offOut = (uintptr_t)ra - (uintptr_t)di.dli_fbase;
        return strstr(di.dli_fname, "UnityFramework") != NULL;
    }
    return NO;
}

static BOOL ff_suspicious_path(const char *p) {
    if (!p) return NO;
    static const char *kw[] = {"mobileprovision", "Cydia", "cydia", "frida", "Frida", "substrate", "Substrate", "jailbreak", "Jailbreak", "/var/jb", "/usr/sbin/sshd", "/usr/bin/ssh", "/usr/bin/tcpdump", "/bin/bash", "/bin/sh", "/var/lib/dpkg", "/etc/apt", "/Applications/", NULL};
    for (int i = 0; kw[i]; i++) if (strstr(p, kw[i])) return YES;
    return NO;
}

static BOOL ff_watch_path(const char *p) {
    if (!p) return NO;
    if (strstr(p, "SC_Info") || strstr(p, "CodeSignature") || strstr(p, "CodeResources") || strstr(p, "FairPlay") || strstr(p, "embedded.mobileprovision")) return YES;
    if (strstr(p, "FreeFire.app") && (strstr(p, "Info.plist") || strstr(p, "provision"))) return YES;
    return NO;
}

static BOOL ff_interesting_path(const char *p) {
    if (!p) return NO;
    if (!strstr(p, "FreeFire.app")) return NO;
    if (strstr(p, "UnityFramework") || strstr(p, "SC_Info") || strstr(p, "CodeSignature") || strstr(p, "CodeResources") || strstr(p, "Info.plist") || strstr(p, "mobileprovision")) return YES;
    if ((strstr(p, "FreeFire.app/FreeFire") != NULL)) return YES;
    return NO;
}

static BOOL ff_hide_path(const char *p) {
    if (!p) return NO;
    if (strstr(p, "embedded.mobileprovision")) return YES;
    return ff_suspicious_path(p);
}

static int (*orig_syscall)(int, ...) = NULL;
static int my_syscall(int number, ...) {
    va_list ap; va_start(ap, number);
    long a1 = va_arg(ap, long), a2 = va_arg(ap, long), a3 = va_arg(ap, long), a4 = va_arg(ap, long), a5 = va_arg(ap, long), a6 = va_arg(ap, long);
    va_end(ap);
    static int cnt = 0;
    void *ra = __builtin_return_address(0);
    uintptr_t off = 0;
    if (cnt < 150 && ff_caller_unity(ra, &off)) {
        cnt++;
        ff_probe_log(@"SYSCALL", ra, [NSString stringWithFormat:@"num=%d a1=%ld a2=%ld a3=%ld a4=%ld a5=%ld a6=%ld", number, a1, a2, a3, a4, a5, a6]);
    }
    if (!orig_syscall) orig_syscall = (typeof(orig_syscall))dlsym(RTLD_DEFAULT, "syscall");
    return orig_syscall ? orig_syscall(number, a1, a2, a3, a4, a5, a6) : -1;
}

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = NULL;
static int my_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    static int cnt = 0;
    void *ra = __builtin_return_address(0); uintptr_t off = 0;
    if (cnt < 150 && ff_caller_unity(ra, &off)) {
        cnt++;
        int n0 = (name && namelen > 0) ? name[0] : -1, n1 = (name && namelen > 1) ? name[1] : -1;
        ff_probe_log(@"SYSCTL", ra, [NSString stringWithFormat:@"mib=%d,%d len=%u", n0, n1, namelen]);
    }
    if (!orig_sysctl) orig_sysctl = (typeof(orig_sysctl))dlsym(RTLD_DEFAULT, "sysctl");
    return orig_sysctl ? orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen) : -1;
}

static int (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t) = NULL;
static int my_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    static int cnt = 0;
    void *ra = __builtin_return_address(0); uintptr_t off = 0;
    if (cnt < 150 && ff_caller_unity(ra, &off)) {
        cnt++;
        ff_probe_log(@"SYSCTLB", ra, [NSString stringWithFormat:@"name=%s", name ? name : "(null)"]);
    }
    if (!orig_sysctlbyname) orig_sysctlbyname = (typeof(orig_sysctlbyname))dlsym(RTLD_DEFAULT, "sysctlbyname");
    return orig_sysctlbyname ? orig_sysctlbyname(name, oldp, oldlenp, newp, newlen) : -1;
}

static kern_return_t (*orig_task_info)(task_name_t, task_flavor_t, task_info_t, mach_msg_type_number_t *) = NULL;
static kern_return_t my_task_info(task_name_t t, task_flavor_t flavor, task_info_t out, mach_msg_type_number_t *cntp) {
    static int cnt = 0;
    void *ra = __builtin_return_address(0); uintptr_t off = 0;
    if (cnt < 100 && ff_caller_unity(ra, &off)) {
        cnt++;
        ff_probe_log(@"TASKINFO", ra, [NSString stringWithFormat:@"flavor=%u cnt=%u", (unsigned)flavor, cntp ? *cntp : 0]);
    }
    if (!orig_task_info) orig_task_info = (typeof(orig_task_info))dlsym(RTLD_DEFAULT, "task_info");
    return orig_task_info ? orig_task_info(t, flavor, out, cntp) : KERN_FAILURE;
}

static int (*orig_access)(const char *, int) = NULL;
static int my_access(const char *path, int mode) {
    void *ra = __builtin_return_address(0); uintptr_t off = 0;
    { int si = ff_scinfo_index(path); if (si >= 0) { ff_scinfo_log("access", si, ra); return 0; } }
    if (ff_hide_path(path)) {
        static int c = 0; if (c++ < 20) ff_probe_log(@"HIDE_ACCESS", ra, [NSString stringWithFormat:@"%s", path]);
        errno = ENOENT; return -1;
    }
    if (ff_suspicious_path(path) || ff_watch_path(path)) ff_probe_log(@"ACCESS", ra, [NSString stringWithFormat:@"%s mode=%d", path, mode]);
    char rbuf[1024]; const char *up = ff_redir_path(path, rbuf, sizeof(rbuf));
    static int rc1 = 0; if (up != path && rc1 < 8) { rc1++; fflog([NSString stringWithFormat:@"REDIR access %s -> %s", path, up]); }
    if (!orig_access) orig_access = (typeof(orig_access))dlsym(RTLD_DEFAULT, "access");
    return orig_access ? orig_access(up, mode) : -1;
}

static int (*orig_stat)(const char *, void *) = NULL;
static void ff_stat_fill(void *buf, int idx) {
    struct stat *st = (struct stat *)buf;
    if (!st) return;
    memset(st, 0, sizeof(struct stat));
    st->st_mode = S_IFREG | 0644;
    st->st_nlink = 1;
    st->st_size = g_scinfo_sizes[idx];
    st->st_blocks = (g_scinfo_sizes[idx] + 511) / 512;
    st->st_blksize = 4096;
}
static int my_stat(const char *path, void *buf) {
    void *ra = __builtin_return_address(0);
    { int si = ff_scinfo_index(path); if (si >= 0) { ff_scinfo_log("stat", si, ra); ff_stat_fill(buf, si); return 0; } }
    if (ff_hide_path(path)) {
        static int c = 0; if (c++ < 20) ff_probe_log(@"HIDE_STAT", ra, [NSString stringWithFormat:@"%s", path]);
        if (path && strstr(path, "embedded.mobileprovision")) {
            uintptr_t off2 = 0;
            if (ff_caller_unity(ra, &off2) && off2 == 0x96927e4) { g_bundle_ts = time(NULL); }
        }
        errno = ENOENT; return -1;
    }
    if (ff_suspicious_path(path) || ff_watch_path(path)) ff_probe_log(@"STAT", ra, [NSString stringWithFormat:@"%s", path]);
    char rbuf[1024]; const char *up = ff_redir_path(path, rbuf, sizeof(rbuf));
    if (!orig_stat) orig_stat = (typeof(orig_stat))dlsym(RTLD_DEFAULT, "stat");
    return orig_stat ? orig_stat(up, buf) : -1;
}

static int (*orig_lstat)(const char *, void *) = NULL;
static int my_lstat(const char *path, void *buf) {
    void *ra = __builtin_return_address(0);
    { int si = ff_scinfo_index(path); if (si >= 0) { ff_scinfo_log("lstat", si, ra); ff_stat_fill(buf, si); return 0; } }
    if (ff_hide_path(path)) {
        static int c = 0; if (c++ < 20) ff_probe_log(@"HIDE_LSTAT", ra, [NSString stringWithFormat:@"%s", path]);
        errno = ENOENT; return -1;
    }
    if (ff_suspicious_path(path) || ff_watch_path(path)) ff_probe_log(@"LSTAT", ra, [NSString stringWithFormat:@"%s", path]);
    char rbuf[1024]; const char *up = ff_redir_path(path, rbuf, sizeof(rbuf));
    if (!orig_lstat) orig_lstat = (typeof(orig_lstat))dlsym(RTLD_DEFAULT, "lstat");
    return orig_lstat ? orig_lstat(up, buf) : -1;
}

static FILE *(*orig_fopen)(const char *, const char *) = NULL;
static FILE *my_fopen(const char *path, const char *mode) {
    void *ra = __builtin_return_address(0);
    { int si = ff_scinfo_index(path); if (si >= 0) { ff_scinfo_log("fopen", si, ra); const char *vp = ff_scinfo_virtual_path(si); if (vp) { if (!orig_fopen) orig_fopen = (typeof(orig_fopen))dlsym(RTLD_DEFAULT, "fopen"); return orig_fopen ? orig_fopen(vp, mode) : NULL; } } }
    if (ff_hide_path(path)) {
        static int c = 0; if (c++ < 20) ff_probe_log(@"HIDE_FOPEN", ra, [NSString stringWithFormat:@"%s", path]);
        errno = ENOENT; return NULL;
    }
    if (ff_suspicious_path(path) || ff_watch_path(path) || ff_interesting_path(path)) ff_probe_log(@"FOPEN", ra, [NSString stringWithFormat:@"%s mode=%s", path, mode ? mode : "?"]);
    char rbuf[1024]; const char *up = ff_redir_path(path, rbuf, sizeof(rbuf));
    static int rf1 = 0; if (up != path && rf1 < 8) { rf1++; fflog([NSString stringWithFormat:@"REDIR fopen %s -> %s", path, up]); }
    if (!orig_fopen) orig_fopen = (typeof(orig_fopen))dlsym(RTLD_DEFAULT, "fopen");
    return orig_fopen ? orig_fopen(up, mode) : NULL;
}

static int (*orig_open)(const char *, int, ...) = NULL;
static int my_open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) { va_list ap; va_start(ap, flags); mode = va_arg(ap, mode_t); va_end(ap); }
    { int si = ff_scinfo_index(path); if (si >= 0) { void *ra = __builtin_return_address(0); ff_scinfo_log("open", si, ra); const char *vp = ff_scinfo_virtual_path(si); if (vp) { if (!orig_open) orig_open = (typeof(orig_open))dlsym(RTLD_DEFAULT, "open"); int fd = orig_open ? orig_open(vp, flags, mode) : -1; if (fd >= 0) lseek(fd, 0, SEEK_SET); return fd; } } }
    if (ff_hide_path(path)) {
        static int c = 0; void *ra = __builtin_return_address(0);
        if (c++ < 20) ff_probe_log(@"HIDE_OPEN", ra, [NSString stringWithFormat:@"%s", path]);
        errno = ENOENT; return -1;
    }
    if (ff_suspicious_path(path) || ff_watch_path(path) || ff_interesting_path(path)) {
        void *ra = __builtin_return_address(0);
        ff_probe_log(@"OPEN", ra, [NSString stringWithFormat:@"%s flags=%d", path, flags]);
    }
    char rbuf[1024]; const char *up = ff_redir_path(path, rbuf, sizeof(rbuf));
    static int ro1 = 0; if (up != path && ro1 < 8) { ro1++; fflog([NSString stringWithFormat:@"REDIR open %s -> %s", path, up]); }
    if (!orig_open) orig_open = (typeof(orig_open))dlsym(RTLD_DEFAULT, "open");
    return orig_open ? orig_open(up, flags, mode) : -1;
}

static void my_NSLog(NSString *fmt, ...) {
    { static int ec = 0; if (ec < 40) { ec++; fflog([NSString stringWithFormat:@"NSLOGCALL #%d fmt=%p", ec, fmt]); } }
    if (!fmt) return;
    @autoreleasepool {
        va_list ap; va_start(ap, fmt);
        NSString *s = nil;
        @try { s = [[NSString alloc] initWithFormat:fmt arguments:ap]; } @catch (NSException *e) { s = @"<nslog exception>"; }
        va_end(ap);
        if (!s) s = @"?";
        if (s.length > 900) s = [[s substringToIndex:900] stringByAppendingString:@"..."];
        fflog([@"NSLOG " stringByAppendingString:s]);
    }
}

static void *(*orig_dlsym)(void *, const char *) = NULL;
static __thread int g_in_dlsym_hook = 0;
static unsigned char *my_CC_MD5(const void *, CC_LONG, unsigned char *);
static unsigned char *my_CC_SHA1(const void *, CC_LONG, unsigned char *);
static unsigned char *my_CC_SHA256(const void *, CC_LONG, unsigned char *);
static int (*orig_fstatat)(int, const char *, void *, int) = NULL;
static int my_fstatat(int fd, const char *path, void *buf, int flag) {
    int si = ff_scinfo_index(path);
    if (si >= 0) { ff_scinfo_log("fstatat", si, __builtin_return_address(0)); ff_stat_fill(buf, si); return 0; }
    if (!orig_fstatat) orig_fstatat = (typeof(orig_fstatat))dlsym(RTLD_DEFAULT, "fstatat");
    return orig_fstatat ? orig_fstatat(fd, path, buf, flag) : -1;
}

static uint32_t (*g_orig_dyld_count)(void) = NULL;
static const char *(*g_orig_dyld_name)(uint32_t) = NULL;
static const struct mach_header *(*g_orig_dyld_header)(uint32_t) = NULL;
static intptr_t (*g_orig_dyld_slide)(uint32_t) = NULL;
static int ff_hidden_img_idx(void) {
    static int idx = -2;
    if (idx == -2) {
        idx = -1;
        if (!g_orig_dyld_count) g_orig_dyld_count = (uint32_t (*)(void))dlsym(RTLD_DEFAULT, "_dyld_image_count");
        if (!g_orig_dyld_name) g_orig_dyld_name = (const char *(*)(uint32_t))dlsym(RTLD_DEFAULT, "_dyld_get_image_name");
        if (g_orig_dyld_count && g_orig_dyld_name) {
            uint32_t n = g_orig_dyld_count();
            for (uint32_t i = 0; i < n; i++) {
                const char *nm = g_orig_dyld_name(i);
                if (nm && (strstr(nm, "freefire_head") || strstr(nm, "freefire_head.dylib"))) { idx = (int)i; break; }
            }
            fflog([NSString stringWithFormat:@"DYLDHIDE idx=%d n=%u", idx, n]);
        }
    }
    return idx;
}
static uint32_t my_dyld_image_count(void) {
    if (!g_orig_dyld_count) g_orig_dyld_count = (uint32_t (*)(void))dlsym(RTLD_DEFAULT, "_dyld_image_count");
    uint32_t n = g_orig_dyld_count ? g_orig_dyld_count() : 0;
    int h = ff_hidden_img_idx();
    if (h >= 0 && (uint32_t)h < n) return n - 1;
    return n;
}
static uint32_t ff_dyld_map(uint32_t i) {
    int h = ff_hidden_img_idx();
    if (h >= 0 && i >= (uint32_t)h) return i + 1;
    return i;
}
static const char *my_dyld_get_image_name(uint32_t i) {
    if (!g_orig_dyld_name) g_orig_dyld_name = (const char *(*)(uint32_t))dlsym(RTLD_DEFAULT, "_dyld_get_image_name");
    return g_orig_dyld_name ? g_orig_dyld_name(ff_dyld_map(i)) : NULL;
}
static const struct mach_header *my_dyld_get_image_header(uint32_t i) {
    if (!g_orig_dyld_header) g_orig_dyld_header = (const struct mach_header *(*)(uint32_t))dlsym(RTLD_DEFAULT, "_dyld_get_image_header");
    return g_orig_dyld_header ? g_orig_dyld_header(ff_dyld_map(i)) : NULL;
}
static intptr_t my_dyld_get_image_vmaddr_slide(uint32_t i) {
    if (!g_orig_dyld_slide) g_orig_dyld_slide = (intptr_t (*)(uint32_t))dlsym(RTLD_DEFAULT, "_dyld_get_image_vmaddr_slide");
    return g_orig_dyld_slide ? g_orig_dyld_slide(ff_dyld_map(i)) : 0;
}

static void *my_dlsym(void *handle, const char *sym) {
    if (g_in_dlsym_hook) return orig_dlsym ? orig_dlsym(handle, sym) : NULL;
    g_in_dlsym_hook = 1;
    void *ra = __builtin_return_address(0); uintptr_t off = 0;
    BOOL fromUnity = ff_caller_unity(ra, &off);
    if (fromUnity && sym) {
        static int cnt = 0;
        if (cnt < 3000) { cnt++; fflog([NSString stringWithFormat:@"DLSYM %s from UnityFramework+0x%lx", sym, (unsigned long)off]); }
    }
    void *r = orig_dlsym ? orig_dlsym(handle, sym) : NULL;
    if (fromUnity && r && sym) {
        void *ovr = NULL;
        if (!strcmp(sym, "stat")) ovr = (void *)my_stat;
        else if (!strcmp(sym, "access")) ovr = (void *)my_access;
        else if (!strcmp(sym, "fopen")) ovr = (void *)my_fopen;
        else if (!strcmp(sym, "open")) ovr = (void *)my_open;
        else if (!strcmp(sym, "lstat")) ovr = (void *)my_lstat;
        else if (!strcmp(sym, "fstatat")) ovr = (void *)my_fstatat;
        else if (!strcmp(sym, "CC_MD5")) ovr = (void *)my_CC_MD5;
        else if (!strcmp(sym, "CC_SHA1")) ovr = (void *)my_CC_SHA1;
        else if (!strcmp(sym, "CC_SHA256")) ovr = (void *)my_CC_SHA256;
        else if (!strcmp(sym, "_dyld_image_count")) ovr = (void *)my_dyld_image_count;
        else if (!strcmp(sym, "_dyld_get_image_name")) ovr = (void *)my_dyld_get_image_name;
        else if (!strcmp(sym, "_dyld_get_image_header")) ovr = (void *)my_dyld_get_image_header;
        else if (!strcmp(sym, "_dyld_get_image_vmaddr_slide")) ovr = (void *)my_dyld_get_image_vmaddr_slide;
        if (ovr) { static int oc = 0; if (oc++ < 60) fflog([NSString stringWithFormat:@"DLSYMOVR %s from UnityFramework+0x%lx -> %p", sym, (unsigned long)off, ovr]); r = ovr; }
    }
    g_in_dlsym_hook = 0;
    return r;
}

static void ff_hash_file(const char *path, char *md5out, char *sha1out) {
    md5out[0] = 0; sha1out[0] = 0;
    FILE *(*pf)(const char *, const char *) = orig_fopen ? orig_fopen : fopen;
    FILE *f = pf(path, "rb");
    if (!f) { snprintf(md5out, 16, "ERR"); snprintf(sha1out, 16, "ERR"); return; }
    CC_MD5_CTX mctx; CC_SHA1_CTX sctx;
    CC_MD5_Init(&mctx); CC_SHA1_Init(&sctx);
    uint8_t *buf = (uint8_t *)malloc(1 << 20);
    size_t n; unsigned long long total = 0;
    while (buf && (n = fread(buf, 1, 1 << 20, f)) > 0) {
        CC_MD5_Update(&mctx, buf, (CC_LONG)n);
        CC_SHA1_Update(&sctx, buf, (CC_LONG)n);
        total += n;
    }
    if (buf) free(buf);
    fclose(f);
    unsigned char md[16], sh[20];
    CC_MD5_Final(md, &mctx); CC_SHA1_Final(sh, &sctx);
    for (int i = 0; i < 16; i++) snprintf(md5out + i * 2, 3, "%02x", md[i]);
    for (int i = 0; i < 20; i++) snprintf(sha1out + i * 2, 3, "%02x", sh[i]);
}

static void ff_diag_bundle_hashes(const char *in72) {
    @autoreleasepool {
        NSString *bundle = [[NSBundle mainBundle] bundlePath];
        NSArray *rels = @[@"Info.plist", @"_CodeSignature/CodeResources",
                          @"Frameworks/UnityFramework.framework/UnityFramework",
                          @"Frameworks/UnityFramework.framework/_CodeSignature/CodeResources",
                          @"Frameworks/UnityFramework.framework/Info.plist",
                          @"embedded.mobileprovision", @"FreeFire",
                          @"SC_Info/FreeFire.sinf", @"SC_Info/FreeFire.supf", @"SC_Info/FreeFire.supp",
                          @"SC_Info/freefireth.supp", @"SC_Info/freefiremax.supp", @"SC_Info/Manifest.plist"];
        for (NSString *rel in rels) {
            NSString *full = [bundle stringByAppendingPathComponent:rel];
            char md[64], sh[64];
            ff_hash_file(full.UTF8String, md, sh);
            fflog([NSString stringWithFormat:@"HASHFILE %@ md5=%s sha1=%s", rel, md, sh]);
            if (in72) {
                if (!strncmp(md, in72, 32)) fflog([NSString stringWithFormat:@"HASHMATCH %@ md5-part", rel]);
                if (!strncmp(sh, in72 + 32, 40)) fflog([NSString stringWithFormat:@"HASHMATCH %@ sha1-part", rel]);
            }
        }
        void *(*pdlsym)(void *, const char *) = orig_dlsym ? orig_dlsym : dlsym;
        int (*pcsops)(pid_t, unsigned int, void *, size_t *) = (int (*)(pid_t, unsigned int, void *, size_t *))pdlsym(RTLD_DEFAULT, "csops");
        if (pcsops) {
            uint8_t cdh[64]; size_t sz = sizeof(cdh); memset(cdh, 0, sizeof(cdh));
            int rr = pcsops(getpid(), 5, cdh, &sz);
            fflog([NSString stringWithFormat:@"CSOPS cdhash rc=%d size=%zu hex=%@", rr, sz, ff_hexstr(cdh, sz < 64 ? sz : 64)]);
        } else {
            fflog(@"CSOPS not found");
        }
    }
}

static const char *ff_img_of(const void *ptr, uintptr_t *offOut);
static unsigned char *(*orig_CC_MD5)(const void *, CC_LONG, unsigned char *) = NULL;
static unsigned char *my_CC_MD5(const void *data, CC_LONG len, unsigned char *md) {
    void *ra = __builtin_return_address(0); uintptr_t off = 0;
    if (!orig_CC_MD5) orig_CC_MD5 = (typeof(orig_CC_MD5))dlsym(RTLD_DEFAULT, "CC_MD5");
    static const char *official = "com.dts.freefireth_98573T3W6L";
    const char *showIn = NULL; char showBuf[192];
    if (data && len > 0 && len < 160) {
        memcpy(showBuf, data, len); showBuf[len] = 0; showIn = showBuf;
        if (strstr(showBuf, "_CGBX93522Q") != NULL) {
            fflog([NSString stringWithFormat:@"SPOOF MD5 '%s' -> '%s'", showBuf, official]);
            data = official; len = (CC_LONG)strlen(official); showIn = official;
        }
    }
    if (data && len > 0) {
        uintptr_t o2 = 0;
        if (ff_caller_unity(ra, &o2) && (o2 == 0x8f110f8 || o2 == 0x8f14ea4)) {
            char hx[200] = {0}; size_t nn = len < 64 ? len : 64;
            for (size_t i = 0; i < nn; i++) snprintf(hx + i * 2, 3, "%02x", ((const uint8_t *)data)[i]);
            uintptr_t imgoff = 0; const char *img = ff_img_of(data, &imgoff);
            fflog([NSString stringWithFormat:@"CCMD5IN off=0x%lx len=%u ptr=%p img=%s+0x%lx hex=%s", (unsigned long)o2, (unsigned)len, data, img, (unsigned long)imgoff, hx]);
        }
    }
    unsigned char *r = orig_CC_MD5 ? orig_CC_MD5(data, len, md) : NULL;
    static int cnt = 0;
    if (!g_uf_base && ra) { Dl_info udi; if (dladdr(ra, &udi) && udi.dli_fbase && udi.dli_fname && strstr(udi.dli_fname, "UnityFramework")) g_uf_base = (uintptr_t)udi.dli_fbase; }
    if (cnt < 1000 && ff_caller_unity(ra, &off)) {
        cnt++;
        char hex[65] = {0};
        if (md) for (int i = 0; i < 16; i++) snprintf(hex + i*2, 3, "%02x", md[i]);
        NSString *inp = @"?";
        if (showIn) {
            BOOL pr = YES; for (size_t i = 0; showIn[i]; i++) if ((unsigned char)showIn[i] < 32 || (unsigned char)showIn[i] > 126) { pr = NO; break; }
            if (strlen(showIn) <= 96 && pr) inp = [NSString stringWithFormat:@"'%s'", showIn];
            else if (len <= 200) inp = ff_hexstr((const uint8_t *)data, len);
            else inp = [NSString stringWithFormat:@"<len=%u>", (unsigned)len];
        }
        ff_probe_log(@"CC_MD5", ra, [NSString stringWithFormat:@"in=%@ out=%s", inp, hex]);
        if (off == 0x91b3284 || off == 0x91b422c) { ff_scan_h_fast(off == 0x91b3284 ? "HMD5_TEAM" : "HMD5_PATH", g_json_hint, (uintptr_t)ra); }
        if (off == 0x91b3284) { ff_kick_hunt("HMD5", 30); }
        if ((off == 0x91b3284 || off == 0x91b422c) && cnt < 15) {
            ff_log_stack([NSString stringWithFormat:@"CC_MD5 off=0x%lx", (unsigned long)off]);
        }
        if (off == 0x9348d18) {
            static int c72 = 0;
            if (c72 < 4) {
                c72++;
                ff_diag_bundle_hashes(showIn && len == 72 ? showIn : NULL);
                ff_log_stack([NSString stringWithFormat:@"CC_MD5 72hex#%d", c72]);
                if (data) {
                    uintptr_t a = (uintptr_t)data;
                    uintptr_t pg = a & ~(uintptr_t)0xFFF;
                    size_t loff = (size_t)(a - pg);
                    size_t wstart = loff > 80 ? loff - 80 : 0;
                    size_t wend = loff + (size_t)len + 80;
                    if (wend > 4096) wend = 4096;
                    if (wend > loff + (size_t)len) {
                        const uint8_t *w = (const uint8_t *)(pg + wstart);
                        size_t wl = wend - wstart, pos2 = 0;
                        while (pos2 < wl) {
                            size_t ch = wl - pos2 > 180 ? 180 : wl - pos2;
                            fflog([NSString stringWithFormat:@"MD5WIN loff=%zu [%zu+%zu/%zu] %@", loff, pos2, ch, wl, ff_hexstr(w + pos2, ch)]);
                            pos2 += ch;
                        }
                    }
                }
            }
        }
    }
    return r;
}

static unsigned char *(*orig_CC_SHA1)(const void *, CC_LONG, unsigned char *) = NULL;
static unsigned char *my_CC_SHA1(const void *data, CC_LONG len, unsigned char *md) {
    void *ra = __builtin_return_address(0); uintptr_t off = 0;
    if (!orig_CC_SHA1) orig_CC_SHA1 = (typeof(orig_CC_SHA1))dlsym(RTLD_DEFAULT, "CC_SHA1");
    unsigned char *r = orig_CC_SHA1 ? orig_CC_SHA1(data, len, md) : NULL;
    static int cnt = 0;
    if (cnt < 100 && ff_caller_unity(ra, &off)) {
        cnt++;
        char hex[65] = {0};
        if (md) for (int i = 0; i < 20; i++) snprintf(hex + i*2, 3, "%02x", md[i]);
        ff_probe_log(@"CC_SHA1", ra, [NSString stringWithFormat:@"len=%u out=%s", (unsigned)len, hex]);
    }
    return r;
}

static unsigned char *(*orig_CC_SHA256)(const void *, CC_LONG, unsigned char *) = NULL;
static unsigned char *my_CC_SHA256(const void *data, CC_LONG len, unsigned char *md) {
    void *ra = __builtin_return_address(0); uintptr_t off = 0;
    if (!orig_CC_SHA256) orig_CC_SHA256 = (typeof(orig_CC_SHA256))dlsym(RTLD_DEFAULT, "CC_SHA256");
    unsigned char *r = orig_CC_SHA256 ? orig_CC_SHA256(data, len, md) : NULL;
    static int cnt = 0;
    if (cnt < 100 && ff_caller_unity(ra, &off)) {
        cnt++;
        char hex[65] = {0};
        if (md) for (int i = 0; i < 32; i++) snprintf(hex + i*2, 3, "%02x", md[i]);
        NSString *inp = @"?";
        if (data) {
            if (len <= 96) {
                const uint8_t *b = (const uint8_t *)data; BOOL pr = YES;
                for (CC_LONG i = 0; i < len; i++) if (b[i] < 32 || b[i] > 126) { pr = NO; break; }
                if (pr) inp = [NSString stringWithFormat:@"'%.*s'", (int)len, (const char *)data];
                else inp = ff_hexstr(b, len);
            } else inp = [NSString stringWithFormat:@"<len=%u>", (unsigned)len];
        }
        ff_probe_log(@"CC_SHA256", ra, [NSString stringWithFormat:@"in=%@ out=%s", inp, hex]);
    }
    return r;
}

static OSStatus (*orig_SSLWrite)(SSLContextRef, const void *, size_t, size_t *) = NULL;
static OSStatus (*orig_SSLRead)(SSLContextRef, void *, size_t, size_t *) = NULL;
static void ff_ssl_dump(NSString *tag, int id, const uint8_t *b, size_t len) {
    size_t show = len < 1800 ? len : 1800;
    size_t pos = 0;
    while (pos < show) {
        size_t ch = show - pos > 200 ? 200 : show - pos;
        int printable = 0;
        for (size_t i = 0; i < ch; i++) { uint8_t x = b[pos + i]; if ((x >= 32 && x < 127) || x == 9 || x == 10 || x == 13) printable++; }
        NSString *part;
        if (printable * 10 >= (int)ch * 8) {
            char *tmp = (char *)malloc(ch + 1);
            for (size_t i = 0; i < ch; i++) { uint8_t x = b[pos + i]; tmp[i] = ((x >= 32 && x < 127)) ? (char)x : '.'; }
            tmp[ch] = 0; part = [NSString stringWithFormat:@"'%s'", tmp]; free(tmp);
        } else part = ff_hexstr(b + pos, ch);
        fflog([NSString stringWithFormat:@"%@ #%d [%zu+%zu/%zu] %@", tag, id, pos, ch, len, part]);
        pos += ch;
    }
}
static OSStatus my_SSLWrite(SSLContextRef ctx, const void *data, size_t dataLength, size_t *processed) {
    static int c = 0;
    if (data && dataLength > 0 && c < 120) {
        c++;
        @autoreleasepool { fflog([NSString stringWithFormat:@"SSLW #%d len=%zu", c, dataLength]); ff_ssl_dump(@"SSLWDATA", c, (const uint8_t *)data, dataLength); }
    }
    if (!orig_SSLWrite) orig_SSLWrite = (typeof(orig_SSLWrite))dlsym(RTLD_DEFAULT, "SSLWrite");
    return orig_SSLWrite ? orig_SSLWrite(ctx, data, dataLength, processed) : -1;
}
static OSStatus my_SSLRead(SSLContextRef ctx, void *data, size_t dataLength, size_t *processed) {
    if (!orig_SSLRead) orig_SSLRead = (typeof(orig_SSLRead))dlsym(RTLD_DEFAULT, "SSLRead");
    OSStatus rr = orig_SSLRead ? orig_SSLRead(ctx, data, dataLength, processed) : -1;
    static int c = 0;
    if (processed && *processed > 0 && data && c < 120) {
        c++;
        @autoreleasepool { fflog([NSString stringWithFormat:@"SSLR #%d rc=%d len=%zu", c, (int)rr, *processed]); ff_ssl_dump(@"SSLRDATA", c, (const uint8_t *)data, *processed); }
    }
    return rr;
}

static void ff_swizzle(Class cls, SEL orig, SEL repl, BOOL classMethod) {
    if (!cls) return;
    Class target = classMethod ? object_getClass(cls) : cls;
    Method m1 = class_getInstanceMethod(target, orig);
    Method m2 = class_getInstanceMethod(target, repl);
    if (m1 && m2) method_exchangeImplementations(m1, m2);
}

static void *(*orig_memcpy)(void *, const void *, size_t) = NULL;
static void *(*orig_memmove)(void *, const void *, size_t) = NULL;
static size_t (*orig_strlen)(const char *) = NULL;
static __thread int g_mem_busy = 0;
static void ff_mem_probe(const void *src, size_t n, const void *dst, const char *who) {
    if (g_mem_busy || !src) return;
    if (n < 128 || n > 40000) return;
    static int hits = 0;
    if (hits >= 48) return;
    g_mem_busy = 1;
    const uint8_t *s = (const uint8_t *)src;
    if (memmem(s, n, "\"thSigMatch\"", 12) || memmem(s, n, "\"nRoot\"", 7) || memmem(s, n, "hideReport", 10) || memmem(s, n, "\"jb\"", 4) || memmem(s, n, "\"defense\"", 9)) {
        hits++;
        if (memmem(s, n, "\"fg_ver\":", 9)) { g_json_hint = (uintptr_t)dst; ff_log_stack([NSString stringWithFormat:@"MEMHITSTACK %s n=%zu", who, n]); }
        fflog([NSString stringWithFormat:@"MEMHIT %s n=%zu dst=%p src=%p hits=%d", who, n, dst, src, hits]);
        ff_dump_bytes(@"MEMHITHEX", s, (int32_t)(n > 1800 ? 1800 : n));
    }
    g_mem_busy = 0;
}
static void ff_json_tamper(void *dst, size_t n) {
    static __thread int tb = 0;
    if (tb || n < 64 || n > 1024) return;
    tb = 1;
    char *d = (char *)dst;
    char *J = NULL;
    size_t lim = n - 10; if (lim > 48) lim = 48;
    for (size_t i = 0; i <= lim; i++) {
        if (!memcmp(d + i, "{\"fg_ver\":", 10)) { J = d + i; break; }
    }
    if (J) {
        char *endbuf = d + n;
        char *last = NULL;
        for (char *q = J; q < endbuf; q++) if (*q == '}') last = q;
        if (last) {
            size_t jsonLen = (size_t)(last - J + 1);
            if ((size_t)(endbuf - (last + 1)) <= 8 && jsonLen <= 512) {
                char *bd = (char *)memmem(J, jsonLen, "\"bd\":\"", 6);
                if (bd) {
                    char *vs = bd + 6;
                    char *ve = (char *)memchr(vs, '"', (size_t)(J + jsonLen - vs));
                    if (ve) {
                        size_t curLen = (size_t)(ve - vs);
                        const char *nv = "com.dts.freefireth"; size_t nvl = 17;
                        if (curLen >= nvl) {
                            char tmp[600];
                            size_t prefixLen = (size_t)(vs - J);
                            size_t restStart = (size_t)(ve - J);
                            size_t rest = jsonLen - restStart;
                            if (prefixLen + nvl + rest <= jsonLen) {
                                size_t pos = 0;
                                memcpy(tmp, J, prefixLen); pos += prefixLen;
                                memcpy(tmp + pos, nv, nvl); pos += nvl;
                                memcpy(tmp + pos, J + restStart, rest); pos += rest;
                                while (pos < jsonLen) tmp[pos++] = ' ';
                                memcpy(J, tmp, jsonLen);
                                fflog([NSString stringWithFormat:@"MEMTAMPER2 n=%zu joff=%zu jsonLen=%zu bdlen=%zu", n, (size_t)(J - d), jsonLen, curLen]);
                            }
                        }
                    }
                }
            }
        }
    }
    tb = 0;
}
static void ff_big_cpy_probe(void *dst, const void *src, size_t n, void *ra, const char *who) {
    if (!src || n < 24 || n > 80000 || g_mem_busy) return;
    Dl_info di; const char *img = "?"; uintptr_t off = 0;
    if (ra && dladdr(ra, &di) && di.dli_fname) {
        const char *sl = strrchr(di.dli_fname, '/'); img = sl ? sl + 1 : di.dli_fname;
        off = (uintptr_t)ra - (uintptr_t)di.dli_fbase;
    }
    int is_fg = (strstr(img, "UnityFramework") && off >= 0x8e00000 && off < 0x9a00000);
    if (!is_fg) return;
    static int cnt = 0, scnt = 0;
    const uint8_t *s = (const uint8_t *)src;
    int small_hit = 0;
    if (n < 300) {
        if (scnt < 300 && (memmem(s, n, "fg_ver", 6) || memmem(s, n, "\"bd\"", 4) || memmem(s, n, "packName", 8) || memmem(s, n, "isRo", 4) || memmem(s, n, "thSig", 5) || memmem(s, n, "defense", 7) || s[0] == '{')) small_hit = 1;
    } else if (cnt < 400) {
        small_hit = 2;
    }
    if (!small_hit) return;
    g_mem_busy = 1;
    if (small_hit == 1) scnt++; else cnt++;
    size_t show = n < 96 ? n : 96;
    char hexbuf[200];
    for (size_t i = 0; i < show; i++) snprintf(hexbuf + i*2, 3, "%02x", s[i]);
    fflog([NSString stringWithFormat:@"FGCPY kind=%d #%d %s n=%zu ra=%s+0x%lx dst=%p src=%p hex=%s", small_hit, small_hit == 1 ? scnt : cnt, who, n, img, (unsigned long)off, dst, src, hexbuf]);
    g_mem_busy = 0;
}
static void *my_memcpy(void *dst, const void *src, size_t n) {
    if (!orig_memcpy) orig_memcpy = (typeof(orig_memcpy))dlsym(RTLD_DEFAULT, "memcpy");
    void *r = orig_memcpy ? orig_memcpy(dst, src, n) : NULL;
    ff_big_cpy_probe(dst, src, n, __builtin_return_address(0), "memcpy");
    if (r && dst && n >= 64 && n <= 1024) ff_json_tamper(dst, n);
    if (r && src && n >= 48 && n <= 2600) {
        static __thread int jb = 0;
        if (!jb) {
            jb = 1;
            const uint8_t *s2 = (const uint8_t *)src;
            if (s2[0] == '{') {
                static int jc = 0;
                if (jc < 160) {
                    jc++;
                    fflog([NSString stringWithFormat:@"JSONCP #%d n=%zu", jc, n]);
                    ff_dump_bytes([NSString stringWithFormat:@"JSONCPHEX #%d", jc], s2, (int32_t)(n > 640 ? 640 : n));
                }
            }
            jb = 0;
        }
    }
    if (src && n >= 128 && n <= 40000) ff_mem_probe(src, n, dst, "memcpy");
    return r;
}
static void *my_memmove(void *dst, const void *src, size_t n) {
    if (!orig_memmove) orig_memmove = (typeof(orig_memmove))dlsym(RTLD_DEFAULT, "memmove");
    void *r = orig_memmove ? orig_memmove(dst, src, n) : NULL;
    ff_big_cpy_probe(dst, src, n, __builtin_return_address(0), "memmove");
    if (r && dst && n >= 64 && n <= 1024) ff_json_tamper(dst, n);
    if (src && n >= 128 && n <= 40000) ff_mem_probe(src, n, dst, "memmove");
    return r;
}
static size_t my_strlen(const char *s) {
    if (!orig_strlen) orig_strlen = (typeof(orig_strlen))dlsym(RTLD_DEFAULT, "strlen");
    size_t l = orig_strlen ? orig_strlen(s) : 0;
    if (s && l >= 128 && l <= 40000 && !g_mem_busy) ff_mem_probe(s, l, NULL, "strlen");
    return l;
}

static const char *ff_img_of(const void *ptr, uintptr_t *offOut) {
    Dl_info di;
    if (ptr && dladdr(ptr, &di) && di.dli_fname && di.dli_fbase) {
        if (offOut) *offOut = (uintptr_t)ptr - (uintptr_t)di.dli_fbase;
        const char *sl = strrchr(di.dli_fname, '/');
        return sl ? sl + 1 : di.dli_fname;
    }
    return "heap";
}
static __thread int g_probe_busy = 0;
static void ff_str_probe(const char *who, const char *buf, size_t len) {
    if (g_probe_busy || !buf || len < 12 || len > 8192) return;
    static int hits = 0;
    if (hits >= 80) return;
    g_probe_busy = 1;
    if (memmem(buf, len, "thSigMatch", 10) || memmem(buf, len, "nRoot", 5) || memmem(buf, len, "defense", 7) || memmem(buf, len, "nResign", 7) || memmem(buf, len, "nRepack", 7) || memmem(buf, len, "fg_ver", 6) || memmem(buf, len, "hideReport", 10) || memmem(buf, len, "ut_flag", 7) || memmem(buf, len, "ggp_url", 7)) {
        hits++;
        fflog([NSString stringWithFormat:@"STRHIT %s #%d len=%zu: %.*s", who, hits, len, 380, buf]);
    }
    g_probe_busy = 0;
}
static int (*orig_vsnprintf)(char *, size_t, const char *, va_list) = NULL;
static int my_snprintf(char *str, size_t size, const char *fmt, ...) {
    if (!orig_vsnprintf) orig_vsnprintf = (int (*)(char *, size_t, const char *, va_list))dlsym(RTLD_DEFAULT, "vsnprintf");
    va_list ap; va_start(ap, fmt);
    int r = orig_vsnprintf ? orig_vsnprintf(str, size, fmt, ap) : -1;
    va_end(ap);
    if (r > 0 && str && size > 0) { size_t l = (size_t)r; if (l >= size) l = size - 1; ff_str_probe("snprintf", str, l); }
    return r;
}
static int my_vsnprintf(char *str, size_t size, const char *fmt, va_list ap) {
    if (!orig_vsnprintf) orig_vsnprintf = (int (*)(char *, size_t, const char *, va_list))dlsym(RTLD_DEFAULT, "vsnprintf");
    int r = orig_vsnprintf ? orig_vsnprintf(str, size, fmt, ap) : -1;
    if (r > 0 && str && size > 0) { size_t l = (size_t)r; if (l >= size) l = size - 1; ff_str_probe("vsnprintf", str, l); }
    return r;
}
static char *(*orig_strcat)(char *, const char *) = NULL;
static char *my_strcat(char *dst, const char *src) {
    if (!orig_strcat) orig_strcat = (char *(*)(char *, const char *))dlsym(RTLD_DEFAULT, "strcat");
    char *r = orig_strcat ? orig_strcat(dst, src) : NULL;
    if (r) ff_str_probe("strcat", r, strlen(r));
    return r;
}
static char *(*orig_strcpy)(char *, const char *) = NULL;
static char *my_strcpy(char *dst, const char *src) {
    if (!orig_strcpy) orig_strcpy = (char *(*)(char *, const char *))dlsym(RTLD_DEFAULT, "strcpy");
    char *r = orig_strcpy ? orig_strcpy(dst, src) : NULL;
    if (r) ff_str_probe("strcpy", r, strlen(r));
    return r;
}
static size_t (*orig_strlcpy)(char *, const char *, size_t) = NULL;
static size_t my_strlcpy(char *dst, const char *src, size_t size) {
    if (!orig_strlcpy) orig_strlcpy = (size_t (*)(char *, const char *, size_t))dlsym(RTLD_DEFAULT, "strlcpy");
    size_t r = orig_strlcpy ? orig_strlcpy(dst, src, size) : 0;
    if (dst && size > 0) ff_str_probe("strlcpy", dst, r < size ? r : size - 1);
    return r;
}

static int g_hscan_calls = 0;
static const char *g_h_needles[] = {
    "4a28a73ecc14cb1b41d57e236f8cea677882eeb9f5b542e28c2e0145d2fa6ebf",
    "995888eff9f0e0cc008bdcb974987c5a0d55dc4cff526fb083888b0d0dd087b7",
    "b0858c22c0e8187d67e5e2988ba9fdc0d45ca815a4c31bd432d873b0c0c8a08a",
    "511c41d715f7dff139b8ea5148a432deb450008979652c28536392be0579cf84",
    "d570bfbb3d3e28dcd37986a9988a4a681a0f3600e54746dcaff47fc3ad4795e5",
    NULL
};
static const char *g_h_official = "00770007d45fe15664db57df30274f5c49daaa04f276be030f20686e673c833b";
static void ff_scan_h_region(uintptr_t start, size_t len, const char *why, int do_patch) {
    if (!start || len < 64) return;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) return;
    vm_size_t out = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)start, (vm_size_t)len, (vm_address_t)buf, &out);
    if (kr == KERN_SUCCESS && out >= 64) {
        for (int k = 0; g_h_needles[k]; k++) {
            size_t nl = 64;
            uint8_t *p = buf, *end = buf + out;
            while (p + nl <= end) {
                uint8_t *q = (uint8_t *)memmem(p, (size_t)(end - p), g_h_needles[k], nl);
                if (!q) break;
                size_t off = (size_t)(q - buf);
                uintptr_t ga = start + off;
                char ctx[181]; size_t cs = 0;
                size_t clo = off > 70 ? off - 70 : 0;
                size_t chi = (off + 64 + 70 < (size_t)out) ? off + 64 + 70 : (size_t)out;
                for (size_t i = clo; i < chi && cs < 180; i++) { uint8_t c = buf[i]; ctx[cs++] = (c >= 32 && c < 127) ? (char)c : '.'; }
                ctx[cs] = 0;
                fflog([NSString stringWithFormat:@"HSCAN HIT %s needle#%d at 0x%lx ctx=%s", why, k, (unsigned long)ga, ctx]);
                if (do_patch) {
                    memcpy((void *)ga, g_h_official, 64);
                    fflog([NSString stringWithFormat:@"HSCAN PATCHED %s at 0x%lx", why, (unsigned long)ga]);
                }
                p = q + nl;
            }
        }
    }
    free(buf);
}
static void ff_scan_h_fast(const char *why, uintptr_t hint, uintptr_t unity_ra) {
    if (g_hscan_calls >= 14) return;
    g_hscan_calls++;
    if (hint) {
        uintptr_t base = hint & ~(uintptr_t)0xFFFFF;
        ff_scan_h_region(base > 0x100000 ? base - 0x100000 : base, 4u * 1024u * 1024u, why, 1);
    }
    if (unity_ra) {
        Dl_info di;
        if (dladdr((void *)unity_ra, &di) && di.dli_fbase) {
            uintptr_t ub = (uintptr_t)di.dli_fbase;
            ff_scan_h_region(ub + 0xb4e4000u, 0x924000u, why, 1);
        }
    }
}
static void ff_dump_json_hint(const char *why) {
    if (!g_json_hint) return;
    uintptr_t base = g_json_hint & ~(uintptr_t)0xFFFFF;
    size_t len = 4u * 1024u * 1024u;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) return;
    vm_size_t out = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)base, (vm_size_t)len, (vm_address_t)buf, &out);
    if (kr == KERN_SUCCESS && out > 32) {
        uint8_t *p = buf, *end = buf + out;
        int n = 0;
        while (p + 10 <= end && n < 4) {
            uint8_t *q = (uint8_t *)memmem(p, (size_t)(end - p), "{\"fg_ver\":", 10);
            if (!q) break;
            size_t off = (size_t)(q - buf);
            size_t show = (size_t)(end - q) < 520 ? (size_t)(end - q) : 520;
            fflog([NSString stringWithFormat:@"HJSON %s #%d at 0x%lx", why, n, (unsigned long)(base + off)]);
            ff_dump_bytes([NSString stringWithFormat:@"HJSONHEX %s #%d", why, n], q, (int32_t)show);
            n++;
            p = q + 10;
        }
    }
    free(buf);
}

static const uint8_t g_h_raw[][32] = {
    {0x4a,0x28,0xa7,0x3e,0xcc,0x14,0xcb,0x1b,0x41,0xd5,0x7e,0x23,0x6f,0x8c,0xea,0x67,0x78,0x82,0xee,0xb9,0xf5,0xb5,0x42,0xe2,0x8c,0x2e,0x01,0x45,0xd2,0xfa,0x6e,0xbf},
    {0x99,0x58,0x88,0xef,0xf9,0xf0,0xe0,0xcc,0x00,0x8b,0xdc,0xb9,0x74,0x98,0x7c,0x5a,0x0d,0x55,0xdc,0x4c,0xff,0x52,0x6f,0xb0,0x83,0x88,0x8b,0x0d,0x0d,0xd0,0x87,0xb7},
    {0xb0,0x85,0x8c,0x22,0xc0,0xe8,0x18,0x7d,0x67,0xe5,0xe2,0x98,0x8b,0xa9,0xfd,0xc0,0xd4,0x5c,0xa8,0x15,0xa4,0xc3,0x1b,0xd4,0x32,0xd8,0x73,0xb0,0xc0,0xc8,0xa0,0x8a},
    {0x51,0x1c,0x41,0xd7,0x15,0xf7,0xdf,0xf1,0x39,0xb8,0xea,0x51,0x48,0xa4,0x32,0xde,0xb4,0x50,0x00,0x89,0x79,0x65,0x2c,0x28,0x53,0x63,0x92,0xbe,0x05,0x79,0xcf,0x84},
    {0xd5,0x70,0xbf,0xbb,0x3d,0x3e,0x28,0xdc,0xd3,0x79,0x86,0xa9,0x98,0x8a,0x4a,0x68,0x1a,0x0f,0x36,0x00,0xe5,0x47,0x46,0xdc,0xaf,0xf4,0x7f,0xc3,0xad,0x47,0x95,0xe5},
};
static const uint8_t g_h_official_raw[32] = {0x00,0x77,0x00,0x07,0xd4,0x5f,0xe1,0x56,0x64,0xdb,0x57,0xdf,0x30,0x27,0x4f,0x5c,0x49,0xda,0xaa,0x04,0xf2,0x76,0xbe,0x03,0x0f,0x20,0x68,0x6e,0x67,0x3c,0x83,0x3b};
static int g_hunt_hits = 0;
static void ff_hunt_json(const char *why, int passes) {
    if (!g_json_hint) return;
    uintptr_t base = g_json_hint & ~(uintptr_t)0xFFFFFF;
    size_t len = 16u * 1024u * 1024u;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) return;
    for (int pass = 0; pass < passes; pass++) {
        vm_size_t out = 0;
        kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)base, (vm_size_t)len, (vm_address_t)buf, &out);
        if (kr == KERN_SUCCESS && out > 32) {
            uint8_t *p = buf, *end = buf + out;
            static const char *hneed[] = {"\"fg_ver\":", "\"nRoot\":", "\"thSigMatch\":", "\"nRepack\":", "\"nResign\":", "\"nModify\":", "\"defense\":", NULL};
            for (int hi = 0; hneed[hi]; hi++) {
                size_t nl = strlen(hneed[hi]);
                p = buf;
                while (p + nl <= end) {
                    uint8_t *q = (uint8_t *)memmem(p, (size_t)(end - p), hneed[hi], nl);
                    if (!q) break;
                    size_t off = (size_t)(q - buf);
                    uintptr_t ga = base + off;
                    if (g_hunt_hits < 30) {
                        g_hunt_hits++;
                        size_t show = (size_t)(end - q) < 620 ? (size_t)(end - q) : 620;
                        fflog([NSString stringWithFormat:@"HUNT %s pass=%d key=%s at 0x%lx", why, pass, hneed[hi], (unsigned long)ga]);
                        ff_dump_bytes([NSString stringWithFormat:@"HUNTHEX %s", why], q, (int32_t)show);
                    }
                    p = q + nl;
                }
            }
            for (int k = 0; k < 5; k++) {
                uint8_t *p2 = buf;
                while (p2 + 32 <= end) {
                    uint8_t *q = (uint8_t *)memmem(p2, (size_t)(end - p2), g_h_raw[k], 32);
                    if (!q) break;
                    size_t off = (size_t)(q - buf);
                    uintptr_t ga = base + off;
                    fflog([NSString stringWithFormat:@"HUNT RAW %s pass=%d needle#%d at 0x%lx", why, pass, k, (unsigned long)ga]);
                    memcpy((void *)ga, g_h_official_raw, 32);
                    fflog([NSString stringWithFormat:@"HUNT RAWPATCHED %s at 0x%lx", why, (unsigned long)ga]);
                    p2 = q + 32;
                }
            }
        }
        if (pass + 1 < passes) usleep(5000);
    }
    free(buf);
}
static void *ff_hunt_thread(void *arg) {
    long passes = (long)arg;
    @autoreleasepool { ff_hunt_json("HMD5", (int)passes); }
    return NULL;
}
static void ff_kick_hunt(const char *why, int passes) {
    (void)why;
    pthread_t th; if (pthread_create(&th, NULL, ff_hunt_thread, (void *)(long)passes) == 0) pthread_detach(th);
}

static int g_fullscan_busy = 0;
static int g_fullscan_count = 0;
static void ff_full_scan(const char *why) {
    if (__sync_lock_test_and_set(&g_fullscan_busy, 1)) return;
    if (g_fullscan_count >= 8) { __sync_lock_release(&g_fullscan_busy); return; }
    g_fullscan_count++;
    Dl_info sdi; uintptr_t selflo = 0, selfhi = 0;
    if (dladdr((void *)&ff_full_scan, &sdi) && sdi.dli_fbase) { selflo = (uintptr_t)sdi.dli_fbase; selfhi = selflo + 4u * 1024u * 1024u; }
    static const char *needles[] = {"\"nRoot\"","\"thSigMatch\"","\"defense\"","\"nRepack\"","\"nResign\"","\"nModify\"","\"nSimu\"","\"nAccel\"","\"nDebug\"","\"fg_ver\"","\"hideReport\"","\"dataReport\"",NULL};
    int hits[16]; memset(hits, 0, sizeof(hits));
    uint8_t *buf = (uint8_t *)malloc(1 << 20);
    if (!buf) { __sync_lock_release(&g_fullscan_busy); return; }
    struct timespec t0, t1; clock_gettime(CLOCK_MONOTONIC, &t0);
    vm_address_t addr = 0; long scanned = 0;
    while (1) {
        vm_size_t size = 0; vm_region_basic_info_data_64_t info; mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t obj = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &obj);
        if (kr != KERN_SUCCESS || size == 0) break;
        if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE) && size >= 0x1000 && size < (vm_size_t)(1200ull * 1024 * 1024)) {
            uintptr_t start = (uintptr_t)addr, end = start + size;
            if (!(selflo && start < selfhi && end > selflo)) {
                size_t pos = 0;
                while (pos < (size_t)size) {
                    size_t chunk = ((size_t)size - pos) > (1u << 20) ? (1u << 20) : ((size_t)size - pos);
                    vm_size_t outsz = 0;
                    kern_return_t rr = vm_read_overwrite(mach_task_self(), (vm_address_t)(start + pos), (vm_size_t)chunk, (vm_address_t)buf, &outsz);
                    if (rr == KERN_SUCCESS && outsz >= 8) {
                        for (int k = 0; needles[k]; k++) {
                            if (hits[k] >= 5) continue;
                            size_t nl = strlen(needles[k]);
                            uint8_t *p = buf, *e = buf + outsz;
                            while (p + nl <= e && hits[k] < 5) {
                                uint8_t *q = (uint8_t *)memmem(p, (size_t)(e - p), needles[k], nl);
                                if (!q) break;
                                size_t off = (size_t)(q - buf);
                                hits[k]++;
                                uintptr_t ga = start + pos + off;
                                char ctx[401]; size_t cs = 0;
                                size_t clo = off > 80 ? off - 80 : 0;
                                size_t chi = (off + 320 < (size_t)outsz) ? off + 320 : (size_t)outsz;
                                for (size_t i = clo; i < chi && cs < 400; i++) { uint8_t c = buf[i]; ctx[cs++] = (c >= 32 && c < 127) ? (char)c : '.'; }
                                ctx[cs] = 0;
                                fflog([NSString stringWithFormat:@"FULLSCAN %s hit %s at 0x%lx ctx=%s", why, needles[k], (unsigned long)ga, ctx]);
                                p = q + nl;
                            }
                        }
                    }
                    pos += chunk;
                }
                scanned += (long)(size >> 20);
            }
        }
        addr += size;
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (long)((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000);
    fflog([NSString stringWithFormat:@"FULLSCAN %s done scanned=%ldMB ms=%ld", why, scanned, ms]);
    free(buf);
    __sync_lock_release(&g_fullscan_busy);
}
static void *ff_fullscan_thread(void *arg) {
    const char *why = (const char *)arg;
    @autoreleasepool { ff_full_scan(why); }
    return NULL;
}
static void ff_kick_fullscan(const char *why) {
    pthread_t th; if (pthread_create(&th, NULL, ff_fullscan_thread, (void *)why) == 0) pthread_detach(th);
}

static __thread int g_nsfmt_busy = 0;
static void ff_check_nsfmt(NSString *s, const char *who) {
    if (!s || g_nsfmt_busy) return;
    NSUInteger len = s.length;
    if (len < 40 || len > 30000) return;
    const char *u = s.UTF8String;
    if (!u) return;
    if (!strstr(u, "nRoot") && !strstr(u, "thSigMatch") && !strstr(u, "fg_ver") && !strstr(u, "hideReport") && !strstr(u, "dataReport")) return;
    static const char *skip[] = {"FULLSCAN","HUNT","HSCAN","HJSON","MEMHIT","STRHIT","JSONW","BODY","REQ","PROBE","STACK","CFBUNDLE","SAFESNAP","MGHOOK","RMT","MGT","SSL","FFHB","DLSYM","CCHMAC","CCMD5","SPOOF","ORIGRESTORE","MMAP","HASHFILE","CSOPS","INFOPLIST","SANITIZE","MEMTAMPER","HMD5","NSFMT",NULL};
    for (int i = 0; skip[i]; i++) if (!strncmp(u, skip[i], strlen(skip[i]))) return;
    g_nsfmt_busy = 1;
    fflog([NSString stringWithFormat:@"NSFMT %s len=%lu %s", who, (unsigned long)len, u]);
    g_nsfmt_busy = 0;
}
@interface NSString (FFNSFmt)
+ (NSString *)ff_stringWithFormat:(NSString *)format, ...;
@end
@implementation NSString (FFNSFmt)
+ (NSString *)ff_stringWithFormat:(NSString *)format, ... {
    va_list args; va_start(args, format);
    NSString *s = [[self alloc] initWithFormat:format arguments:args];
    va_end(args);
    ff_check_nsfmt(s, "stringWithFormat");
    return s;
}
@end

static void ff_dump_arg_mem(const char *tag, uint64_t v) {
    if (v < 0x100000000ull || v > 0x7fffffffffffll) return;
    uint8_t tmp[512]; vm_size_t out = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)v, sizeof(tmp), (vm_address_t)tmp, &out);
    if (kr == KERN_SUCCESS && out > 0) {
        char asc[257]; size_t n = out < 256 ? (size_t)out : 256; size_t j = 0;
        for (size_t i = 0; i < n; i++) { uint8_t c = tmp[i]; asc[j++] = (c >= 32 && c < 127) ? (char)c : '.'; }
        asc[j] = 0;
        fflog([NSString stringWithFormat:@"%sMEM ptr=0x%llx len=%zu asc=%s", tag, (unsigned long long)v, (size_t)out, asc]);
    }
}
extern "C" uintptr_t g_orig_9556e88_addr = 0;
extern "C" uintptr_t g_orig_955af98_addr = 0;
extern "C" void ff_log_regs_block(uint64_t *qregs, uint64_t *xregs) {
    static int c1 = 0, c2 = 0;
    uint64_t x0 = xregs[0], x1 = xregs[1], x2 = xregs[2], x3 = xregs[3], x8 = xregs[8];
    (void)qregs;
    int is2 = (g_orig_955af98_addr && xregs[9] > g_orig_955af98_addr - 0x1000 && xregs[9] < g_orig_955af98_addr + 0x1000);
    (void)is2;
    if (c1 < 30) {
        c1++;
        fflog([NSString stringWithFormat:@"HREG #%d x0=0x%llx x1=0x%llx x2=0x%llx x3=0x%llx x8=0x%llx", c1, (unsigned long long)x0, (unsigned long long)x1, (unsigned long long)x2, (unsigned long long)x3, (unsigned long long)x8]);
        ff_dump_arg_mem("HREG", x0); ff_dump_arg_mem("HREG", x1); ff_dump_arg_mem("HREG", x2); ff_dump_arg_mem("HREG", x3);
    }
}
__attribute__((naked)) static void ff_hook_9556e88(void) {
    __asm__ volatile(
        "stp x0, x1, [sp, #-0x10]!\n"
        "stp x2, x3, [sp, #-0x10]!\n"
        "stp x4, x5, [sp, #-0x10]!\n"
        "stp x6, x7, [sp, #-0x10]!\n"
        "stp x8, x30, [sp, #-0x10]!\n"
        "sub sp, sp, #0x80\n"
        "stp q0, q1, [sp]\n"
        "stp q2, q3, [sp, #0x20]\n"
        "stp q4, q5, [sp, #0x40]\n"
        "stp q6, q7, [sp, #0x60]\n"
        "mov x0, sp\n"
        "add x1, sp, #0x80\n"
        "adrp x16, _ff_log_regs_block@PAGE\n"
        "add x16, x16, _ff_log_regs_block@PAGEOFF\n"
        "blr x16\n"
        "ldp q0, q1, [sp]\n"
        "ldp q2, q3, [sp, #0x20]\n"
        "ldp q4, q5, [sp, #0x40]\n"
        "ldp q6, q7, [sp, #0x60]\n"
        "add sp, sp, #0x80\n"
        "ldp x8, x30, [sp], #0x10\n"
        "ldp x6, x7, [sp], #0x10\n"
        "ldp x4, x5, [sp], #0x10\n"
        "ldp x2, x3, [sp], #0x10\n"
        "ldp x0, x1, [sp], #0x10\n"
        "adrp x16, _g_orig_9556e88_addr@PAGE\n"
        "ldr x16, [x16, _g_orig_9556e88_addr@PAGEOFF]\n"
        "br x16\n"
    );
}
__attribute__((naked)) static void ff_hook_955af98(void) {
    __asm__ volatile(
        "stp x0, x1, [sp, #-0x10]!\n"
        "stp x2, x3, [sp, #-0x10]!\n"
        "stp x4, x5, [sp, #-0x10]!\n"
        "stp x6, x7, [sp, #-0x10]!\n"
        "stp x8, x30, [sp, #-0x10]!\n"
        "sub sp, sp, #0x80\n"
        "stp q0, q1, [sp]\n"
        "stp q2, q3, [sp, #0x20]\n"
        "stp q4, q5, [sp, #0x40]\n"
        "stp q6, q7, [sp, #0x60]\n"
        "mov x0, sp\n"
        "add x1, sp, #0x80\n"
        "adrp x16, _ff_log_regs_block@PAGE\n"
        "add x16, x16, _ff_log_regs_block@PAGEOFF\n"
        "blr x16\n"
        "ldp q0, q1, [sp]\n"
        "ldp q2, q3, [sp, #0x20]\n"
        "ldp q4, q5, [sp, #0x40]\n"
        "ldp q6, q7, [sp, #0x60]\n"
        "add sp, sp, #0x80\n"
        "ldp x8, x30, [sp], #0x10\n"
        "ldp x6, x7, [sp], #0x10\n"
        "ldp x4, x5, [sp], #0x10\n"
        "ldp x2, x3, [sp], #0x10\n"
        "ldp x0, x1, [sp], #0x10\n"
        "adrp x16, _g_orig_955af98_addr@PAGE\n"
        "ldr x16, [x16, _g_orig_955af98_addr@PAGEOFF]\n"
        "br x16\n"
    );
}
static void *ff_alloc_tramp_near(uintptr_t near_addr, void *target) {
    uintptr_t base = near_addr & ~(uintptr_t)0x3FFF;
    for (int i = 1; i <= 48; i++) {
        for (int si = 0; si < 2; si++) {
            int sign = si == 0 ? 1 : -1;
            uintptr_t cand = base + (uintptr_t)sign * (uintptr_t)i * 0x200000ull;
            if (cand < 0x100000000ull) continue;
            vm_address_t addr = (vm_address_t)cand;
            kern_return_t kr = vm_allocate(mach_task_self(), &addr, 0x4000, 0);
            if (kr == KERN_SUCCESS) {
                uint32_t *p = (uint32_t *)addr;
                p[0] = 0x58000050; p[1] = 0xD61F0200; *(uint64_t *)(p + 2) = (uint64_t)target;
                __builtin___clear_cache((char *)addr, (char *)addr + 16);
                vm_protect(mach_task_self(), addr, 0x4000, 0, VM_PROT_READ | VM_PROT_EXECUTE);
                return (void *)addr;
            }
        }
    }
    return NULL;
}
static int ff_patch_bl(uintptr_t site, void *target) {
    void *tramp = ff_alloc_tramp_near(site, target);
    if (!tramp) { fflog([NSString stringWithFormat:@"PATCHBL no tramp for 0x%lx", (unsigned long)site]); return -1; }
    int64_t delta = ((int64_t)(uintptr_t)tramp - (int64_t)site) >> 2;
    if (delta < -(1 << 25) || delta >= (1 << 25)) { fflog([NSString stringWithFormat:@"PATCHBL out of range site=0x%lx tramp=%p", (unsigned long)site, tramp]); return -1; }
    uintptr_t page = site & ~(uintptr_t)0x3FFF;
    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)page, 0x4000, 0, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        kr = vm_protect(mach_task_self(), (vm_address_t)page, 0x4000, 0, VM_PROT_READ | VM_PROT_WRITE);
        if (kr != KERN_SUCCESS) { fflog([NSString stringWithFormat:@"PATCHBL vm_protect fail site=0x%lx kr=%d", (unsigned long)site, (int)kr]); return -1; }
    }
    uint32_t *ins = (uint32_t *)site;
    uint32_t old = *ins;
    *ins = 0x94000000u | ((uint32_t)delta & 0x03FFFFFFu);
    __builtin___clear_cache((char *)page, (char *)page + 0x4000);
    fflog([NSString stringWithFormat:@"PATCHBL ok site=0x%lx old=0x%08x new=0x%08x tramp=%p", (unsigned long)site, old, *ins, tramp]);
    return 0;
}
extern "C" uintptr_t g_orig_enc_addr = 0;
extern "C" __attribute__((naked)) void ff_orig_enc_tramp(void) {
    __asm__ volatile(
        "stp x28, x27, [sp, #-0x60]!\n"
        "stp x26, x25, [sp, #0x10]\n"
        "stp x24, x23, [sp, #0x20]\n"
        "stp x22, x21, [sp, #0x30]\n"
        "adrp x16, _g_orig_enc_addr@PAGE\n"
        "ldr x16, [x16, _g_orig_enc_addr@PAGEOFF]\n"
        "br x16\n"
    );
}
static uint8_t g_enc_buf[2048];
static volatile int g_enc_len = 0;
static volatile int g_enc_ready = 0;
static volatile int g_enc_calls = 0;
static int hook_enc_g1(void *in, uint64_t len, void *out) {
    g_enc_calls++;
    if (!g_enc_ready && in && len > 0 && len < 20000) {
        size_t n = len > sizeof(g_enc_buf) ? sizeof(g_enc_buf) : (size_t)len;
        const uint8_t *src = (const uint8_t *)in;
        for (size_t i = 0; i < n; i++) g_enc_buf[i] = src[i];
        g_enc_len = (int)n;
        g_enc_ready = 1;
    }
    return ((int (*)(void *, uint64_t, void *))ff_orig_enc_tramp)(in, len, out);
}
static void *ff_enc_log_thread(void *arg) {
    (void)arg;
    int last_calls = 0;
    for (int i = 0; i < 1800; i++) {
        if (g_enc_calls != last_calls) {
            last_calls = g_enc_calls;
            fflog([NSString stringWithFormat:@"ENCG1CALLS %d", last_calls]);
        }
        if (g_enc_ready) {
            int n = g_enc_len;
            g_enc_ready = 0;
            @autoreleasepool {
                fflog([NSString stringWithFormat:@"ENCG1PLAIN len=%d", n]);
                ff_dump_bytes(@"ENCG1PLAINHEX", g_enc_buf, n > 1200 ? 1200 : n);
            }
        }
        usleep(100000);
    }
    return NULL;
}
static void *ff_patchbl_thread(void *arg) {
    (void)arg;
    for (int i = 0; i < 200 && !g_uf_base; i++) usleep(50000);
    if (!g_uf_base) { fflog(@"PATCHBL no uf base"); return NULL; }
    uintptr_t fn = g_uf_base + 0x0923a02c;
    g_orig_enc_addr = fn + 0x10;
    uintptr_t page = fn & ~(uintptr_t)0x3FFF;
    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)page, 0x4000, 0, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        kr = vm_protect(mach_task_self(), (vm_address_t)page, 0x4000, 0, VM_PROT_READ | VM_PROT_WRITE);
    }
    if (kr != KERN_SUCCESS) { fflog([NSString stringWithFormat:@"PATCHFN vm_protect fail fn=0x%lx kr=%d", (unsigned long)fn, (int)kr]); return NULL; }
    uint32_t *ins = (uint32_t *)fn;
    fflog([NSString stringWithFormat:@"PATCHFN fn=0x%lx old=%08x %08x %08x %08x", (unsigned long)fn, ins[0], ins[1], ins[2], ins[3]]);
    ins[0] = 0x58000050;
    ins[1] = 0xD61F0200;
    *(uint64_t *)(ins + 2) = (uint64_t)&hook_enc_g1;
    __builtin___clear_cache((char *)page, (char *)page + 0x4000);
    fflog([NSString stringWithFormat:@"PATCHFN ok fn=0x%lx hook=%p orig=%lx", (unsigned long)fn, (void *)&hook_enc_g1, (unsigned long)g_orig_enc_addr]);
    return NULL;
}

static CFBundleRef g_ff_main_bundle = NULL;
static CFDictionaryRef g_ff_fake_info_dict = NULL;
static CFDictionaryRef (*orig_CFBundleGetInfoDictionary)(CFBundleRef) = NULL;
static CFTypeRef (*orig_CFBundleGetValueForInfoDictionaryKey)(CFBundleRef, CFStringRef) = NULL;
static CFStringRef (*orig_CFBundleGetIdentifier)(CFBundleRef) = NULL;
static int g_cfb_logs = 0;
static CFDictionaryRef my_CFBundleGetInfoDictionary(CFBundleRef bundle) {
    if (!orig_CFBundleGetInfoDictionary) return NULL;
    CFDictionaryRef d = orig_CFBundleGetInfoDictionary(bundle);
    if (!d || !g_ff_main_bundle || bundle != g_ff_main_bundle) return d;
    if (!g_ff_fake_info_dict) {
        CFMutableDictionaryRef md = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, d);
        if (md) {
            CFDictionarySetValue(md, CFSTR("CFBundleIdentifier"), CFSTR("com.dts.freefireth"));
            g_ff_fake_info_dict = (CFDictionaryRef)md;
        }
    }
    if (g_cfb_logs < 8) { g_cfb_logs++; fflog([NSString stringWithFormat:@"CFBUNDLE GetInfoDictionary main -> fake bd (call#%d)", g_cfb_logs]); }
    ff_scan_h_fast("CFB_GETINFO", g_json_hint, 0);
    return g_ff_fake_info_dict ? g_ff_fake_info_dict : d;
}
static CFTypeRef my_CFBundleGetValueForInfoDictionaryKey(CFBundleRef bundle, CFStringRef key) {
    if (g_ff_main_bundle && bundle == g_ff_main_bundle && key && CFEqual(key, CFSTR("CFBundleIdentifier"))) {
        if (g_cfb_logs < 8) { g_cfb_logs++; fflog([NSString stringWithFormat:@"CFBUNDLE GetValueForInfoDictionaryKey bd -> fake (call#%d)", g_cfb_logs]); }
        ff_scan_h_fast("CFB_GETVAL", g_json_hint, 0);
        return CFSTR("com.dts.freefireth");
    }
    return orig_CFBundleGetValueForInfoDictionaryKey ? orig_CFBundleGetValueForInfoDictionaryKey(bundle, key) : NULL;
}
static CFStringRef my_CFBundleGetIdentifier(CFBundleRef bundle) {
    if (g_ff_main_bundle && bundle == g_ff_main_bundle) {
        if (g_cfb_logs < 8) { g_cfb_logs++; fflog([NSString stringWithFormat:@"CFBUNDLE GetIdentifier -> fake (call#%d)", g_cfb_logs]); }
        return CFSTR("com.dts.freefireth");
    }
    return orig_CFBundleGetIdentifier ? orig_CFBundleGetIdentifier(bundle) : NULL;
}

static void setup_swizzles(void) {
    @try {
        if (kDiagMode != 1) {
            fflog(@"passive diag mode: swizzles/fishhook disabled");
            return;
        }
        struct rebinding rb[] = {
            {"stat", (void *)my_stat, (void **)&orig_stat},
            {"access", (void *)my_access, (void **)&orig_access},
            {"CC_MD5", (void *)my_CC_MD5, (void **)&orig_CC_MD5},
            {"CC_SHA1", (void *)my_CC_SHA1, (void **)&orig_CC_SHA1},
            {"CC_SHA256", (void *)my_CC_SHA256, (void **)&orig_CC_SHA256},
            {"dlsym", (void *)my_dlsym, (void **)&orig_dlsym},
            {"lstat", (void *)my_lstat, (void **)&orig_lstat},
            {"fopen", (void *)my_fopen, (void **)&orig_fopen},
            {"open", (void *)my_open, (void **)&orig_open},
            {"connect", (void *)my_connect, (void **)&orig_connect},
            {"fstatat", (void *)my_fstatat, (void **)&orig_fstatat},
            {"SSLWrite", (void *)my_SSLWrite, (void **)&orig_SSLWrite},
            {"SSLRead", (void *)my_SSLRead, (void **)&orig_SSLRead},
            {"CCCrypt", (void *)my_CCCrypt, (void **)&orig_CCCrypt},
            {"CCCryptorCreate", (void *)my_Create, (void **)&orig_Create},
            {"CCCryptorCreateWithMode", (void *)my_CreateMode, (void **)&orig_CreateMode},
            {"CCCryptorUpdate", (void *)my_Update, (void **)&orig_Update},
            {"CCCryptorFinal", (void *)my_Final, (void **)&orig_Final},
            {"CCCryptorRelease", (void *)my_Release, (void **)&orig_Release},
            {"CCHmac", (void *)my_CCHmac, (void **)&orig_CCHmac},
            {"CCKeyDerivationPBKDF", (void *)my_PBKDF, (void **)&orig_PBKDF},
            {"memcpy", (void *)my_memcpy, (void **)&orig_memcpy},
            {"memmove", (void *)my_memmove, (void **)&orig_memmove},
            {"strlen", (void *)my_strlen, (void **)&orig_strlen},
            {"snprintf", (void *)my_snprintf, (void **)&orig_vsnprintf},
            {"vsnprintf", (void *)my_vsnprintf, (void **)&orig_vsnprintf},
            {"strcat", (void *)my_strcat, (void **)&orig_strcat},
            {"strcpy", (void *)my_strcpy, (void **)&orig_strcpy},
            {"strlcpy", (void *)my_strlcpy, (void **)&orig_strlcpy},
            {"CFBundleGetInfoDictionary", (void *)my_CFBundleGetInfoDictionary, (void **)&orig_CFBundleGetInfoDictionary},
            {"CFBundleGetValueForInfoDictionaryKey", (void *)my_CFBundleGetValueForInfoDictionaryKey, (void **)&orig_CFBundleGetValueForInfoDictionaryKey},
            {"CFBundleGetIdentifier", (void *)my_CFBundleGetIdentifier, (void **)&orig_CFBundleGetIdentifier},
            {"send", (void *)my_send, (void **)&orig_send},
            {"write", (void *)my_write, (void **)&orig_write},
        };
        g_ff_main_bundle = CFBundleGetMainBundle();
        int brc = rebind_symbols(rb, 34);
        fflog([NSString stringWithFormat:@"fishhook rc=%d", brc]);
        Class js = [NSJSONSerialization class];
        ff_swizzle(js, @selector(dataWithJSONObject:options:error:), @selector(ff_dataWithJSONObject:options:error:), YES);
        ff_swizzle(js, @selector(writeJSONObject:toStream:options:error:), @selector(ff_writeJSONObject:toStream:options:error:), YES);
        Class nsc = [NSString class];
        ff_swizzle(nsc, @selector(stringWithFormat:), @selector(ff_stringWithFormat:), YES);
        Class nb = [NSBundle class];
        ff_swizzle(nb, @selector(bundleIdentifier), @selector(ff_bundleIdentifier), NO);
        ff_swizzle(nb, @selector(objectForInfoDictionaryKey:), @selector(ff_objectForInfoDictionaryKey:), NO);
        ff_swizzle(nb, @selector(infoDictionary), @selector(ff_infoDictionary), NO);
        ff_swizzle([NSMutableURLRequest class], @selector(setHTTPBody:), @selector(ff_setHTTPBody:), NO);
        Class us = [NSURLSession class];
        ff_swizzle(us, @selector(dataTaskWithRequest:completionHandler:), @selector(ff_dataTaskWithRequest:completionHandler:), NO);
        ff_swizzle(us, @selector(dataTaskWithRequest:), @selector(ff_dataTaskWithRequest:), NO);
        ff_swizzle(us, @selector(uploadTaskWithRequest:fromData:completionHandler:), @selector(ff_uploadTaskWithRequest:fromData:completionHandler:), NO);
        ff_swizzle(us, @selector(uploadTaskWithRequest:fromData:), @selector(ff_uploadTaskWithRequest:fromData:), NO);
        Class nc = [NSURLConnection class];
        ff_swizzle(nc, @selector(connectionWithRequest:delegate:), @selector(ff_connectionWithRequest:delegate:), YES);
        ff_swizzle(nc, @selector(initWithRequest:delegate:), @selector(ff_initWithRequest:delegate:), NO);
        ff_swizzle(nc, @selector(initWithRequest:delegate:startImmediately:), @selector(ff_initWithRequest:delegate:startImmediately:), NO);
        ff_swizzle(nc, @selector(sendAsynchronousRequest:queue:completionHandler:), @selector(ff_sendAsynchronousRequest:queue:completionHandler:), YES);
        ff_swizzle(nc, @selector(sendSynchronousRequest:returningResponse:error:), @selector(ff_sendSynchronousRequest:returningResponse:error:), YES);
        Class dc = objc_getClass("DCAppAttestService");
        if (dc && kDiagMode == 2) {
            ff_swizzle(dc, sel_registerName("attestKey:clientDataHash:completionHandler:"), sel_registerName("ff_attestKey:clientDataHash:completionHandler:"), NO);
            ff_swizzle(dc, sel_registerName("generateAssertion:clientDataHash:completionHandler:"), sel_registerName("ff_generateAssertion:clientDataHash:completionHandler:"), NO);
            ff_swizzle(dc, sel_registerName("generateKeyWithCompletionHandler:"), sel_registerName("ff_generateKeyWithCompletionHandler:"), NO);
        }
        fflog(@"swizzles installed");
    } @catch (NSException *e) {
        fflog([NSString stringWithFormat:@"swizzle err %@", e]);
    }
}

static uintptr_t ff_find_uf_base(void) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && strstr(nm, "UnityFramework")) return (uintptr_t)_dyld_get_image_header(i);
    }
    return 0;
}
static int ff_str_is_kw(const char *s, size_t l) {
    static const char *kw[] = {"report","Report","hide","Hide","dataReport","gin","nonce","roleId","gid","rune","Rune","pack","flag","Flag","http","/ios","json","JSON","defense","nModify","thSig","upload","token","Token","split","Split","sign","Sign","Tk"};
    char tmp[520]; size_t m = l < sizeof(tmp)-1 ? l : sizeof(tmp)-1; memcpy(tmp, s, m); tmp[m]=0;
    for (size_t i=0;i<sizeof(kw)/sizeof(kw[0]);i++) { if (strstr(tmp, kw[i])) return 1; }
    return 0;
}
#define FFSTR_MAX 12000
static uintptr_t s_ufstr_off[FFSTR_MAX];
static uint32_t s_ufstr_hash[FFSTR_MAX];
static int s_ufstr_n = 0;
static uint32_t ff_fnv1a(const uint8_t *p, size_t n) { uint32_t h=2166136261u; for (size_t i=0;i<n;i++){h^=p[i];h*=16777619u;} return h; }
static void ff_dump_uf_range(uintptr_t base, uintptr_t off, size_t len, const char *tag, int kwonly, int minlen) {
    const uint8_t *p = (const uint8_t *)(base + off);
    size_t i = 0;
    while (i < len) {
        uint8_t c = p[i];
        if (c >= 0x20 && c < 0x7f) {
            size_t j = i;
            while (j < len && p[j] >= 0x20 && p[j] < 0x7f) j++;
            size_t l = j - i;
            if ((int)l >= minlen && l <= 400) {
                if (!kwonly || ff_str_is_kw((const char *)(p+i), l)) {
                    uint32_t h = ff_fnv1a(p+i, l);
                    uintptr_t abs = off + i;
                    int seen = 0;
                    for (int k = 0; k < s_ufstr_n; k++) { if (s_ufstr_off[k] == abs && s_ufstr_hash[k] == h) { seen = 1; break; } }
                    if (!seen) {
                        if (s_ufstr_n < FFSTR_MAX) { s_ufstr_off[s_ufstr_n] = abs; s_ufstr_hash[s_ufstr_n] = h; s_ufstr_n++; }
                        char tmp[420]; size_t m = l < 400 ? l : 400; memcpy(tmp, p+i, m); tmp[m] = 0;
                        fflog([NSString stringWithFormat:@"UFSTR %s %06lx %zu %s", tag, (unsigned long)abs, l, tmp]);
                    }
                }
            }
            i = j + 1;
        } else i++;
    }
}
static void ff_ufstr_pass(int pass) {
    @autoreleasepool {
        uintptr_t base = g_uf_base ? g_uf_base : ff_find_uf_base();
        if (!base) { fflog([NSString stringWithFormat:@"UFSTR pass=%d no UF base", pass]); return; }
        g_uf_base = base;
        char t1[24],t2[24],t3[24],t4[24],t5[24];
        snprintf(t1,sizeof(t1),"P%d",pass); snprintf(t2,sizeof(t2),"B%d",pass); snprintf(t3,sizeof(t3),"C%d",pass); snprintf(t4,sizeof(t4),"D%d",pass); snprintf(t5,sizeof(t5),"E%d",pass);
        ff_dump_uf_range(base, 0xbd5c000, 0x14000, t1, 0, 5);
        ff_dump_uf_range(base, 0xbd00000, 0x5c000, t2, 1, 6);
        ff_dump_uf_range(base, 0xb670000, 0x690000, t5, 1, 7);
        ff_dump_uf_range(base, 0xbe10080, 0x1ba558, t3, 1, 6);
        ff_dump_uf_range(base, 0xbfca600, 0x280c28, t4, 1, 6);
    }
}
static void *ff_ufstr_thread(void *arg) {
    (void)arg;
    sleep(5);
    for (int k = 0; k < 42; k++) { ff_ufstr_pass(k); sleep(6); }
    fflog([NSString stringWithFormat:@"UFSTR done total=%d", s_ufstr_n]);
    return NULL;
}
static void *ff_startup_scan_thread(void *arg) {
    (void)arg;
    sleep(5);
    @autoreleasepool { ff_full_scan("START"); }
    return NULL;
}
__attribute__((constructor)) static void setup(void) {
    g_t0 = time(NULL);
    setup_swizzles();
    { pthread_t ot; if (pthread_create(&ot, NULL, ff_orig_restore_thread, NULL) == 0) pthread_detach(ot); }
    { pthread_t ut; if (pthread_create(&ut, NULL, ff_ufstr_thread, NULL) == 0) pthread_detach(ut); }
            pthread_t th;
    pthread_create(&th, nullptr, init_thread, nullptr);
    pthread_detach(th);
    pthread_t gt;
    pthread_create(&gt, nullptr, ggp_watch_thread, nullptr);
    pthread_detach(gt);
    pthread_t ct;
    pthread_create(&ct, nullptr, ggp_call_thread, nullptr);
    pthread_detach(ct);
    pthread_t dt;
    pthread_create(&dt, nullptr, ggp_dump_thread, nullptr);
    pthread_detach(dt);
}

// probe98: callback registration restored in binary, isRo=0 retained
