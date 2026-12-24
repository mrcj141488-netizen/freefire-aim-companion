// freefire_head.mm
// Free Fire iOS — опускает хитбокс головы чуть ниже.
// Статический патч UnityFramework: Transform.get_position -> код-пещера -> hook_get_position.
// Этот dylib только резолвит адреса и записывает указатель хука в слот в __DATA.

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <dlfcn.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>

// ── настройки ────────────────────────────────────────────────
static const float kHeadDropY = -0.035f;
// ─────────────────────────────────────────────────────────────

// Фиксированные адреса из статического патча UnityFramework (vmaddr, база __TEXT = 0)
static const uint64_t kOrigTrampolineOff = 0xb08a010ULL; // код-пещера: оригинальная 1-я инструкция + b get_position+4
static const uint64_t kSlotOff          = 0xc24b800ULL;  // 8 байт в хвосте __DATA (BSS, rw-)

struct Vector3 { float x, y, z; };

static void *(*p_domain_get)();
static void **(*p_domain_get_assemblies)(void *, size_t *);
static void *(*p_assembly_get_image)(void *);
static const char *(*p_image_get_name)(void *);
static void *(*p_class_from_name)(void *, const char *, const char *);
static void *(*p_class_get_method_from_name)(void *, const char *, int);
static void *(*p_thread_attach)(void *);

static void *g_unity = nullptr;
static void *g_base = nullptr;
static void *g_nameMethod = nullptr;
static void *(*g_getNameFn)(void *, void *) = nullptr;
static volatile void **g_slot = nullptr;

typedef Vector3 (*get_pos_t)(void *, void *);
static get_pos_t g_origGetPos = nullptr;

static void *R(const char *name) {
    void *p = dlsym(RTLD_DEFAULT, name);
    if (!p && g_unity) p = dlsym(g_unity, name);
    return p;
}

static bool resolve_api(void) {
    if (!g_unity) {
        NSString *path = [[[NSBundle mainBundle] privateFrameworksPath]
            stringByAppendingPathComponent:@"UnityFramework.framework/UnityFramework"];
        g_unity = dlopen(path.UTF8String, RTLD_NOW);
        if (!g_unity) return false;
    }
    if (!p_domain_get) {
        p_domain_get = (typeof(p_domain_get))R("il2cpp_domain_get");
        p_domain_get_assemblies = (typeof(p_domain_get_assemblies))R("il2cpp_domain_get_assemblies");
        p_assembly_get_image = (typeof(p_assembly_get_image))R("il2cpp_assembly_get_image");
        p_image_get_name = (typeof(p_image_get_name))R("il2cpp_image_get_name");
        p_class_from_name = (typeof(p_class_from_name))R("il2cpp_class_from_name");
        p_class_get_method_from_name = (typeof(p_class_get_method_from_name))R("il2cpp_class_get_method_from_name");
        p_thread_attach = (typeof(p_thread_attach))R("il2cpp_thread_attach");
    }
    return p_domain_get && p_domain_get_assemblies && p_assembly_get_image &&
           p_image_get_name && p_class_from_name && p_class_get_method_from_name;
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

// кэш "это голова?" по указателю на Transform
static void *g_cache[4096];
static uint8_t g_cacheVal[4096];
static volatile size_t g_cacheN = 0;

static bool is_head(void *tr) {
    size_t n = g_cacheN;
    for (size_t i = 0; i < n; i++)
        if (g_cache[i] == tr) return g_cacheVal[i] != 0;

    bool head = false;
    if (g_getNameFn && g_nameMethod) {
        void *str = g_getNameFn(tr, g_nameMethod);
        if (str) {
            int32_t len = *(int32_t *)((uint8_t *)str + 16);
            if (len > 0 && len < 64) {
                const uint16_t *c = (const uint16_t *)((uint8_t *)str + 20);
                char buf[64];
                for (int i = 0; i < len; i++) {
                    uint16_t ch = c[i];
                    buf[i] = (ch >= 'A' && ch <= 'Z') ? (char)(ch - 'A' + 'a') : (char)ch;
                }
                buf[len] = 0;
                char *h = strstr(buf, "head");
                if (h) {
                    char before = (h == buf) ? ' ' : h[-1];
                    char after = h[4];
                    if ((before == ' ' || before == '_' || before == '.' || before == ':') &&
                        (after == 0 || after == '_' || after == '.' || after == ' ' || after == ':'))
                        head = true;
                }
            }
        }
    }

    if (n < 4096) {
        g_cache[n] = tr;
        g_cacheVal[n] = head ? 1 : 0;
        g_cacheN = n + 1;
    }
    return head;
}

static Vector3 hook_get_position(void *self, void *method) {
    Vector3 p = g_origGetPos(self, method);
    if (is_head(self)) p.y += kHeadDropY;
    return p;
}

static void wipe_group(NSString *group, CFStringRef cls) {
    NSMutableDictionary *q = [NSMutableDictionary dictionary];
    q[(__bridge id)kSecClass] = (__bridge id)cls;
    q[(__bridge id)kSecReturnAttributes] = @YES;
    q[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitAll;
    q[(__bridge id)kSecAttrSynchronizable] = (__bridge id)kSecAttrSynchronizableAny;
    if (group) q[(__bridge id)kSecAttrAccessGroup] = group;
    CFTypeRef res = NULL;
    OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)q, &res);
    NSLog(@"FFKEY query grp=%@ status=%d", group ?: @"<default>", (int)st);
    if (st == errSecSuccess && res) {
        NSArray *arr = (__bridge_transfer NSArray *)res;
        for (NSDictionary *d in arr) {
            NSLog(@"FFKEY item svc=%@ acct=%@ grp=%@", d[(__bridge id)kSecAttrService], d[(__bridge id)kSecAttrAccount], d[(__bridge id)kSecAttrAccessGroup]);
        }
    }
    NSMutableDictionary *del = [NSMutableDictionary dictionary];
    del[(__bridge id)kSecClass] = (__bridge id)cls;
    del[(__bridge id)kSecAttrSynchronizable] = (__bridge id)kSecAttrSynchronizableAny;
    if (group) del[(__bridge id)kSecAttrAccessGroup] = group;
    OSStatus dst = SecItemDelete((__bridge CFDictionaryRef)del);
    NSLog(@"FFKEY delete grp=%@ status=%d", group ?: @"<default>", (int)dst);
}

static void wipe_keychain(void) {
    NSArray *groups = @[
        @"CGBX93522Q.com.dts.freefireth.CGBX93522Q",
        @"CGBX93522Q.com.dts.freefireth",
        @"CGBX93522Q.com.liviu.freefirehead.CGBX93522Q",
        @"CGBX93522Q.com.liviu.ffhead4.CGBX93522Q",
        @"CGBX93522Q.com.liviu.ffhead5.CGBX93522Q",
        @"CGBX93522Q.com.liviu.ffhead5",
    ];
    for (NSString *g in groups) {
        wipe_group(g, kSecClassGenericPassword);
        wipe_group(g, kSecClassInternetPassword);
    }
    wipe_group(nil, kSecClassGenericPassword);
    wipe_group(nil, kSecClassInternetPassword);
    NSLog(@"FFKEY done");
}

static void *init_thread(void *) {
    wipe_keychain();
    // Ждём, пока Unity/IL2CPP полностью инициализируется.
    sleep(6);

    while (!resolve_api()) usleep(200000);
    void *domain = p_domain_get();
    if (domain && p_thread_attach) p_thread_attach(domain);

    Dl_info di;
    if (!dladdr((void *)p_domain_get, &di) || !di.dli_fbase) return nullptr;
    g_base = di.dli_fbase;

    void *tcls = nullptr, *m = nullptr, *ocls = nullptr, *nm = nullptr;
    while (!tcls) {
        tcls = find_class("UnityEngine.CoreModule.dll", "UnityEngine", "Transform");
        if (!tcls) tcls = find_class("UnityEngine.dll", "UnityEngine", "Transform");
        if (!tcls) usleep(200000);
    }
    while (!m) {
        m = p_class_get_method_from_name(tcls, "get_position", 0);
        if (!m) usleep(200000);
    }
    while (!ocls) {
        ocls = find_class("UnityEngine.CoreModule.dll", "UnityEngine", "Object");
        if (!ocls) ocls = find_class("UnityEngine.dll", "UnityEngine", "Object");
        if (!ocls) usleep(200000);
    }
    while (!nm) {
        nm = p_class_get_method_from_name(ocls, "get_name", 0);
        if (!nm) usleep(200000);
    }

    void *nameFn = *(void **)nm;
    if (!nameFn) return nullptr;

    g_nameMethod = nm;
    g_getNameFn = (void *(*)(void *, void *))nameFn;
    g_origGetPos = (get_pos_t)((uint8_t *)g_base + kOrigTrampolineOff);
    g_slot = (volatile void **)((uint8_t *)g_base + kSlotOff);

    __atomic_store_n(g_slot, (void *)&hook_get_position, __ATOMIC_RELEASE);
    return nullptr;
}

__attribute__((constructor)) static void setup(void) {
    pthread_t th;
    pthread_create(&th, nullptr, init_thread, nullptr);
    pthread_detach(th);
}
