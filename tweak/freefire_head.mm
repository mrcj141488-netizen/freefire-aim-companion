// freefire_head.mm
// Free Fire iOS — лёгкий твик: опускает хитбокс головы (кость "Head") чуть ниже.
// Собирается как dylib и инжектится в decrypted IPA (TrollFools / ESign / Sideloadly).
//
// Главная ручка: kHeadDropY. Отрицательное = ниже. Ставь -0.02 ... -0.06 и смотри.

#import <Foundation/Foundation.h>
#include <dlfcn.h>

// Dobby is linked in statically, so the dylib has no external hooking
// dependency (works when sideloaded into a decrypted IPA without ElleKit).
extern "C" int DobbyHook(void *address, void *replace_func, void **origin_func);
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>

// ── настройки ────────────────────────────────────────────────
static const float kHeadDropY = -0.035f;   // на сколько опустить голову (мировые единицы)
// ─────────────────────────────────────────────────────────────

struct Vector3 { float x, y, z; };

// il2cpp API (резолвим через dlsym, чтобы не тащить линковку)
static void *(*p_domain_get)();
static void **(*p_domain_get_assemblies)(void *, size_t *);
static void *(*p_assembly_get_image)(void *);
static const char *(*p_image_get_name)(void *);
static void *(*p_class_from_name)(void *, const char *, const char *);
static void *(*p_class_get_method_from_name)(void *, const char *, int);
static void *(*p_thread_attach)(void *);

static void *g_unity = nullptr;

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

    static void *nameMethod = nullptr;
    if (!nameMethod) {
        void *cls = find_class("UnityEngine.CoreModule.dll", "UnityEngine", "Object");
        if (!cls) cls = find_class("UnityEngine.dll", "UnityEngine", "Object");
        if (cls) nameMethod = p_class_get_method_from_name(cls, "get_name", 0);
    }

    bool head = false;
    if (nameMethod) {
        auto fn = (void *(*)(void *))*(void **)nameMethod;
        void *str = fn(tr);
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

typedef Vector3 (*get_pos_t)(void *);
static get_pos_t g_origGetPos = nullptr;

static Vector3 hook_get_pos(void *self) {
    Vector3 p = g_origGetPos(self);
    if (is_head(self)) p.y += kHeadDropY;
    return p;
}

// ── безопасный старт ─────────────────────────────────────────
// Нельзя звать il2cpp_* из конструктора/фонового потока, пока Unity не
// завершила il2cpp_init: il2cpp_domain_get() в этот момент создаёт домен
// параллельно с движком и падает (SIGSEGV в самом начале запуска).
// Поэтому сначала ставим хук на il2cpp_init, ждём его завершения и только
// потом трогаем il2cpp API и хукаем Transform.get_position.

static void (*g_origIl2cppInit)(const char *) = nullptr;
static volatile int g_il2cppReady = 0;

static void hook_il2cpp_init(const char *domain_name) {
    if (g_origIl2cppInit) g_origIl2cppInit(domain_name);
    g_il2cppReady = 1;
}

static void *init_thread(void *) {
    // 1) Найти UnityFramework и перехватить il2cpp_init до старта движка.
    for (;;) {
        if (!g_unity) {
            NSString *path = [[[NSBundle mainBundle] privateFrameworksPath]
                stringByAppendingPathComponent:@"UnityFramework.framework/UnityFramework"];
            g_unity = dlopen(path.UTF8String, RTLD_NOW);
        }
        if (g_unity) {
            void *initFn = dlsym(g_unity, "il2cpp_init");
            if (initFn && DobbyHook(initFn, (void *)hook_il2cpp_init, (void **)&g_origIl2cppInit) == 0) {
                break;
            }
        }
        usleep(20000);
    }

    // 2) Ждём, пока Unity сама завершит инициализацию IL2CPP.
    while (!g_il2cppReady) usleep(20000);

    // 3) Теперь il2cpp API безопасен — ставим хук на Transform.get_position.
    for (;;) {
        if (resolve_api()) {
            void *domain = p_domain_get();
            if (domain && p_thread_attach) p_thread_attach(domain);

            void *tcls = find_class("UnityEngine.CoreModule.dll", "UnityEngine", "Transform");
            if (tcls) {
                void *m = p_class_get_method_from_name(tcls, "get_position", 0);
                if (m) {
                    void *fn = *(void **)m;
                    if (fn) {
                        if (DobbyHook(fn, (void *)hook_get_pos, (void **)&g_origGetPos) == 0) {
                            break;
                        }
                    }
                }
            }
        }
        usleep(200000);
    }
    return nullptr;
}

__attribute__((constructor)) static void setup(void) {
    pthread_t th;
    pthread_create(&th, nullptr, init_thread, nullptr);
    pthread_detach(th);
}
