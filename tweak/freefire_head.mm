// PROBE2: enumerate Unity colliders / hitboxes via IL2CPP runtime (read-only).
#import <Foundation/Foundation.h>
#import <os/log.h>
#include <dlfcn.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <dispatch/dispatch.h>

static void *g_unity = nullptr;
static void *(*p_domain_get)();
static void *(*p_thread_attach)(void *);
static void *(*p_class_from_name)(void *, const char *, const char *);
static void **(*p_domain_get_assemblies)(void *, size_t *);
static void *(*p_assembly_get_image)(void *);
static const char *(*p_image_get_name)(void *);
static void *(*p_class_get_method_from_name)(void *, const char *, int);
static void *(*p_runtime_invoke)(void *, void *, void **, void **);
static void *(*p_object_get_class)(void *);
static const char *(*p_class_get_name)(void *);
static void *(*p_class_get_type)(void *);
static void *(*p_type_get_object)(void *);
static int32_t (*p_array_length)(void *);
static void *(*p_object_unbox)(void *);
static uint16_t *(*p_string_chars)(void *);
static int32_t (*p_string_length)(void *);

static void *resolve_sym(const char *name) {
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
        p_domain_get = (typeof(p_domain_get))dlsym(g_unity, "il2cpp_domain_get");
        p_thread_attach = (typeof(p_thread_attach))dlsym(g_unity, "il2cpp_thread_attach");
        p_class_from_name = (typeof(p_class_from_name))dlsym(g_unity, "il2cpp_class_from_name");
        p_domain_get_assemblies = (typeof(p_domain_get_assemblies))dlsym(g_unity, "il2cpp_domain_get_assemblies");
        p_assembly_get_image = (typeof(p_assembly_get_image))dlsym(g_unity, "il2cpp_assembly_get_image");
        p_image_get_name = (typeof(p_image_get_name))dlsym(g_unity, "il2cpp_image_get_name");
        p_class_get_method_from_name = (typeof(p_class_get_method_from_name))dlsym(g_unity, "il2cpp_class_get_method_from_name");
        p_runtime_invoke = (typeof(p_runtime_invoke))dlsym(g_unity, "il2cpp_runtime_invoke");
        p_object_get_class = (typeof(p_object_get_class))dlsym(g_unity, "il2cpp_object_get_class");
        p_class_get_name = (typeof(p_class_get_name))dlsym(g_unity, "il2cpp_class_get_name");
        p_class_get_type = (typeof(p_class_get_type))dlsym(g_unity, "il2cpp_class_get_type");
        p_type_get_object = (typeof(p_type_get_object))dlsym(g_unity, "il2cpp_type_get_object");
        p_array_length = (typeof(p_array_length))dlsym(g_unity, "il2cpp_array_length");
        p_object_unbox = (typeof(p_object_unbox))dlsym(g_unity, "il2cpp_object_unbox");
        p_string_chars = (typeof(p_string_chars))dlsym(g_unity, "il2cpp_string_chars");
        p_string_length = (typeof(p_string_length))dlsym(g_unity, "il2cpp_string_length");
    }
    return p_domain_get && p_domain_get_assemblies && p_assembly_get_image && p_image_get_name &&
           p_class_from_name && p_class_get_method_from_name && p_runtime_invoke && p_object_get_class &&
           p_class_get_name && p_class_get_type && p_type_get_object && p_array_length && p_object_unbox &&
           p_string_chars && p_string_length;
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

static void *invoke(void *method, void *obj, void **params) {
    if (!method) return nullptr;
    void *exc = nullptr;
    void *ret = p_runtime_invoke(method, obj, params, &exc);
    if (exc) return nullptr;
    return ret;
}

static NSString *class_name(void *obj) {
    if (!obj) return @"nil";
    void *cls = p_object_get_class(obj);
    const char *n = cls ? p_class_get_name(cls) : nullptr;
    return n ? [NSString stringWithUTF8String:n] : @"?";
}

static NSString *string_value(void *str) {
    if (!str) return @"nil";
    int32_t len = p_string_length(str);
    if (len < 0 || len > 200) len = 0;
    uint16_t *chars = (uint16_t *)p_string_chars(str);
    if (!chars) return @"?";
    return [[NSString alloc] initWithCharacters:chars length:(NSUInteger)len];
}

static void *call_obj(void *method, void *obj) {
    if (!method) return nullptr;
    void *fn = *(void **)method;
    if (!fn) return nullptr;
    typedef void *(*fn_t)(void *, void *);
    return ((fn_t)fn)(obj, method);
}

static float get_float(void *obj, void *cls, const char *name, bool *ok) {
    *ok = false;
    void *m = get_method(cls, name, 0);
    if (!m || !*(void **)m) return 0;
    typedef float (*fn_t)(void *, void *);
    float v = ((fn_t)*(void **)m)(obj, m);
    *ok = true;
    return v;
}

static bool get_bool(void *obj, void *cls, const char *name, bool *ok) {
    *ok = false;
    void *m = get_method(cls, name, 0);
    if (!m || !*(void **)m) return false;
    typedef uint8_t (*fn_t)(void *, void *);
    uint8_t v = ((fn_t)*(void **)m)(obj, m);
    *ok = true;
    return v != 0;
}

struct V3 { float x, y, z; };
static bool get_vec3(void *obj, void *cls, const char *name, float out[3]) {
    out[0] = out[1] = out[2] = 0;
    void *m = get_method(cls, name, 0);
    if (!m || !*(void **)m) return false;
    typedef V3 (*fn_t)(void *, void *);
    V3 v = ((fn_t)*(void **)m)(obj, m);
    out[0] = v.x; out[1] = v.y; out[2] = v.z;
    return true;
}

static void *g_transformCls = nullptr;
static void *g_objectCls = nullptr;
static void *g_colliderCls = nullptr;
static void *g_getNameM = nullptr;
static void *g_getTransformM = nullptr;
static void *g_getParentM = nullptr;
static void *g_findM = nullptr;

static NSString *hierarchy(void *tr) {
    NSMutableString *s = [NSMutableString string];
    void *cur = tr;
    for (int i = 0; i < 4 && cur; i++) {
        void *nm = call_obj(g_getNameM, cur);
        if (i) [s appendString:@"<-"];
        [s appendString:string_value(nm)];
        cur = call_obj(g_getParentM, cur);
    }
    return s;
}

static bool headish(NSString *s) {
    NSString *l = [s lowercaseString];
    return [l containsString:@"head"] || [l containsString:@"hit"] || [l containsString:@"bone"] || [l containsString:@"col"];
}

static void probe_once(int pass) {
    NSLog(@"FFP2 begin pass=%d findM=%p colCls=%p", pass, g_findM, g_colliderCls);
    if (!g_findM || !g_colliderCls) return;
    void *typeObj = p_type_get_object(p_class_get_type(g_colliderCls));
    NSLog(@"FFP2 typeObj=%p", typeObj);
    if (!typeObj) return;
    void *args[1] = { &typeObj };
    void *arr = nullptr;
    void *findFn = *(void **)g_findM;
    NSLog(@"FFP2 findFn=%p", findFn);
    if (findFn) {
        typedef void *(*find_t)(void *, void *);
        arr = ((find_t)findFn)(typeObj, g_findM);
    }
    if (!arr) { NSLog(@"FFP2 pass=%d arr=nil", pass); return; }
    int32_t n = p_array_length(arr);
    NSLog(@"FFP2 pass=%d arr=%p n=%d", pass, arr, n);
    void **items = (void **)((uint8_t *)arr + 0x20);
    int logged = 0;
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    for (int32_t i = 0; i < n && i < 2000; i++) {
        void *obj = items[i];
        if (!obj) continue;
        void *cls = p_object_get_class(obj);
        const char *cn = cls ? p_class_get_name(cls) : "?";
        void *tr = call_obj(g_getTransformM, obj);
        NSString *h = hierarchy(tr);
        NSString *hl = [h lowercaseString];
        if ([hl containsString:@"ui"] || [hl containsString:@"login"] || [hl containsString:@"panel"]) continue;
        if (names.count < 120) {
            NSString *key = [NSString stringWithFormat:@"%s:%@", cn, h];
            if (![names containsObject:key]) [names addObject:key];
        }
        if (logged < 80) {
            logged++;
            float radius = 0, height = 0, dir = 0;
            float center[3] = {0,0,0}, size[3] = {0,0,0};
            bool ok = false;
            bool enabled = get_bool(obj, g_colliderCls, "get_enabled", &ok);
            if (strstr(cn, "SphereCollider")) {
                radius = get_float(obj, cls, "get_radius", &ok);
                get_vec3(obj, cls, "get_center", center);
                os_log(OS_LOG_DEFAULT, "FFP2 p%d COL col=%{public}s en=%d r=%.3f c=(%.2f,%.2f,%.2f) h=%{public}@", pass, cn, enabled, radius, center[0], center[1], center[2], h);
            } else if (strstr(cn, "CapsuleCollider")) {
                radius = get_float(obj, cls, "get_radius", &ok);
                height = get_float(obj, cls, "get_height", &ok);
                dir = get_float(obj, cls, "get_direction", &ok);
                get_vec3(obj, cls, "get_center", center);
                os_log(OS_LOG_DEFAULT, "FFP2 p%d COL col=%{public}s en=%d r=%.3f h=%.3f dir=%.0f c=(%.2f,%.2f,%.2f) h=%{public}@", pass, cn, enabled, radius, height, dir, center[0], center[1], center[2], h);
            } else if (strstr(cn, "BoxCollider")) {
                get_vec3(obj, cls, "get_center", center);
                get_vec3(obj, cls, "get_size", size);
                os_log(OS_LOG_DEFAULT, "FFP2 p%d COL col=%{public}s en=%d c=(%.2f,%.2f,%.2f) sz=(%.2f,%.2f,%.2f) h=%{public}@", pass, cn, enabled, center[0], center[1], center[2], size[0], size[1], size[2], h);
            } else {
                os_log(OS_LOG_DEFAULT, "FFP2 p%d COL col=%{public}s en=%d h=%{public}@", pass, cn, enabled, h);
            }
        }
    }
    NSMutableArray *lines = [NSMutableArray array];
    for (NSString *s in names) [lines addObject:s];
    os_log(OS_LOG_DEFAULT, "FFP2 p%d total=%d logged=%d names=%{public}@", pass, n, logged, [names componentsJoinedByString:@" | "]);
}

static void *probe_thread(void *) {
    sleep(6);
    while (!resolve_api()) usleep(200000);
    void *domain = p_domain_get();
    if (domain && p_thread_attach) p_thread_attach(domain);
    g_objectCls = find_class("UnityEngine.CoreModule.dll", "UnityEngine", "Object");
    if (!g_objectCls) g_objectCls = find_class("UnityEngine.dll", "UnityEngine", "Object");
    g_transformCls = find_class("UnityEngine.CoreModule.dll", "UnityEngine", "Transform");
    if (!g_transformCls) g_transformCls = find_class("UnityEngine.dll", "UnityEngine", "Transform");
    g_colliderCls = find_class("UnityEngine.PhysicsModule.dll", "UnityEngine", "Collider");
    if (!g_colliderCls) g_colliderCls = find_class("UnityEngine.dll", "UnityEngine", "Collider");
    if (!g_objectCls || !g_transformCls || !g_colliderCls) {
        NSLog(@"FFP2 classes missing obj=%p tr=%p col=%p", g_objectCls, g_transformCls, g_colliderCls);
        return nullptr;
    }
    g_getNameM = get_method(g_objectCls, "get_name", 0);
    void *compCls = find_class("UnityEngine.CoreModule.dll", "UnityEngine", "Component");
    if (!compCls) compCls = find_class("UnityEngine.dll", "UnityEngine", "Component");
    g_getTransformM = get_method(compCls ? compCls : g_transformCls, "get_transform", 0);
    if (!g_getTransformM) g_getTransformM = get_method(g_transformCls, "get_transform", 0);
    g_getParentM = get_method(g_transformCls, "get_parent", 0);
    g_findM = get_method(g_objectCls, "FindObjectsOfType", 1);
    void *resCls = find_class("UnityEngine.CoreModule.dll", "UnityEngine", "Resources");
    void *findAllM = resCls ? get_method(resCls, "FindObjectsOfTypeAll", 1) : nullptr;
    NSLog(@"FFP2 init obj=%p tr=%p col=%p name=%p trM=%p par=%p find=%p findAll=%p", g_objectCls, g_transformCls, g_colliderCls, g_getNameM, g_getTransformM, g_getParentM, g_findM, findAllM);
    if (!g_findM) g_findM = findAllM;
    dispatch_async(dispatch_get_main_queue(), ^{
        __block void (^run)(int);
        run = ^(int pass) {
            if (pass >= 60) { NSLog(@"FFP2 done"); return; }
            @autoreleasepool { probe_once(pass); }
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ run(pass + 1); });
        };
        run(0);
    });
    return nullptr;
}

__attribute__((constructor)) static void setup(void) {
    pthread_t th;
    pthread_create(&th, nullptr, probe_thread, nullptr);
    pthread_detach(th);
}
