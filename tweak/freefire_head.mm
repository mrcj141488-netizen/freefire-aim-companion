// PROBE build: only logs addresses of IL2CPP methods, does NOT patch code.
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>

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

static void *probe_thread(void *) {
    sleep(6);
    if (!resolve_api()) {
        NSLog(@"FFPROBE resolve_api failed g_unity=%p", g_unity);
        return nullptr;
    }
    void *domain = p_domain_get();
    if (domain && p_thread_attach) p_thread_attach(domain);
    Dl_info di;
    dladdr((void *)p_domain_get, &di);
    uintptr_t base = (uintptr_t)di.dli_fbase;
    NSLog(@"FFPROBE base=%p domain=%p", (void *)base, domain);

    void *tcls = find_class("UnityEngine.CoreModule.dll", "UnityEngine", "Transform");
    if (!tcls) tcls = find_class("UnityEngine.dll", "UnityEngine", "Transform");
    void *m = tcls ? p_class_get_method_from_name(tcls, "get_position", 0) : nullptr;
    void *fn = m ? *(void **)m : nullptr;
    void *fn2 = m ? *((void **)m + 1) : nullptr;
    NSLog(@"FFPROBE transform_cls=%p method=%p fn=%p fn2=%p off=%lx off2=%lx", tcls, m, fn, fn2,
          fn ? (unsigned long)((uintptr_t)fn - base) : 0UL,
          fn2 ? (unsigned long)((uintptr_t)fn2 - base) : 0UL);
    if (fn) {
        uint32_t *w = (uint32_t *)fn;
        NSLog(@"FFPROBE posbytes %08x %08x %08x %08x %08x %08x %08x %08x",
              w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
        Dl_info fi;
        if (dladdr(fn, &fi)) NSLog(@"FFPROBE fnsym %s base=%p", fi.dli_sname ? fi.dli_sname : "?", fi.dli_fbase);
    }
    void *ocls = find_class("UnityEngine.CoreModule.dll", "UnityEngine", "Object");
    if (!ocls) ocls = find_class("UnityEngine.dll", "UnityEngine", "Object");
    void *nm = ocls ? p_class_get_method_from_name(ocls, "get_name", 0) : nullptr;
    void *nfn = nm ? *(void **)nm : nullptr;
    NSLog(@"FFPROBE object_cls=%p namemethod=%p namefn=%p off=%lx", ocls, nm, nfn,
          nfn ? (unsigned long)((uintptr_t)nfn - base) : 0UL);
    if (nfn) {
        uint32_t *w = (uint32_t *)nfn;
        NSLog(@"FFPROBE namebytes %08x %08x %08x %08x %08x %08x %08x %08x",
              w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
    }
    NSLog(@"FFPROBE done");
    return nullptr;
}

__attribute__((constructor)) static void setup(void) {
    pthread_t th;
    pthread_create(&th, nullptr, probe_thread, nullptr);
    pthread_detach(th);
}
