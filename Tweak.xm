// YSFDeviceReset —— 云闪付 (com.unionpay.chsp) 设备身份重置
// 目标: iOS 15.x + TrollStore / LiveContainer
//
// ===== 版本历史 (重要: 设备上跑的是哪一版, 看自检文件的标题行) =====
//   v1  Logos %hook 版, 需要 CydiaSubstrate
//   v2  fishhook 伪装 sysctl; 但对 name/hostName/systemUptime 做了全类扫描
//       -> 污染 FrontBoardServices, 崩溃:
//          -[BSXPCServiceConnectionProxy<我的 iPhone> handshakeWithRemnants:]
//   v3  剔除 .dSYM 产物 (之前上传的是 MH_DSYM, ldid 报 Unsupported Mach-O type)
//   v4  删除 name/hostName/systemUptime; 其余钩子全部改为类限定, 不再全扫
//   v5  App 专属钩子(银联 HKE / 越狱检测)延迟到 UIApplicationMain 安装
//       (LiveContainer 是先加载 tweak、后 dlopen 目标 App); 增加 dlsym 直读设备真身
//   v6  UIApplicationMain 之后 1s/3s/8s 各重扫一次, 覆盖延迟加载的安全组件
//   v7   把注入的 dylib 从 dyld 镜像枚举里隐藏
//       逆向证据: 云闪付不用 SecStaticCodeCheckValidity / csops / proc_pidinfo,
//       只用 _dyld_image_count / _dyld_get_image_name / _dyld_get_image_header /
//       _dyld_get_image_vmaddr_slide 枚举已加载镜像找可疑 dylib。
//   v8  
//       v7 在 YSF_rebind_all 里改用 dlsym(RTLD_DEFAULT,"dyld_image_count") 取指针,
//       实机返回 NULL -> rebind_all 直接 return -> 所有 fishhook 全部落空
//       (自检显示 "真实镜像 0 个")。本版改回直接引用, 并在循环前缓存函数指针。
//       另: dladdr 返回的路径会被截断到 .../Frameworks/, 改为再用镜像枚举按名字补全。
//
//   v9  
//       只 hook _dyld_get_image_name 一个函数: 数量不变、下标不变、header 不变,
//       只让被隐藏的镜像在枚举里返回 NULL。v8 改了 image_count 导致索引错位,
//       实机启动即崩 —— 这条路已废弃。
//
//   v10 
//       (a) _dyld_get_image_name 不再返回 NULL —— 返回 /usr/lib/libSystem.B.dylib,
//           Foundation 内部会对镜像名做 strlen/strrchr, NULL 必崩。
//       (b) 分阶段落盘 YSFStageLog(), 崩溃时也能看出死在哪一步。
//
//   v11 
//       崩溃根因(已由 .ips 证实): YSF_rebind_section 无条件把页面恢复成 VM_PROT_READ,
//       连 __DATA(可写段)也被设成只读, 之后本 dylib 的 dispatch_once 令牌一写即
//       SIGBUS / KERN_PROTECTION_FAILURE。崩在博睿 SDK 的
//       com.bonree.agent.deviceServiceOperationQueue 调 identifierForVendor 时。
//       修法: YSF_write_pointer() 先 vm_region_64 查原保护位, 写完按原样恢复。
//
//   v12 ★ 当前版本 ★
//       设备上装的是 10.3.9, 逆向用的是 10.3.8。越狱检测那批 selector 在 10.3.9 里
//       已不存在(自检 0 命中, 而银联 HKE 仍 1/1/1/1 说明类确实加载了), 该线放弃。
//       自检改为验证镜像隐藏是否真的生效(报告 libSystem 的镜像数应为 2)。
//
// 纯 Objective-C, 零 Logos 指令, 不依赖 CydiaSubstrate / ElleKit。

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <CommonCrypto/CommonDigest.h>
#import <sys/sysctl.h>
#import <mach/mach.h>
#import <mach/vm_map.h>
#import <mach/vm_region.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <dlfcn.h>
#import <dispatch/dispatch.h>
#import <unistd.h>
#import <string.h>
#import <stdlib.h>
#import <errno.h>

#pragma mark - ========== 伪装画像配置 ==========

#define YSF_FAKE_MACHINE   "iPhone10,1"                    // iPhone 8
#define YSF_FAKE_MODEL     "D20AP"
#define YSF_FAKE_MEMSIZE   (2ULL * 1024 * 1024 * 1024)

// 硬件伪装总开关:
//   1 = 伪装成 iPhone10,1 (iPhone 8): 机型 / 内存 / GPU 全部改
//   0 = 保持真实机型 (iPhone12,8 / 3GB / A13), 只替换身份标识
//
// 真实 SoC 是 A13, 而 SE2 是唯一一台 4.7 英寸的 A13 机型 ——
// 想改机型就必然与 hw.cpufamily / GPU 名称 / 各级缓存大小矛盾。
// 做成开关便于 A/B: 若关闭后仍被拦, 即可确认与硬件画像一致性问题无关。
static const BOOL YSF_spoofHardware = NO;

#pragma mark - ========== 锚点 ==========

static NSString *YSFAnchorPath(void) {
    static NSString *p = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        NSString *base = docs.count ? docs[0] : NSTemporaryDirectory();
        p = [base stringByAppendingPathComponent:@".ysf_anchor"];
    });
    return p;
}

static NSString *YSFAnchor(void) {
    static NSString *anchor = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *path = YSFAnchorPath();
        NSString *s = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:NULL];
        if (s.length == 36) {
            anchor = [s copy];
            return;
        }
        anchor = [[[NSUUID UUID] UUIDString] copy];
        [anchor writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    });
    return anchor;
}

static NSUUID *YSFDeriveUUID(const char *salt) {
    NSString *seed = [NSString stringWithFormat:@"%@|%s", YSFAnchor(), salt];
    NSData *data = [seed dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char d[CC_SHA256_DIGEST_LENGTH] = {0};
    CC_SHA256(data.bytes, (CC_LONG)data.length, d);

    unsigned char u[16];
    memcpy(u, d, 16);
    u[6] = (unsigned char)((u[6] & 0x0F) | 0x40);
    u[8] = (unsigned char)((u[8] & 0x3F) | 0x80);
    return [[NSUUID alloc] initWithUUIDBytes:u];
}

static inline NSString *YSFDeriveUUIDString(const char *salt) {
    return [YSFDeriveUUID(salt) UUIDString];
}

static double YSFDeriveFraction(const char *salt) {
    NSString *seed = [NSString stringWithFormat:@"%@|frac|%s", YSFAnchor(), salt];
    NSData *data = [seed dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char d[CC_SHA256_DIGEST_LENGTH] = {0};
    CC_SHA256(data.bytes, (CC_LONG)data.length, d);
    unsigned int v = 0;
    memcpy(&v, d, sizeof(v));
    return (double)(v % 1000000u) / 1000000.0;
}

#pragma mark - ========== 自检输出 ==========

static NSString *YSFStatusPath(void) {
    return [[YSFAnchorPath() stringByDeletingLastPathComponent]
            stringByAppendingPathComponent:@".ysf_status.txt"];
}

static void YSFAppendStatus(NSString *text) {
    NSString *path = YSFStatusPath();
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!fh) {
        [text writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
        return;
    }
    @try {
        [fh seekToEndOfFile];
        [fh writeData:[text dataUsingEncoding:NSUTF8StringEncoding]];
    } @finally {
        [fh closeFile];
    }
}

static NSString *YSFReadSysctlString(int (*fn)(const char *, void *, size_t *, void *, size_t),
                                     const char *key) {
    if (!fn) return @"空指针";
    char buf[256] = {0};
    size_t len = sizeof(buf);
    if (fn(key, buf, &len, NULL, 0) != 0) return @"读取失败";
    return [NSString stringWithUTF8String:buf] ?: @"解码失败";
}

static unsigned long long YSFReadSysctlU64(int (*fn)(const char *, void *, size_t *, void *, size_t),
                                           const char *key) {
    if (!fn) return 0;
    unsigned long long v = 0;
    size_t len = sizeof(v);
    if (fn(key, &v, &len, NULL, 0) != 0) return 0;
    return v;
}

// 分阶段落盘: 万一下一秒就崩, 也能知道死在哪一步
static void YSFStageLog(const char *msg) {
    NSString *line = [NSString stringWithFormat:@"[stage] %@\n",
                                                [NSString stringWithUTF8String:msg]];
    NSString *path = YSFStatusPath();
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!fh) {
        [line writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
        return;
    }
    @try {
        [fh seekToEndOfFile];
        [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
        [fh synchronizeFile];
    } @finally {
        [fh closeFile];
    }
}
#pragma mark - ========== Keychain / 缓存清理 ==========

static void YSFPurgeKeychain(void) {
    NSArray *classes = @[
        (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecClassInternetPassword,
        (__bridge id)kSecClassKey,
        (__bridge id)kSecClassCertificate,
        (__bridge id)kSecClassIdentity,
    ];

    for (id cls in classes) {
        CFTypeRef found = NULL;
        NSDictionary *query = @{
            (__bridge id)kSecClass:            cls,
            (__bridge id)kSecReturnAttributes: @YES,
            (__bridge id)kSecMatchLimit:       (__bridge id)kSecMatchLimitAll,
        };
        OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)query, &found);
        if (st != errSecSuccess || found == NULL) continue;

        NSArray *items = (__bridge_transfer NSArray *)found;
        for (NSDictionary *attr in items) {
            if (![attr isKindOfClass:[NSDictionary class]]) continue;

            NSMutableDictionary *del = [@{(__bridge id)kSecClass: cls} mutableCopy];
            NSArray *idKeys = @[
                (__bridge id)kSecAttrService,
                (__bridge id)kSecAttrAccount,
                (__bridge id)kSecAttrAccessGroup,
                (__bridge id)kSecAttrGeneric,
                (__bridge id)kSecAttrApplicationTag,
                (__bridge id)kSecAttrServer,
                (__bridge id)kSecAttrProtocol,
            ];
            for (NSString *k in idKeys) {
                if (attr[k]) del[k] = attr[k];
            }
            if (del.count <= 1) continue;
            SecItemDelete((__bridge CFDictionaryRef)del);
        }
    }
}

static BOOL YSFKeyLooksLikeIdentity(NSString *key) {
    static NSArray<NSString *> *needles = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        needles = @[ @"device", @"uuid", @"idfa", @"idfv", @"smid", @"sm_id",
                     @"smdevice", @"jcore", @"jpush", @"regrandom", @"bootuuid",
                     @"udid", @"nas", @"imei", @"fingerprint", @"token" ];
    });
    NSString *lk = key.lowercaseString;
    for (NSString *n in needles) {
        if ([lk containsString:n]) return YES;
    }
    return NO;
}

static void YSFPurgeDefaults(void) {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSDictionary *all = [ud dictionaryRepresentation];
    for (NSString *k in all.allKeys) {
        if (YSFKeyLooksLikeIdentity(k)) [ud removeObjectForKey:k];
    }
    [ud synchronize];

    NSArray *suites = @[ @"com.unionpay.chsp", @"com.ishumei.antifraud",
                         @"cn.jpush", @"com.unionpay" ];
    for (NSString *s in suites) {
        NSUserDefaults *sud = [[NSUserDefaults alloc] initWithSuiteName:s];
        if (!sud) continue;
        NSDictionary *d = [sud dictionaryRepresentation];
        for (NSString *k in d.allKeys) {
            if (YSFKeyLooksLikeIdentity(k)) [sud removeObjectForKey:k];
        }
        [sud synchronize];
    }
}

static void YSFPurgeCaches(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *libs = NSSearchPathForDirectoriesInDomains(NSLibraryDirectory, NSUserDomainMask, YES);
    if (!libs.count) return;
    NSString *lib = libs[0];
    for (NSString *sub in @[ @"Caches", @"Preferences", @"WebKit", @"HTTPStorages" ]) {
        NSString *p = [lib stringByAppendingPathComponent:sub];
        if ([fm fileExistsAtPath:p]) {
            [fm removeItemAtPath:p error:NULL];
        }
    }
}

#pragma mark - ========== fishhook (精简版) ==========

struct YSF_Rebinding {
    const char *name;
    void *replacement;
    void **replaced;
};

struct YSF_RebindEntry {
    struct YSF_Rebinding *items;
    size_t count;
    struct YSF_RebindEntry *next;
};

static struct YSF_RebindEntry *YSF_entries = NULL;

static void YSF_append_entry(struct YSF_RebindEntry *e) {
    e->next = YSF_entries;
    YSF_entries = e;
}

// 安全改写一个指针槽: 先查该页原本的保护位, 写完按原样恢复。
// v10 及之前无条件恢复成 VM_PROT_READ, 把 __DATA(可写段)也变成了只读 ——
// 之后本 dylib 自己 __DATA 里的 dispatch_once 令牌一写就 SIGBUS
// (崩溃栈: com.bonree.agent.deviceServiceOperationQueue -> dispatch_once_f -> 本 dylib)。
static void YSF_write_pointer(void **slot, void *value) {
    vm_address_t addr = (vm_address_t)(uintptr_t)slot;
    vm_size_t pageSize = (vm_size_t)getpagesize();
    vm_address_t page = addr & ~(vm_address_t)(pageSize - 1);

    vm_prot_t origProt = VM_PROT_READ | VM_PROT_WRITE;
    {
        vm_address_t region = page;
        vm_size_t regionSize = 0;
        vm_region_basic_info_data_64_t info;
        mach_port_t objectName = MACH_PORT_NULL;
        mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
        if (vm_region_64(mach_task_self(), &region, &regionSize,
                         VM_REGION_BASIC_INFO_64,
                         (vm_region_info_t)&info, &count,
                         &objectName) == KERN_SUCCESS) {
            origProt = info.protection;
        }
        if (objectName != MACH_PORT_NULL) {
            mach_port_deallocate(mach_task_self(), objectName);
        }
    }

    vm_protect(mach_task_self(), page, pageSize, false,
               origProt | VM_PROT_WRITE | VM_PROT_COPY);
    *slot = value;
    vm_protect(mach_task_self(), page, pageSize, false, origProt);
}

static void YSF_rebind_section(const struct section_64 *sec,
                               intptr_t slide,
                               const struct nlist_64 *symtab,
                               const char *strtab,
                               const uint32_t *indirect) {
    if (!sec->size) return;

    uint32_t count = (uint32_t)(sec->size / sizeof(void *));
    void **bindings = (void **)((uintptr_t)slide + (uintptr_t)sec->addr);
    if (!bindings) return;

    for (uint32_t j = 0; j < count; j++) {
        uint32_t idx = indirect[sec->reserved1 + j];
        if (idx == INDIRECT_SYMBOL_LOCAL || idx == INDIRECT_SYMBOL_ABS) continue;
        if (idx == (uint32_t)-1) continue;

        const char *sym = strtab + symtab[idx].n_un.n_strx;
        if (!sym || !*sym) continue;
        if (sym[0] == '_') sym++;

        for (struct YSF_RebindEntry *e = YSF_entries; e; e = e->next) {
            for (size_t i = 0; i < e->count; i++) {
                if (strcmp(sym, e->items[i].name) != 0) continue;

                void *orig = bindings[j];
                if (!orig) continue;
                if (e->items[i].replaced && *(e->items[i].replaced) == NULL) {
                    *(e->items[i].replaced) = orig;
                }

                YSF_write_pointer(&bindings[j], e->items[i].replacement);
            }
        }
    }
}

static void YSF_rebind_image(const struct mach_header_64 *mh, intptr_t slide) {
    if (!mh) return;

    const struct segment_command_64 *linkedit = NULL;
    const struct segment_command_64 *segs[2] = { NULL, NULL };
    const struct symtab_command *symtabCmd = NULL;
    const struct dysymtab_command *dysymtabCmd = NULL;

    uintptr_t cursor = (uintptr_t)mh + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cursor;
        if (lc->cmdsize == 0) break;

        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sc = (const struct segment_command_64 *)lc;
            if (strcmp(sc->segname, "__LINKEDIT") == 0)        linkedit = sc;
            else if (strcmp(sc->segname, "__DATA") == 0)       segs[0] = sc;
            else if (strcmp(sc->segname, "__DATA_CONST") == 0) segs[1] = sc;
        } else if (lc->cmd == LC_SYMTAB) {
            symtabCmd = (const struct symtab_command *)lc;
        } else if (lc->cmd == LC_DYSYMTAB) {
            dysymtabCmd = (const struct dysymtab_command *)lc;
        }
        cursor += lc->cmdsize;
    }

    if (!linkedit || !symtabCmd || !dysymtabCmd) return;

    uintptr_t linkedit_base = (uintptr_t)slide
                            + (uintptr_t)linkedit->vmaddr
                            - (uintptr_t)linkedit->fileoff;

    const struct nlist_64 *symtab = (const struct nlist_64 *)(linkedit_base + symtabCmd->symoff);
    const char *strtab = (const char *)(linkedit_base + symtabCmd->stroff);
    const uint32_t *indirect = (const uint32_t *)(linkedit_base + dysymtabCmd->indirectsymoff);
    if (!symtab || !strtab || !indirect) return;

    for (int s = 0; s < 2; s++) {
        const struct segment_command_64 *seg = segs[s];
        if (!seg) continue;

        const struct section_64 *sect = (const struct section_64 *)
            ((const char *)seg + sizeof(struct segment_command_64));
        for (uint32_t k = 0; k < seg->nsects; k++) {
            uint32_t type = sect[k].flags & SECTION_TYPE;
            if (type == S_LAZY_SYMBOL_POINTERS || type == S_NON_LAZY_SYMBOL_POINTERS) {
                YSF_rebind_section(&sect[k], slide, symtab, strtab, indirect);
            }
        }
    }
}

static void YSF_rebind_callback(const struct mach_header *mh, intptr_t slide) {
    if (!mh) return;
    if (mh->magic != MH_MAGIC_64) return;
    YSF_rebind_image((const struct mach_header_64 *)mh, slide);
}

static void YSF_rebind_all(void) {
    // v7 曾在这里用 dlsym(RTLD_DEFAULT,"dyld_image_count") 取指针, 实机返回 NULL,
    // 导致 rebind_all 直接 return, 所有 hook 全部落空(自检显示"真实镜像 0 个")。
    // 改回直接引用, 但在循环之前先把函数指针缓存住 ——
    // 这样既不会在循环中途被自己刚装上的钩子截断, 也不依赖 dlsym 能否解析。
    uint32_t (*cntFn)(void) = _dyld_image_count;
    const struct mach_header *(*hdrFn)(uint32_t) = _dyld_get_image_header;
    intptr_t (*sldFn)(uint32_t) = _dyld_get_image_vmaddr_slide;

    if (!cntFn || !hdrFn || !sldFn) return;

    uint32_t total = cntFn();
    for (uint32_t i = 0; i < total; i++) {
        YSF_rebind_callback(hdrFn(i), sldFn(i));
    }
    _dyld_register_func_for_add_image(YSF_rebind_callback);
}

#pragma mark - ========== 被拦截的 C 函数 ==========

static int (*YSF_orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t) = NULL;
static int (*YSF_orig_UIApplicationMain)(int, char *[], NSString *, NSString *) = NULL;

static int YSF_fake_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                                 void *newp, size_t newlen) {
    if (name && newp == NULL) {
        const char *strval = NULL;
        char bootbuf[37] = {0};

        if (YSF_spoofHardware && strcmp(name, "hw.machine") == 0) {
            strval = YSF_FAKE_MACHINE;
        } else if (YSF_spoofHardware && strcmp(name, "hw.model") == 0) {
            strval = YSF_FAKE_MODEL;
        } else if (strcmp(name, "kern.bootsessionuuid") == 0) {
            static char cached[37] = {0};
            if (!cached[0]) {
                NSString *u = [[NSUUID UUID] UUIDString];
                memcpy(cached, u.UTF8String, sizeof(cached) - 1);
            }
            memcpy(bootbuf, cached, sizeof(bootbuf) - 1);
            strval = bootbuf;
        }

        if (strval) {
            size_t need = strlen(strval) + 1;
            if (oldp == NULL) {
                if (oldlenp) *oldlenp = need;
                return 0;
            }
            if (oldlenp == NULL) return EINVAL;
            if (*oldlenp < need) {
                *oldlenp = need;
                return ENOMEM;
            }
            memcpy(oldp, strval, need);
            *oldlenp = need;
            return 0;
        }

        if (YSF_spoofHardware && strcmp(name, "hw.memsize") == 0) {
            unsigned long long numval = YSF_FAKE_MEMSIZE;
            size_t need = sizeof(numval);
            if (oldp == NULL) {
                if (oldlenp) *oldlenp = need;
                return 0;
            }
            if (oldlenp == NULL) return EINVAL;
            if (*oldlenp < need) {
                *oldlenp = need;
                return ENOMEM;
            }
            memcpy(oldp, &numval, need);
            *oldlenp = need;
            return 0;
        }
    }

    if (YSF_orig_sysctlbyname) {
        return YSF_orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
    }
    return ENOTSUP;
}

#pragma mark - ========== dyld 镜像名隐藏 ==========

// 逆向结论: 云闪付不用 SecStaticCodeCheckValidity / csops / proc_pidinfo,
// 只用 dyld API 枚举已加载镜像, 从中找可疑 dylib。
//
// v8 曾把四个 dyld API 全部改成过滤视图(数量减一 + 索引重映射) —— 实机云闪付启动即崩。
// 原因: 改动 _dyld_image_count 会让所有调用方的下标失效, ObjC runtime / Swift runtime
//       / dladdr / backtrace 都会拿到错位的 header; 且云闪付启动期不断加载框架,
//       计数一直在变, 映射表跟着重建, 索引随时可能失效。
//
// v9 只保留最温和的一刀: 不动数量、不动下标、不动 header,
// 只让 _dyld_get_image_name 对被隐藏的镜像返回 NULL。
// 枚举循环照常进行, 只是我们的 dylib "没有名字"。

static const char *(*YSF_orig_image_name)(uint32_t) = NULL;

static char YSF_ownPath[1024] = {0};
static char YSF_ownBase[256] = {0};

static void YSFResolveOwnImage(void) {
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr((void *)&YSF_orig_image_name, &info) && info.dli_fname && info.dli_fname[0]) {
        strncpy(YSF_ownPath, info.dli_fname, sizeof(YSF_ownPath) - 1);
    }

    // dladdr 在实机上可能只返回目录(截断到 .../Frameworks/), 再按名字补全一遍
    uint32_t total = _dyld_image_count();
    for (uint32_t i = 0; i < total; i++) {
        const char *n = _dyld_get_image_name(i);
        if (!n) continue;
        if (strstr(n, "YSFDeviceReset") || strstr(n, "AlipayHKReset")) {
            memset(YSF_ownPath, 0, sizeof(YSF_ownPath));
            strncpy(YSF_ownPath, n, sizeof(YSF_ownPath) - 1);
            break;
        }
    }

    const char *slash = strrchr(YSF_ownPath, '/');
    const char *base = slash ? slash + 1 : YSF_ownPath;
    if (base && *base) strncpy(YSF_ownBase, base, sizeof(YSF_ownBase) - 1);
}

static BOOL YSFShouldHideImage(const char *name) {
    if (!name || !*name) return NO;

    if (YSF_ownPath[0] && strcmp(name, YSF_ownPath) == 0) return YES;
    if (YSF_ownBase[0]) {
        const char *slash = strrchr(name, '/');
        const char *base = slash ? slash + 1 : name;
        if (strcmp(base, YSF_ownBase) == 0) return YES;
    }

    static const char *patterns[] = {
        "YSFDeviceReset", "AlipayHKReset", "TrollFools", "TrollStore",
        "substrate", "Substrate", "ellekit", "ElleKit", "libhooker",
        "frida", "Frida", "TweakInject", "/var/jb/",
    };
    for (size_t i = 0; i < sizeof(patterns) / sizeof(patterns[0]); i++) {
        if (strstr(name, patterns[i])) return YES;
    }
    return NO;
}

static const char *YSF_fake_image_name(uint32_t idx) {
    if (!YSF_orig_image_name) return NULL;
    const char *n = YSF_orig_image_name(idx);
    if (!YSFShouldHideImage(n)) return n;

    // 不能返回 NULL: Foundation 内部会对镜像名直接 strlen / strrchr,
    // 传 NULL 进去就是启动即崩。返回一个良性系统路径,
    // 字符串操作全部安全, 而扫描方只会看到一条系统库。
    return "/usr/lib/libSystem.B.dylib";
}

#pragma mark - ========== swizzle 工具 ==========

static Method YSFFindMethod(Class cls, SEL sel) {
    for (Class c = cls; c != Nil; c = class_getSuperclass(c)) {
        unsigned int n = 0;
        Method *ms = class_copyMethodList(c, &n);
        Method found = NULL;
        for (unsigned int i = 0; i < n; i++) {
            if (method_getName(ms[i]) == sel) { found = ms[i]; break; }
        }
        if (ms) free(ms);
        if (found) return found;
    }
    return NULL;
}

static BOOL YSFSwizzleClassSelObject(const char *clsName, const char *selCStr, id (^value)(void)) {
    Class cls = objc_getClass(clsName);
    if (!cls) return NO;
    Method m = YSFFindMethod(cls, sel_registerName(selCStr));
    if (!m) return NO;

    NSUInteger nargs = method_getNumberOfArguments(m) - 2;
    IMP imp = NULL;
    if (nargs == 0) {
        imp = imp_implementationWithBlock(^id(id s){ return value(); });
    } else if (nargs == 1) {
        imp = imp_implementationWithBlock(^id(id s, id a){ return value(); });
    } else if (nargs == 2) {
        imp = imp_implementationWithBlock(^id(id s, id a, id b){ return value(); });
    }
    if (!imp) return NO;
    method_setImplementation(m, imp);
    return YES;
}

static BOOL YSFSwizzleClassSelBool(const char *clsName, const char *selCStr, BOOL value) {
    Class cls = objc_getClass(clsName);
    if (!cls) return NO;
    Method m = YSFFindMethod(cls, sel_registerName(selCStr));
    if (!m) return NO;
    if (method_getNumberOfArguments(m) != 2) return NO;

    IMP imp = imp_implementationWithBlock(^BOOL(id s){ return value; });
    if (!imp) return NO;
    method_setImplementation(m, imp);
    return YES;
}

static BOOL YSFSwizzleClassSelU64(const char *clsName, const char *selCStr, unsigned long long value) {
    Class cls = objc_getClass(clsName);
    if (!cls) return NO;
    Method m = YSFFindMethod(cls, sel_registerName(selCStr));
    if (!m) return NO;
    if (method_getNumberOfArguments(m) != 2) return NO;

    IMP imp = imp_implementationWithBlock(^unsigned long long(id s){ return value; });
    if (!imp) return NO;
    method_setImplementation(m, imp);
    return YES;
}

static NSUInteger YSFSwizzleSelReturnObject(const char *selCStr, id (^value)(void)) {
    SEL sel = sel_registerName(selCStr);
    NSUInteger replaced = 0;
    unsigned int count = 0;
    Class *classes = objc_copyClassList(&count);
    if (!classes) return 0;

    for (unsigned int i = 0; i < count; i++) {
        // 实例方法与类方法都要扫:
        // objc_copyClassList 只给出类本身, 而 +[... ] 这类类方法挂在元类上,
        // 只扫 classes[i] 永远看不到类方法 —— 这正是之前越狱检测一直 0 命中的原因。
        for (int pass = 0; pass < 2; pass++) {
        Class target = (pass == 0) ? classes[i] : object_getClass(classes[i]);
        if (!target) continue;
        unsigned int mcount = 0;
        Method *methods = class_copyMethodList(target, &mcount);
        if (!methods) continue;

        for (unsigned int j = 0; j < mcount; j++) {
            if (method_getName(methods[j]) != sel) continue;

            NSUInteger nargs = method_getNumberOfArguments(methods[j]) - 2;
            IMP imp = NULL;
            if (nargs == 0) {
                imp = imp_implementationWithBlock(^id(id s){ return value(); });
            } else if (nargs == 1) {
                imp = imp_implementationWithBlock(^id(id s, id a){ return value(); });
            } else if (nargs == 2) {
                imp = imp_implementationWithBlock(^id(id s, id a, id b){ return value(); });
            } else if (nargs == 3) {
                imp = imp_implementationWithBlock(^id(id s, id a, id b, id c){ return value(); });
            }
            if (imp) {
                method_setImplementation(methods[j], imp);
                replaced++;
            }
        }
        free(methods);
        }   // pass
    }
    free(classes);
    return replaced;
}

static NSUInteger YSFSwizzleSelReturnNO(const char *selCStr) {
    SEL sel = sel_registerName(selCStr);
    NSUInteger replaced = 0;
    unsigned int count = 0;
    Class *classes = objc_copyClassList(&count);
    if (!classes) return 0;

    for (unsigned int i = 0; i < count; i++) {
        // 实例方法与类方法都要扫:
        // objc_copyClassList 只给出类本身, 而 +[... ] 这类类方法挂在元类上,
        // 只扫 classes[i] 永远看不到类方法 —— 这正是之前越狱检测一直 0 命中的原因。
        for (int pass = 0; pass < 2; pass++) {
        Class target = (pass == 0) ? classes[i] : object_getClass(classes[i]);
        if (!target) continue;
        unsigned int mcount = 0;
        Method *methods = class_copyMethodList(target, &mcount);
        if (!methods) continue;

        for (unsigned int j = 0; j < mcount; j++) {
            if (method_getName(methods[j]) != sel) continue;

            NSUInteger nargs = method_getNumberOfArguments(methods[j]) - 2;
            IMP imp = NULL;
            if (nargs == 0) {
                imp = imp_implementationWithBlock(^BOOL(id s){ return NO; });
            } else if (nargs == 1) {
                imp = imp_implementationWithBlock(^BOOL(id s, id a){ return NO; });
            } else if (nargs == 2) {
                imp = imp_implementationWithBlock(^BOOL(id s, id a, id b){ return NO; });
            }
            if (imp) {
                method_setImplementation(methods[j], imp);
                replaced++;
            }
        }
        free(methods);
        }   // pass
    }
    free(classes);
    return replaced;
}

#pragma mark - ========== 上报内容抓取 ==========

// 逆向发现: 云闪付通过
//   -[X deviceInfoJsonStringWithLocalCertSN:policyContainSeId:]
// 生成要上传给银联风控的设备信息 JSON。
// 我们不改行为, 只把返回值抄一份到 Documents/.ysf_payload.txt,
// 这样能直接看到它到底收集了哪些字段, 而不是靠猜。

static IMP YSF_orig_devInfoJson = NULL;

static void YSFLogPayload(NSString *text) {
    if (![text isKindOfClass:[NSString class]] || text.length == 0) return;
    NSString *path = [[YSFAnchorPath() stringByDeletingLastPathComponent]
                      stringByAppendingPathComponent:@".ysf_payload.txt"];
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:path]) {
        [@"" writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    }
    NSDictionary *attr = [fm attributesOfItemAtPath:path error:NULL];
    if (attr && [attr fileSize] > 512 * 1024) return;

    NSString *body = text.length > 8000 ? [text substringToIndex:8000] : text;
    NSString *line = [NSString stringWithFormat:@"\n===== %@ =====\n%@\n", [NSDate date], body];
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!fh) {
        [line writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
        return;
    }
    @try {
        [fh seekToEndOfFile];
        [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
    } @finally {
        [fh closeFile];
    }
}

static NSUInteger YSFHookDeviceInfoPayload(void) {
    SEL sel = sel_registerName("deviceInfoJsonStringWithLocalCertSN:policyContainSeId:");
    NSUInteger replaced = 0;
    unsigned int count = 0;
    Class *classes = objc_copyClassList(&count);
    if (!classes) return 0;

    for (unsigned int i = 0; i < count; i++) {
        for (int pass = 0; pass < 2; pass++) {
            Class target = (pass == 0) ? classes[i] : object_getClass(classes[i]);
            if (!target) continue;
            Method m = YSFFindMethod(target, sel);
            if (!m) continue;
            if (method_getNumberOfArguments(m) != 4) continue;

            IMP orig = method_getImplementation(m);
            if (!YSF_orig_devInfoJson) YSF_orig_devInfoJson = orig;

            IMP imp = imp_implementationWithBlock(^id(id s, id a, id b){
                id r = nil;
                if (YSF_orig_devInfoJson) {
                    r = ((id (*)(id, SEL, id, id))YSF_orig_devInfoJson)(s, sel, a, b);
                }
                if ([r isKindOfClass:[NSString class]]) YSFLogPayload((NSString *)r);
                return r;
            });
            if (!imp) continue;
            method_setImplementation(m, imp);
            replaced++;
        }
    }
    free(classes);
    return replaced;
}

#pragma mark - ========== GPU 名称 ==========

// Metal 的 GPU 名称会暴露真实 SoC(A13), 与我们伪装的 iPhone 8(A11) 矛盾。
// 只对类名含 MTL / AGX / GPU 的类做替换, 避免误伤普通对象上的 -[name]。
static NSUInteger YSFSpoofMetalDeviceName(void) {
    NSUInteger replaced = 0;
    unsigned int count = 0;
    Class *classes = objc_copyClassList(&count);
    if (!classes) return 0;
    SEL sel = sel_registerName("name");

    for (unsigned int i = 0; i < count; i++) {
        const char *cn = class_getName(classes[i]);
        if (!cn) continue;
        if (!(strstr(cn, "MTL") || strstr(cn, "AGX") || strstr(cn, "GPU"))) continue;

        for (int pass = 0; pass < 2; pass++) {
            Class target = (pass == 0) ? classes[i] : object_getClass(classes[i]);
            if (!target) continue;
            Method m = YSFFindMethod(target, sel);
            if (!m) continue;
            if (method_getNumberOfArguments(m) != 2) continue;
            IMP imp = imp_implementationWithBlock(^id(id s){ return (id)@"Apple A11 GPU"; });
            if (!imp) continue;
            method_setImplementation(m, imp);
            replaced++;
        }
    }
    free(classes);
    return replaced;
}

#pragma mark - ========== App 专属钩子 (必须等目标类加载完) ==========

// 只在云闪付的类都已注册之后才有意义。
// 构造函数阶段调用一次(对 TrollFools 路径有效),
// UIApplicationMain 入口再调用一次(LiveContainer 路径下这时才真的能命中)。
static void YSFInstallAppHooks(const char *phase) {
    @autoreleasepool {
        NSMutableString *log = [NSMutableString string];
        [log appendFormat:@"\n--- App 钩子安装阶段: %s ---\n", phase];

        // 抓取上报给银联风控的设备信息 JSON(只读, 不改行为)
        NSUInteger payloadHook = YSFHookDeviceInfoPayload();
        [log appendFormat:@"  deviceInfoJson 抓取钩子 : %lu\n", (unsigned long)payloadHook];

        NSUInteger c1 = YSFSwizzleSelReturnObject("GetHkeDeviceIdentifierV8StrongWithArg:", ^{
            return (id)YSFDeriveUUIDString("hke-v8-strong");
        });
        NSUInteger c2 = YSFSwizzleSelReturnObject("GetHkeDeviceIdentifierV8WeakWithArg:", ^{
            return (id)YSFDeriveUUIDString("hke-v8-weak");
        });
        NSUInteger c3 = YSFSwizzleSelReturnObject("GetHkeDeviceIdentifierV8WithArg:", ^{
            return (id)YSFDeriveUUIDString("hke-v8");
        });
        NSUInteger c4 = YSFSwizzleSelReturnObject("GetHkeDeviceIdentifierV7WithArg:", ^{
            return (id)YSFDeriveUUIDString("hke-v7");
        });
        [log appendFormat:@"  银联 V8Strong/V8Weak/V8/V7 : %lu / %lu / %lu / %lu\n",
            (unsigned long)c1, (unsigned long)c2, (unsigned long)c3, (unsigned long)c4];

        static const char *noSels[] = {
            "isJailBreak", "hasJailbreakFile", "hasMobileSubstrate", "isRooted",
            "p_isJailBreak1", "p_isJailBreak2", "isJailBreakWithPtrace:",
            "hasCydia", "isDeviceJailbreak", "checkJailBreak",
        };
        NSUInteger total = 0;
        for (size_t i = 0; i < sizeof(noSels) / sizeof(noSels[0]); i++) {
            NSUInteger n = YSFSwizzleSelReturnNO(noSels[i]);
            total += n;
            if (n > 0) {
                [log appendFormat:@"    %-24s : %lu\n", noSels[i], (unsigned long)n];
            }
        }
        [log appendFormat:@"  越狱检测合计 : %lu\n", (unsigned long)total];

        NSUInteger cAuth = YSFSwizzleSelReturnObject("authorityWithJailBreakFlag:", ^{
            return (id)nil;
        });
        [log appendFormat:@"  authorityWithJailBreakFlag: : %lu\n", (unsigned long)cAuth];

        YSFAppendStatus(log);
    }
}

static void YSFInstallAppHooks(const char *phase);

// 延迟重扫: 云闪付的越狱检测类很可能在登录/风控阶段才由某个安全组件 dlopen 进来。
// 在 UIApplicationMain 之后再扫几轮, 才能覆盖到这些迟到的镜像。
static void YSFScheduleRescans(void) {
    static const int64_t delays[] = { 1, 3, 8 };
    static const char *labels[] = { "UIApplicationMain+1s", "UIApplicationMain+3s",
                                    "UIApplicationMain+8s" };

    for (size_t i = 0; i < sizeof(delays) / sizeof(delays[0]); i++) {
        const int64_t d = delays[i];
        const char *label = labels[i];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, d * NSEC_PER_SEC),
                       dispatch_get_main_queue(), ^{
            YSFInstallAppHooks(label);
        });
    }
}

static int YSF_fake_UIApplicationMain(int argc, char *argv[],
                                      NSString *principalClassName,
                                      NSString *delegateClassName) {
    // 此刻目标 App 的类已全部注册, 而 didFinishLaunching 尚未开始
    YSFStageLog("UIApplicationMain 进入");
    YSFInstallAppHooks("UIApplicationMain");
    // 迟到的安全组件: 再扫三轮
    YSFScheduleRescans();

    if (YSF_orig_UIApplicationMain) {
        return YSF_orig_UIApplicationMain(argc, argv, principalClassName, delegateClassName);
    }
    return 0;
}

#pragma mark - ========== 启动逻辑 ==========

__attribute__((constructor, used))
static void YSFDeviceResetInit(void) {
    @autoreleasepool {
        YSFStageLog("constructor 进入");
        NSMutableString *log = [NSMutableString string];

        NSString *anchorPath = YSFAnchorPath();
        NSString *rerollPath = [[anchorPath stringByDeletingLastPathComponent]
                                stringByAppendingPathComponent:@".ysf_reroll"];
        NSFileManager *fm = [NSFileManager defaultManager];

        BOOL fresh  = ![fm fileExistsAtPath:anchorPath];
        BOOL reroll = [fm fileExistsAtPath:rerollPath];

        [log appendFormat:@"=== YSFDeviceReset v15 自检 ===\n"];
        [log appendFormat:@"时间     : %@\n", [NSDate date]];
        [log appendFormat:@"首次运行 : %@    重滚标记 : %@\n", fresh ? @"是" : @"否", reroll ? @"是" : @"否"];
        [log appendFormat:@"硬件伪装 : %@\n",
            YSF_spoofHardware ? @"开启 (iPhone10,1 / 2GB / A11 GPU)"
                              : @"关闭 (保持真实机型 iPhone12,8 / 3GB)"];

        if (fresh || reroll) {
            YSFPurgeKeychain();
            YSFPurgeDefaults();
            YSFPurgeCaches();
            (void)YSFAnchor();
            if (reroll) [fm removeItemAtPath:rerollPath error:NULL];
            [log appendString:@"清理动作 : 已执行 Keychain / NSUserDefaults / 缓存\n"];
        } else {
            [log appendString:@"清理动作 : 锚点已存在, 跳过(身份保持稳定)\n"];
        }

        [log appendFormat:@"锚点     : %@\n", YSFAnchor()];
        [log appendFormat:@"派生 IDFV: %@\n", YSFDeriveUUIDString("idfv")];
        [log appendFormat:@"派生 IDFA: %@\n", YSFDeriveUUIDString("idfa")];

        YSFStageLog("清理完成");
        // ---- fishhook: sysctl + UIApplicationMain + dyld 枚举 ----
        YSFResolveOwnImage();

        struct YSFRebindSpec {
            const char *name;
            void *repl;
            void **replaced;
        };
        // 云闪付的镜像枚举可能走带前导下划线的符号, 两种拼写都注册, 避免漏网
        static struct YSFRebindSpec specs[] = {
            { "sysctlbyname",                   (void *)YSF_fake_sysctlbyname,       (void **)&YSF_orig_sysctlbyname },
            { "UIApplicationMain",              (void *)YSF_fake_UIApplicationMain,  (void **)&YSF_orig_UIApplicationMain },
            { "dyld_get_image_name",            (void *)YSF_fake_image_name,         (void **)&YSF_orig_image_name },
            { "_dyld_get_image_name",           (void *)YSF_fake_image_name,         (void **)&YSF_orig_image_name },
        };
        size_t specCount = sizeof(specs) / sizeof(specs[0]);

        struct YSF_RebindEntry *e = (struct YSF_RebindEntry *)malloc(sizeof(struct YSF_RebindEntry));
        if (e) {
            e->items = (struct YSF_Rebinding *)malloc(sizeof(struct YSF_Rebinding) * specCount);
            if (e->items) {
                for (size_t i = 0; i < specCount; i++) {
                    e->items[i].name        = specs[i].name;
                    e->items[i].replacement = specs[i].repl;
                    e->items[i].replaced    = specs[i].replaced;
                }
                e->count = specCount;
                YSF_append_entry(e);
                YSF_rebind_all();
            } else {
                free(e);
            }
        }

        [log appendFormat:@"\n[sysctl] 重绑: %@\n",
            YSF_orig_sysctlbyname ? @"成功" : @"失败(未找到符号)"];
        [log appendFormat:@"  hw.machine 经我们钩子 = %@\n",
            YSFReadSysctlString(YSF_fake_sysctlbyname, "hw.machine")];
        [log appendFormat:@"  hw.machine 经捕获的原始指针 = %@\n",
            YSFReadSysctlString(YSF_orig_sysctlbyname, "hw.machine")];

        // dlsym 直接取符号, 绕过一切 GOT 重绑 —— 这是设备真身的唯一可信读数
        {
            int (*real)(const char *, void *, size_t *, void *, size_t) =
                (int (*)(const char *, void *, size_t *, void *, size_t))
                    dlsym(RTLD_DEFAULT, "sysctlbyname");
            [log appendFormat:@"  hw.machine 经 dlsym 直读 = %@   <-- 设备真身\n",
                YSFReadSysctlString(real, "hw.machine")];
            [log appendFormat:@"  hw.memsize 经 dlsym 直读 = %llu\n",
                YSFReadSysctlU64(real, "hw.memsize")];
            [log appendFormat:@"  UIApplicationMain 重绑: %@\n",
                YSF_orig_UIApplicationMain ? @"成功" : @"失败(未找到符号)"];
        }

        YSFStageLog("fishhook 完成");
        // ---- dyld 枚举隐藏结果 ----
        [log appendString:@"\n[dyld 镜像名隐藏]\n"];
        [log appendFormat:@"  镜像总数          : %u  (未改动)\n", _dyld_image_count()];
        [log appendFormat:@"  本 dylib 路径     : %s\n", YSF_ownPath[0] ? YSF_ownPath : "(未解析)"];
        [log appendFormat:@"  本 dylib 文件名   : %s\n", YSF_ownBase[0] ? YSF_ownBase : "(空)"];
        [log appendFormat:@"  get_image_name 重绑: %@\n",
            YSF_orig_image_name ? @"成功" : @"失败"];
        {
            // 我们把自己的镜像名替换成 /usr/lib/libSystem.B.dylib,
            // 所以枚举里报告这个路径的镜像数: 正常 1 个, 隐藏生效应变成 2 个。
            uint32_t t = _dyld_image_count();
            uint32_t libSystemSeen = 0;
            uint32_t ourNameSeen = 0;
            for (uint32_t i = 0; i < t; i++) {
                const char *n = _dyld_get_image_name(i);
                if (!n) continue;
                if (strcmp(n, "/usr/lib/libSystem.B.dylib") == 0) libSystemSeen++;
                if (strstr(n, "YSFDeviceReset")) ourNameSeen++;
            }
            [log appendFormat:@"  报告 libSystem 的镜像: %u 个  (正常 1; 隐藏生效应为 2)\n",
                libSystemSeen];
            [log appendFormat:@"  仍以真名出现的镜像 : %u 个  (应为 0)\n", ourNameSeen];
        }

        YSFStageLog("dyld 段完成");
        // ---- 系统类: 任何时刻都在, 构造函数阶段直接装 ----
        BOOL okIDFV = YSFSwizzleClassSelObject("UIDevice", "identifierForVendor", ^{
            return (id)YSFDeriveUUID("idfv");
        });
        BOOL okIDFA = YSFSwizzleClassSelObject("ASIdentifierManager", "advertisingIdentifier", ^{
            return (id)YSFDeriveUUID("idfa");
        });
        BOOL okAttr = YSFSwizzleClassSelBool("ASIdentifierManager",
                                             "isAdvertisingTrackingEnabled", YES);
        BOOL okMem  = YSF_spoofHardware
            ? YSFSwizzleClassSelU64("NSProcessInfo", "physicalMemory",
                                    (unsigned long long)YSF_FAKE_MEMSIZE)
            : NO;
        BOOL okDisk = YSFSwizzleClassSelObject("NSFileManager",
                                               "attributesOfFileSystemForPath:error:", ^{
            double f = YSFDeriveFraction("disk");
            unsigned long long total = 64ULL * 1000 * 1000 * 1000;
            if (f > 0.66)      total = 256ULL * 1000 * 1000 * 1000;
            else if (f > 0.33) total = 128ULL * 1000 * 1000 * 1000;
            unsigned long long freeBytes =
                (unsigned long long)((double)total * (0.25 + YSFDeriveFraction("diskfree") * 0.5));
            return (id)@{
                NSFileSystemSize:     @(total),
                NSFileSystemFreeSize: @(freeBytes),
            };
        });

        // GPU 名称: 让 A13 的机器自称 A11, 与 iPhone 8 画像保持一致
        NSUInteger gpuCount = YSF_spoofHardware ? YSFSpoofMetalDeviceName() : 0;

        [log appendString:@"\n[系统类]\n"];
        [log appendFormat:@"  UIDevice.identifierForVendor                : %@\n", okIDFV ? @"OK" : @"未找到"];
        [log appendFormat:@"  ASIdentifierManager.advertisingIdentifier   : %@\n", okIDFA ? @"OK" : @"未找到"];
        [log appendFormat:@"  ASIdentifierManager.isAdvertisingTracking... : %@\n", okAttr ? @"OK" : @"未找到"];
        [log appendFormat:@"  NSProcessInfo.physicalMemory                : %@\n", okMem ? @"OK" : @"未找到"];
        [log appendFormat:@"  NSFileManager.attributesOfFileSystem...     : %@\n", okDisk ? @"OK" : @"未找到"];
        [log appendFormat:@"  Metal GPU 名称 (Apple A11 GPU)             : 替换 %lu 处\n",
            (unsigned long)gpuCount];

        // 覆盖写: 新一轮自检从头开始
        [log writeToFile:YSFStatusPath()
              atomically:YES
                encoding:NSUTF8StringEncoding
                   error:NULL];

        // 构造函数阶段先试一次 App 钩子(结果追加到文件)
        YSFStageLog("自检写入完成, 进 App 钩子(constructor)");
        YSFInstallAppHooks("constructor");
        YSFStageLog("constructor 结束");
    }
}
