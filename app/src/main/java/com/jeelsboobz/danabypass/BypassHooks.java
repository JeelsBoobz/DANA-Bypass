package com.jeelsboobz.danabypass;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Debug;

import java.io.File;
import java.io.IOException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

/**
 * DANA 2.155.0 (id.dana) environment bypass.
 *
 * Detection surfaces handled:
 *  - installed package visibility (only platform apps and DANA itself visible)
 *  - su / Magisk / Frida / Xposed file paths and shell probes
 *  - system properties (debuggable, verified boot, tags, qemu, adb)
 *  - debugger state and hooking-framework classes on the classloader
 *  - DANA telemetry verdicts (root/hook/emulator/tamper) reported to the server
 *  - DANA's installed-root-app worker (WorkManager) reporting
 *  - DANA DFP app-checker package list
 *  - Alipay security SDK root/emulator helpers
 *
 * Strategy: hide the environment from every generic probe and force every
 * reported verdict to false.
 */
public final class BypassHooks {

    private static final String TAG = "[DanaRiskBypass] ";

    /** loader of this module, used to avoid hiding our own classes from ourselves */
    private static ClassLoader sModuleLoader;

    /** DexGuard classes whose stack frames must count as DANA-originated. */
    private static final String[] RASP_CALLERS = {"aufj", "yth", "aakn", "bpqx", "bfsr",
            "bnga", "gv", "gw", "gx", "gy", "gz"};

    private BypassHooks() {
    }

    public static void install(ClassLoader cl) {
        sModuleLoader = BypassHooks.class.getClassLoader();
        hookPackageManager(cl);
        hookFileChecks();
        hookSystemProperties(cl);
        hookDebugger();
        hookClassLoader(cl);
        hookRuntimeExec();
        hookDexguardRuntime(cl);
        hookDanaTelemetry(cl);
        hookDanaInstalledApps(cl);
        hookDanaRaspConfig(cl);
        hookDanaRaspEnforcement(cl);
        hookUnsafeActivityLaunch(cl);
        hookDanaUpdate(cl);
        hookDeviceUtils(cl);
        hookAlipaySecurity(cl);
        log("hooks installed");
    }

    // ------------------------------------------------------- DANA verdicts

    /**
     * bnga (2.155; civic/root-hook/tamper/emulator AtomicBoolean holder) feeds
     * SecuritySignalsInfo and the DFP telemetry payload. Force every getter
     * false and swallow the no-arg setters used by the native bridge.
     */
    private static void hookDanaTelemetry(ClassLoader cl) {
        try {
            Class<?> verdicts = XposedHelpers.findClassIfExists("bnga", cl);
            if (verdicts != null) {
                for (final Method m : verdicts.getDeclaredMethods()) {
                    Class<?>[] params = m.getParameterTypes();
                    if (params.length == 0 && m.getReturnType() == Boolean.class) {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                param.setResult(Boolean.FALSE);
                            }
                        });
                    } else if (params.length == 0 && m.getReturnType() == Void.TYPE) {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) {
                                param.setResult(null);
                            }
                        });
                    }
                }
                log("bnga verdict flags neutralized");
            }
        } catch (Throwable t) {
            log("hookDanaTelemetry bnga: " + t);
        }

        try {
            Class<?> signals = XposedHelpers.findClassIfExists(
                    "id.dana.telemetrysdk.model.SecuritySignalsInfo", cl);
            if (signals != null) {
                XposedBridge.hookAllConstructors(signals, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        if (param.args == null) {
                            return;
                        }
                        for (int i = 0; i < param.args.length; i++) {
                            if (param.args[i] instanceof Boolean) {
                                param.args[i] = Boolean.FALSE;
                            }
                        }
                    }
                });
                log("SecuritySignalsInfo forced clean");
            }
        } catch (Throwable t) {
            log("hookDanaTelemetry signals: " + t);
        }
    }

    /**
     * InstalledRootAppWorker enumerates packages and uploads the suspicious
     * ones. Silence its upload path and strip the DFP app-checker list.
     */
    private static void hookDanaInstalledApps(ClassLoader cl) {
        try {
            Class<?> worker = XposedHelpers.findClassIfExists(
                    "id.dana.backgroundwork.InstalledRootAppWorker", cl);
            if (worker != null) {
                for (Method m : worker.getDeclaredMethods()) {
                    if ("sendRecordData".equals(m.getName())
                            && m.getParameterTypes().length == 1
                            && List.class.isAssignableFrom(m.getParameterTypes()[0])) {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) {
                                param.setResult(null);
                            }
                        });
                        log("InstalledRootAppWorker.sendRecordData silenced");
                    }
                }
            }
        } catch (Throwable t) {
            log("hookDanaInstalledApps worker: " + t);
        }

        try {
            Class<?> entity = XposedHelpers.findClassIfExists(
                    "id.dana.trust.fingerprint.dfp.config.model.DanaDfpConfigEntity", cl);
            if (entity != null) {
                XposedBridge.hookAllConstructors(entity, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        if (param.args == null) {
                            return;
                        }
                        for (int i = 0; i < param.args.length; i++) {
                            if (param.args[i] instanceof List) {
                                param.args[i] = new ArrayList<Object>();
                            }
                        }
                    }
                });
                log("DanaDfpConfigEntity app list stripped");
            }
        } catch (Throwable t) {
            log("hookDanaInstalledApps dfp: " + t);
        }
    }

    /**
     * DexGuard RASP toggles. StartupConfig carries the server flags
     * featureDexguard{Root,Hook,Tamper}Check. Force all of them off.
     */
    private static void hookDanaRaspConfig(ClassLoader cl) {
        try {
            Class<?> startup = XposedHelpers.findClassIfExists(
                    "id.dana.domain.featureconfig.model.StartupConfig", cl);
            if (startup != null) {
                for (String name : new String[]{
                        "getFeatureDexguardRootCheck",
                        "getFeatureDexguardHookCheck",
                        "getFeatureDexguardTamperCheck"}) {
                    try {
                        XposedHelpers.findAndHookMethod(startup, name, new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                param.setResult(Boolean.FALSE);
                            }
                        });
                    } catch (Throwable ignored) {
                    }
                }
                log("DexGuard startup flags forced off");
            }
        } catch (Throwable t) {
            log("hookDanaRaspConfig startup: " + t);
        }
    }

    /**
     * DexGuard RASP enforcement sink: UnsafeDeviceActivity.show(Application,
     * UnsafeStatus) and its Companion both launch the block screen, while
     * RaspUtils(<UnsafeStatus>) records the verdict. Neutralize all of them.
     * 2.155 also starts the activity directly from the native verdict
     * callbacks; hookUnsafeActivityLaunch covers that path.
     */
    private static void hookDanaRaspEnforcement(ClassLoader cl) {
        XC_MethodHook noop = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                logOnce("RASP enforcement blocked: " + param.method.getName());
                param.setResult(null);
            }
        };
        try {
            Class<?> unsafe = XposedHelpers.findClassIfExists(
                    "id.dana.onboarding.unsafe.UnsafeDeviceActivity", cl);
            if (unsafe != null) {
                for (Method m : unsafe.getDeclaredMethods()) {
                    if ("show".equals(m.getName())) {
                        XposedBridge.hookMethod(m, noop);
                    }
                }
                Class<?> companion = XposedHelpers.findClassIfExists(
                        "id.dana.onboarding.unsafe.UnsafeDeviceActivity$Companion", cl);
                if (companion != null) {
                    for (Method m : companion.getDeclaredMethods()) {
                        if ("a".equals(m.getName()) && m.getParameterTypes().length == 2) {
                            XposedBridge.hookMethod(m, noop);
                        }
                    }
                }
                for (Method m : unsafe.getDeclaredMethods()) {
                    if ("onCreate".equals(m.getName())) {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) {
                                try {
                                    android.app.Activity activity = (android.app.Activity) param.thisObject;
                                    log("UnsafeDeviceActivity launched, status="
                                            + activity.getIntent().getStringExtra(
                                                    "unsafe_status"));
                                } catch (Throwable ignored) {
                                }
                            }

                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                try {
                                    ((android.app.Activity) param.thisObject).finish();
                                } catch (Throwable ignored) {
                                }
                            }
                        });
                    }
                }
                log("UnsafeDeviceActivity entry points blocked");
            }
        } catch (Throwable t) {
            log("hookDanaRaspEnforcement activity: " + t);
        }
        try {
            Class<?> status = XposedHelpers.findClassIfExists(
                    "id.dana.onboarding.unsafe.UnsafeDeviceActivity$UnsafeStatus", cl);
            Class<?> rasp = XposedHelpers.findClassIfExists("id.dana.util.RaspUtils", cl);
            if (status != null && rasp != null) {
                for (Method m : rasp.getDeclaredMethods()) {
                    Class<?>[] params = m.getParameterTypes();
                    if (params.length == 1 && params[0] == status) {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) {
                                String verdict = String.valueOf(param.args[0]);
                                try {
                                    verdict = String.valueOf(XposedHelpers.callMethod(
                                            param.args[0], "getStatus"));
                                } catch (Throwable ignored) {
                                }
                                log("RASP verdict blocked: " + verdict);
                                param.setResult(null);
                            }
                        });
                    }
                }
                log("RaspUtils verdict sink blocked");
            }
        } catch (Throwable t) {
            log("hookDanaRaspEnforcement rasp: " + t);
        }
    }

    /**
     * Version-independent enforcement choke point: DANA's DexGuard handlers
     * (aufj/yth/aakn/bpqx on 2.155) build an explicit Intent for
     * UnsafeDeviceActivity and start it through reflection, bypassing
     * UnsafeDeviceActivity.show(). Drop that Intent before the framework
     * launches the block screen, whatever the obfuscated caller is named.
     */
    private static void hookUnsafeActivityLaunch(ClassLoader cl) {
        XC_MethodHook drop = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (param.args == null) {
                    return;
                }
                for (Object arg : param.args) {
                    if (isUnsafeIntent(arg)) {
                        logOnce("UnsafeDeviceActivity start dropped: "
                                + param.method.getName());
                        param.setResult(null);
                        return;
                    }
                }
            }
        };
        int hooked = 0;
        for (String className : new String[]{
                "android.content.ContextWrapper",
                "android.app.Activity",
                "android.app.ContextImpl",
                "android.app.Instrumentation"}) {
            Class<?> target = XposedHelpers.findClassIfExists(className, cl);
            if (target == null) {
                continue;
            }
            for (Method m : target.getDeclaredMethods()) {
                if (!m.getName().startsWith("startActivity")
                        && !"execStartActivity".equals(m.getName())) {
                    continue;
                }
                boolean hasIntent = false;
                for (Class<?> p : m.getParameterTypes()) {
                    if (p == android.content.Intent.class) {
                        hasIntent = true;
                        break;
                    }
                }
                if (!hasIntent) {
                    continue;
                }
                try {
                    XposedBridge.hookMethod(m, drop);
                    hooked++;
                } catch (Throwable ignored) {
                }
            }
        }
        log("UnsafeDeviceActivity launch guard installed on " + hooked + " methods");
    }

    /**
     * DexGuard runtime integrity callbacks. 2.155 decrypts a dex at startup and
     * loads it through InMemoryDexClassLoader. Classes there implement a
     * one-method interface that receives an Object[] payload carrying message
     * strings and several int tokens. Each callback compares one token pair;
     * on mismatch it reports the tamper and either crashes the process (a
     * null-context Toast divide) or opens the unsafe-device screen. Hook every
     * such callback as its dex is constructed and collapse the int tokens to a
     * single value, so every pair compares equal. Names are per-build
     * obfuscated, so match by shape and enumerate the dex class table instead
     * of hardcoding names.
     */
    private static void hookDexguardRuntime(ClassLoader cl) {
        try {
            Class<?> imdcl = XposedHelpers.findClassIfExists(
                    "dalvik.system.InMemoryDexClassLoader", cl);
            if (imdcl == null) {
                log("DexGuard runtime: InMemoryDexClassLoader missing");
                return;
            }
            XposedBridge.hookAllConstructors(imdcl, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    if (!(param.thisObject instanceof ClassLoader)
                            || param.args == null || param.args.length == 0) {
                        return;
                    }
                    ClassLoader loader = (ClassLoader) param.thisObject;
                    Object arg = param.args[0];
                    if (arg instanceof java.nio.ByteBuffer) {
                        scanDex(loader, (java.nio.ByteBuffer) arg);
                    } else if (arg instanceof java.nio.ByteBuffer[]) {
                        for (java.nio.ByteBuffer b : (java.nio.ByteBuffer[]) arg) {
                            scanDex(loader, b);
                        }
                    }
                }
            });
            log("DexGuard runtime loader hook installed");
        } catch (Throwable t) {
            log("hookDexguardRuntime: " + t);
        }
    }

    /** Enumerate class_defs of one in-memory dex and hook guard callbacks. */
    private static void scanDex(ClassLoader loader, java.nio.ByteBuffer src) {
        byte[] dex;
        try {
            java.nio.ByteBuffer dup = src.duplicate();
            dex = new byte[dup.remaining()];
            dup.get(dex);
        } catch (Throwable t) {
            return;
        }
        if (dex.length < 0x70 || dex[0] != 'd' || dex[1] != 'e'
                || dex[2] != 'x' || dex[3] != '\n') {
            return;
        }
        int stringIdsSize = le32(dex, 0x38);
        int stringIdsOff = le32(dex, 0x3C);
        int typeIdsSize = le32(dex, 0x40);
        int typeIdsOff = le32(dex, 0x44);
        int classDefsSize = le32(dex, 0x60);
        int classDefsOff = le32(dex, 0x64);
        if (stringIdsSize <= 0 || typeIdsSize <= 0 || classDefsSize <= 0
                || classDefsSize > 20000) {
            return;
        }
        for (int i = 0; i < classDefsSize; i++) {
            int cd = classDefsOff + i * 32;
            if (cd < 0 || cd + 32 > dex.length) {
                return;
            }
            int classIdx = le32(dex, cd);
            if (classIdx < 0 || classIdx >= typeIdsSize) {
                continue;
            }
            int descIdx = le32(dex, typeIdsOff + classIdx * 4);
            if (descIdx < 0 || descIdx >= stringIdsSize) {
                continue;
            }
            String desc = dexString(dex, le32(dex, stringIdsOff + descIdx * 4));
            if (desc == null || desc.length() < 3
                    || desc.charAt(0) != 'L'
                    || desc.charAt(desc.length() - 1) != ';') {
                continue;
            }
            String name = desc.substring(1, desc.length() - 1).replace('/', '.');
            try {
                hookGuardCallback(loader.loadClass(name));
            } catch (Throwable ignored) {
            }
        }
    }

    private static int le32(byte[] b, int off) {
        if (off < 0 || off + 4 > b.length) {
            return -1;
        }
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8)
                | ((b[off + 2] & 0xFF) << 16) | ((b[off + 3] & 0xFF) << 24);
    }

    private static String dexString(byte[] b, int off) {
        if (off <= 0 || off >= b.length) {
            return null;
        }
        int p = off;
        while (p < b.length && (b[p] & 0x80) != 0) {
            p++;
        }
        p++;
        StringBuilder sb = new StringBuilder();
        while (p < b.length) {
            int c = b[p++] & 0xFF;
            if (c == 0) {
                break;
            }
            sb.append((char) c);
        }
        return sb.length() == 0 ? null : sb.toString();
    }

    /** Hook the single Object[] entry point of a decrypted guard-callback class. */
    private static void hookGuardCallback(final Class<?> cls) {
        if (!HOOKED_GUARD.add(cls)) {
            return;
        }
        boolean callback = false;
        try {
            for (Class<?> iface : cls.getInterfaces()) {
                Method[] ms = iface.getDeclaredMethods();
                if (ms.length == 1) {
                    Class<?>[] ps = ms[0].getParameterTypes();
                    if (ps.length == 1 && ps[0] == Object[].class
                            && ms[0].getReturnType() == Void.TYPE) {
                        callback = true;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        if (!callback) {
            return;
        }
        for (final Method m : cls.getDeclaredMethods()) {
            Class<?>[] ps = m.getParameterTypes();
            if (ps.length != 1 || ps[0] != Object[].class) {
                continue;
            }
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        Object[] outer = param.args != null
                                && param.args[0] instanceof Object[]
                                ? (Object[]) param.args[0] : null;
                        if (outer == null) {
                            return;
                        }
                        java.util.List<int[]> found = new java.util.ArrayList<int[]>();
                        java.util.List<Integer> at = new java.util.ArrayList<Integer>();
                        for (int i = 0; i < outer.length; i++) {
                            if (outer[i] instanceof int[]
                                    && ((int[]) outer[i]).length > 0) {
                                found.add((int[]) outer[i]);
                                at.add(i);
                            }
                        }
                        if (found.size() < 2) {
                            return;
                        }
                        boolean same = true;
                        int ref = found.get(0)[0];
                        for (int i = 1; i < found.size(); i++) {
                            if (found.get(i)[0] != ref) {
                                same = false;
                            }
                        }
                        if (same) {
                            return;
                        }
                        StringBuilder shape = new StringBuilder();
                        for (int i = 0; i < found.size(); i++) {
                            shape.append(at.get(i)).append('=')
                                    .append(found.get(i)[0]).append(' ');
                        }
                        logOnce("DexGuard payload " + cls.getSimpleName()
                                + ": " + shape);
                        for (int i = 1; i < found.size(); i++) {
                            found.get(i)[0] = ref;
                        }
                    }
                });
            } catch (Throwable t) {
                log("guard callback hook " + cls.getName() + ": " + t);
            }
        }
        log("DexGuard callback guarded: " + cls.getName());
    }

    /** True when an Intent targets DANA's unsafe-device block screen. */
    private static boolean isUnsafeIntent(Object arg) {
        if (!(arg instanceof android.content.Intent)) {
            return false;
        }
        android.content.ComponentName cn = ((android.content.Intent) arg).getComponent();
        return cn != null && "id.dana.onboarding.unsafe.UnsafeDeviceActivity"
                .equals(cn.getClassName());
    }

    /**
     * Forced-update flow: the server config yields valid/latest versions,
     * Version.getUpdateOption() returns FORCE/OPTIONAL/NO_UPDATES, bpig maps it
     * to AppUpdateOption and BaseActivity.applyUpdateOption() shows the
     * (non-cancelable) update dialog. Force NO_UPDATES at every layer.
     */
    private static void hookDanaUpdate(ClassLoader cl) {
        try {
            Class<?> version = XposedHelpers.findClassIfExists(
                    "id.dana.domain.version.Version", cl);
            Class<?> option = XposedHelpers.findClassIfExists(
                    "id.dana.domain.version.Version$UpdateOption", cl);
            if (version != null && option != null) {
                final Object noUpdates = XposedHelpers.getStaticObjectField(option, "NO_UPDATES");
                XposedBridge.hookAllMethods(version, "getUpdateOption", new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        logOnce("version update option " + param.getResult() + " -> NO_UPDATES");
                        param.setResult(noUpdates);
                    }
                });
                log("Version.getUpdateOption forced NO_UPDATES");
            }
        } catch (Throwable t) {
            log("hookDanaUpdate version: " + t);
        }

        try {
            Class<?> model = XposedHelpers.findClassIfExists("bpig", cl);
            Class<?> appOption = XposedHelpers.findClassIfExists(
                    "id.dana.utils.appupdate.AppUpdateOption", cl);
            if (model != null && appOption != null) {
                final Object noUpdates = XposedHelpers.getStaticObjectField(
                        appOption, "NO_UPDATES");
                XposedBridge.hookAllMethods(model, "a", new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        if (param.getResult() != null) {
                            param.setResult(noUpdates);
                        }
                    }
                });
                log("bpig update model forced NO_UPDATES");
            }
        } catch (Throwable t) {
            log("hookDanaUpdate model: " + t);
        }

        try {
            Class<?> activity = XposedHelpers.findClassIfExists(
                    "id.dana.core.base.baseclasses.BaseActivity", cl);
            if (activity != null) {
                XposedBridge.hookAllMethods(activity, "applyUpdateOption", new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        logOnce("applyUpdateOption blocked");
                        param.setResult(null);
                    }
                });
                log("BaseActivity update dialog blocked");
            }
        } catch (Throwable t) {
            log("hookDanaUpdate activity: " + t);
        }
    }

    // ------------------------------------------------------ third-party SDKs

    /**
     * Alipay/UT device util (avzf): isRooted() checks Build.TAGS, Superuser.apk
     * and /system/xbin/su; isEmulator() checks Build.PRODUCT and android_id.
     * ARiver mini-program device utils expose the same root flag to H5.
     */
    private static void hookDeviceUtils(ClassLoader cl) {
        try {
            Class<?> ut = XposedHelpers.findClassIfExists("avzf", cl);
            if (ut != null) {
                for (Method m : ut.getDeclaredMethods()) {
                    if (m.getReturnType() != boolean.class || m.getParameterTypes().length != 1
                            || m.getParameterTypes()[0] != Context.class) {
                        continue;
                    }
                    if ("isRooted".equals(m.getName()) || "isEmulator".equals(m.getName())) {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                param.setResult(Boolean.FALSE);
                            }
                        });
                    }
                }
                log("avzf device utils cleaned");
            }
        } catch (Throwable t) {
            log("hookDeviceUtils avzf: " + t);
        }
        for (String className : new String[]{
                "com.alibaba.ariver.commonability.core.util.AOMPDeviceUtils",
                "com.alibaba.griver.base.common.utils.AOMPDeviceUtils"}) {
            try {
                Class<?> util = XposedHelpers.findClassIfExists(className, cl);
                if (util == null) {
                    continue;
                }
                XposedHelpers.findAndHookMethod(util, "isRooted", new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        param.setResult(Boolean.FALSE);
                    }
                });
                log("ARiver root status cleaned: " + className);
            } catch (Throwable t) {
                log("hookDeviceUtils " + className + ": " + t);
            }
        }
        try {
            Class<?> bokx = XposedHelpers.findClassIfExists("bokx", cl);
            if (bokx != null) {
                for (Method m : bokx.getDeclaredMethods()) {
                    Class<?>[] params = m.getParameterTypes();
                    if (m.getReturnType() == boolean.class && params.length == 1
                            && params[0] == Context.class) {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                param.setResult(Boolean.FALSE);
                            }
                        });
                    }
                }
                log("DANA device info root check cleaned");
            }
        } catch (Throwable t) {
            log("hookDeviceUtils bokx: " + t);
        }
        try {
            Class<?> device = XposedHelpers.findClassIfExists(
                    "id.dana.utils.config.model.Device", cl);
            if (device != null) {
                XposedBridge.hookAllConstructors(device, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        if (param.args == null) {
                            return;
                        }
                        for (int i = 0; i < param.args.length; i++) {
                            if (param.args[i] instanceof Boolean) {
                                param.args[i] = Boolean.FALSE;
                            }
                        }
                    }
                });
                log("DANA Device model flags forced off");
            }
        } catch (Throwable t) {
            log("hookDeviceUtils device model: " + t);
        }
        try {
            XposedHelpers.setStaticObjectField(android.os.Build.class, "TAGS", "release-keys");
        } catch (Throwable ignored) {
        }
        try {
            XposedHelpers.setStaticObjectField(android.os.Build.class, "TYPE", "user");
        } catch (Throwable ignored) {
        }
        try {
            Class<?> crashlytics = XposedHelpers.findClassIfExists(
                    "com.google.firebase.crashlytics.internal.common.CommonUtils", cl);
            if (crashlytics != null) {
                for (String name : new String[]{"isRooted", "isEmulator"}) {
                    try {
                        XposedHelpers.findAndHookMethod(crashlytics, name, new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                param.setResult(Boolean.FALSE);
                            }
                        });
                    } catch (Throwable ignored) {
                    }
                }
            }
        } catch (Throwable t) {
            log("hookDeviceUtils crashlytics: " + t);
        }
    }

    /** Alipay security SDK helpers: r() = su paths, q() = emulator, h() = qemu prop. */
    private static void hookAlipaySecurity(ClassLoader cl) {
        try {
            Class<?> tool = XposedHelpers.findClassIfExists(
                    "com.alipay.alipaysecuritysdk.modules.x.d", cl);
            if (tool == null) {
                log("Alipay security helper not found");
                return;
            }
            for (Method m : tool.getDeclaredMethods()) {
                if (m.getParameterTypes().length != 0) {
                    continue;
                }
                if (m.getReturnType() == boolean.class) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            param.setResult(Boolean.FALSE);
                        }
                    });
                } else if ("h".equals(m.getName()) && m.getReturnType() == String.class) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            param.setResult("0");
                        }
                    });
                }
            }
            log("Alipay security helpers cleaned");
        } catch (Throwable t) {
            log("hookAlipaySecurity: " + t);
        }
    }

    // ------------------------------------------------------- environment masks

    private static void hookSystemProperties(ClassLoader cl) {
        XC_MethodHook getHook = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                String key = (String) param.args[0];
                String fake = fakeProp(key);
                if (fake != null) {
                    param.setResult(fake);
                }
            }
        };
        XC_MethodHook getIntHook = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                String fake = fakeProp((String) param.args[0]);
                if (fake != null) {
                    try {
                        param.setResult(Integer.parseInt(fake));
                    } catch (NumberFormatException ignored) {
                    }
                }
            }
        };
        XC_MethodHook getLongHook = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                String fake = fakeProp((String) param.args[0]);
                if (fake != null) {
                    try {
                        param.setResult(Long.parseLong(fake));
                    } catch (NumberFormatException ignored) {
                    }
                }
            }
        };
        XC_MethodHook getBoolHook = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                String fake = fakeProp((String) param.args[0]);
                if (fake != null) {
                    param.setResult("1".equals(fake) || "true".equalsIgnoreCase(fake));
                }
            }
        };
        try {
            XposedHelpers.findAndHookMethod("android.os.SystemProperties", cl,
                    "get", String.class, getHook);
            XposedHelpers.findAndHookMethod("android.os.SystemProperties", cl,
                    "get", String.class, String.class, getHook);
            XposedHelpers.findAndHookMethod("android.os.SystemProperties", cl,
                    "getInt", String.class, int.class, getIntHook);
            XposedHelpers.findAndHookMethod("android.os.SystemProperties", cl,
                    "getLong", String.class, long.class, getLongHook);
            XposedHelpers.findAndHookMethod("android.os.SystemProperties", cl,
                    "getBoolean", String.class, boolean.class, getBoolHook);
        } catch (Throwable t) {
            log("hookSystemProperties: " + t);
        }
    }

    private static String fakeProp(String key) {
        if (key == null) {
            return null;
        }
        switch (key) {
            case "ro.debuggable":
                return "0";
            case "ro.secure":
                return "1";
            case "ro.build.type":
                return "user";
            case "ro.build.tags":
                return "release-keys";
            case "ro.build.selinux":
                return "1";
            case "ro.boot.verifiedbootstate":
                return "green";
            case "ro.boot.flash.locked":
                return "1";
            case "ro.boot.vbmeta.device_state":
                return "locked";
            case "ro.boot.veritymode":
                return "enforcing";
            case "ro.boot.warranty_bit":
            case "ro.warranty_bit":
                return "0";
            case "ro.kernel.qemu":
                return "0";
            case "ro.boot.qemu":
                return "0";
            case "sys.oem_unlock_allowed":
                return "0";
            case "service.adb.root":
                return "0";
            case "init.svc.adbd":
                return "stopped";
            default:
                return null;
        }
    }

    private static void hookDebugger() {
        try {
            XposedHelpers.findAndHookMethod(Debug.class, "isDebuggerConnected", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    param.setResult(Boolean.FALSE);
                }
            });
            XposedHelpers.findAndHookMethod(Debug.class, "waitingForDebugger", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    param.setResult(Boolean.FALSE);
                }
            });
        } catch (Throwable t) {
            log("hookDebugger: " + t);
        }
    }

    private static void hookFileChecks() {
        try {
            XposedHelpers.findAndHookMethod(File.class, "exists", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    if (!Boolean.TRUE.equals(param.getResult())) {
                        return;
                    }
                    File f = (File) param.thisObject;
                    if (isSuspiciousPath(f.getAbsolutePath().toLowerCase(Locale.US))) {
                        logOnce("hidden path: " + f.getAbsolutePath());
                        param.setResult(Boolean.FALSE);
                    }
                }
            });
        } catch (Throwable t) {
            log("hookFileChecks: " + t);
        }
    }

    private static boolean isSuspiciousPath(String path) {
        if (path.equals("/su") || path.endsWith("/su") || path.endsWith("/su/")
                || path.endsWith("/sbin/su") || path.endsWith("/xbin/su")) {
            return true;
        }
        return path.contains("magisk")
                || path.contains("supersu")
                || path.contains("superuser")
                || path.contains("frida")
                || path.contains("xposed")
                || path.contains("lsposed")
                || path.contains("edxposed")
                || path.contains("riru")
                || path.contains("zygisk")
                || path.contains("kernelsu")
                || path.contains("/ksu")
                || path.contains("shamiko")
                || path.contains("hunter")
                || path.contains("rootbeer");
    }

    private static void hookClassLoader(ClassLoader cl) {
        try {
            XposedHelpers.findAndHookMethod(ClassLoader.class, "loadClass", String.class, boolean.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                            Object arg = param.args[0];
                            if (!(arg instanceof String)) {
                                return;
                            }
                            if (param.thisObject == sModuleLoader) {
                                return;
                            }
                            String name = (String) arg;
                            if (name.startsWith("de.robv.android.xposed.")
                                    || name.startsWith("org.lsposed.")
                                    || name.startsWith("io.github.libxposed.")
                                    || name.startsWith("com.jeelsboobz.danabypass.")) {
                                param.setThrowable(new ClassNotFoundException(name));
                            }
                        }
                    });
        } catch (Throwable t) {
            log("hookClassLoader: " + t);
        }
    }

    // -------------------------------------------------------- shell probing

    private static void hookRuntimeExec() {
        XC_MethodHook execHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                if (param.args == null || param.args.length == 0) {
                    return;
                }
                Object cmd = param.args[0];
                String line = null;
                if (cmd instanceof String) {
                    line = (String) cmd;
                } else if (cmd instanceof String[] && ((String[]) cmd).length > 0) {
                    line = ((String[]) cmd)[0];
                }
                if (line != null && shouldBlockCommand(line)) {
                    logOnce("blocked exec: " + line);
                    param.setThrowable(new IOException(
                            "Cannot run program \"" + line + "\": error=13, Permission denied"));
                }
            }
        };
        try {
            XposedHelpers.findAndHookMethod(Runtime.class, "exec", String.class, execHook);
            XposedHelpers.findAndHookMethod(Runtime.class, "exec", String[].class, execHook);
            XposedHelpers.findAndHookMethod(Runtime.class, "exec", String.class, String[].class, execHook);
            XposedHelpers.findAndHookMethod(Runtime.class, "exec", String[].class, String[].class, execHook);
            XposedHelpers.findAndHookMethod(Runtime.class, "exec", String[].class, String[].class,
                    File.class, execHook);
        } catch (Throwable t) {
            log("hookRuntimeExec: " + t);
        }
        try {
            XposedBridge.hookAllMethods(ProcessBuilder.class, "start", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    ProcessBuilder pb = (ProcessBuilder) param.thisObject;
                    List<String> command = pb.command();
                    if (command != null && !command.isEmpty()
                            && shouldBlockCommand(command.get(0))) {
                        logOnce("blocked process: " + command);
                        param.setThrowable(new IOException(
                                "Cannot run program \"" + command.get(0)
                                        + "\": error=13, Permission denied"));
                    }
                }
            });
        } catch (Throwable t) {
            log("hookProcessBuilder: " + t);
        }
    }

    private static boolean shouldBlockCommand(String cmd) {
        if (cmd == null) {
            return false;
        }
        String c = cmd.trim().toLowerCase(Locale.US);
        if (c.isEmpty()) {
            return false;
        }
        String first = c.split("\\s+")[0];
        if (first.equals("su") || first.endsWith("/su")) {
            return true;
        }
        if (first.equals("which") || first.equals("command") || first.equals("type")) {
            return c.contains("su") || c.contains("magisk");
        }
        return c.contains("magisk")
                || c.contains("frida")
                || c.contains("lsposed")
                || c.contains("xposed");
    }

    // ------------------------------------------------------- package visibility

    /**
     * DANA treats a user-installed app as risk (root manager, cloner, Xposed
     * manager, GPS spoofer, capture tool). No list is maintained here: every
     * non-system package is hidden, so any new tool is invisible automatically.
     * Platform apps and DANA itself stay visible.
     */
    private static final ThreadLocal<Boolean> IN_PM = new ThreadLocal<Boolean>();

    private static void hookPackageManager(ClassLoader cl) {
        try {
            Class<?> apm = XposedHelpers.findClass("android.app.ApplicationPackageManager", cl);
            for (final Method m : apm.getDeclaredMethods()) {
                String name = m.getName();
                if ("getPackageInfo".equals(name) || "getApplicationInfo".equals(name)) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if (Boolean.TRUE.equals(IN_PM.get())
                                    || !calledByDana()
                                    || param.args == null || param.args.length == 0
                                    || !(param.args[0] instanceof String)) {
                                return;
                            }
                            String pkg = (String) param.args[0];
                            if (!isVisible((PackageManager) param.thisObject, pkg)) {
                                logOnce("hidden pkg: " + pkg);
                                param.setThrowable(new PackageManager.NameNotFoundException(pkg));
                            }
                        }
                    });
                } else if ("getInstalledPackages".equals(name)
                        || "getInstalledApplications".equals(name)) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            if (!calledByDana()) {
                                return;
                            }
                            Object result = param.getResult();
                            if (!(result instanceof List)) {
                                return;
                            }
                            List<?> in = (List<?>) result;
                            ArrayList<Object> out = new ArrayList<Object>(in.size());
                            for (Object item : in) {
                                if (isVisibleItem(item)) {
                                    out.add(item);
                                }
                            }
                            if (out.size() != in.size()) {
                                param.setResult(out);
                            }
                        }
                    });
                }
            }
        } catch (Throwable t) {
            log("hookPackageManager: " + t);
        }
    }

    /** True when DANA's own code is on the stack; framework/lib calls pass through. */
    private static boolean calledByDana() {
        for (StackTraceElement e : Thread.currentThread().getStackTrace()) {
            String cls = e.getClassName();
            if (cls.startsWith("id.dana")
                    || cls.startsWith("android.graphics.Brorlend")
                    || cls.startsWith("qhb.")) {
                return true;
            }
            for (String r : RASP_CALLERS) {
                if (cls.equals(r) || cls.startsWith(r + ".")) {
                    return true;
                }
            }
        }
        return false;
    }

    /** Visible = DANA itself or a platform package. Internal lookup bypasses the hook. */
    private static boolean isVisible(PackageManager pm, String pkg) {
        if ("id.dana".equals(pkg)) {
            return true;
        }
        IN_PM.set(Boolean.TRUE);
        try {
            ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
            return (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
        } catch (Throwable t) {
            return false;
        } finally {
            IN_PM.remove();
        }
    }

    private static boolean isVisibleItem(Object item) {
        String pkg = packageNameOf(item);
        if (pkg == null || "id.dana".equals(pkg)) {
            return true;
        }
        try {
            Object ai = item instanceof ApplicationInfo
                    ? item : XposedHelpers.getObjectField(item, "applicationInfo");
            int flags = (Integer) XposedHelpers.getObjectField(ai, "flags");
            return (flags & ApplicationInfo.FLAG_SYSTEM) != 0;
        } catch (Throwable t) {
            return true;
        }
    }

    private static String packageNameOf(Object item) {
        try {
            Object pkg = XposedHelpers.getObjectField(item, "packageName");
            return pkg instanceof String ? (String) pkg : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    // -------------------------------------------------------------------- utils

    private static final Set<String> LOGGED = Collections.synchronizedSet(new HashSet<String>());
    /**
     * Guard classes already hooked, keyed by class identity. The same dex
     * buffer reaches the InMemoryDexClassLoader constructor several times,
     * and the same class name can be defined by more than one loader, so a
     * name-based set would both re-hook and miss copies.
     */
    private static final Set<Class<?>> HOOKED_GUARD = Collections.synchronizedSet(
            Collections.newSetFromMap(new IdentityHashMap<Class<?>, Boolean>()));

    private static void logOnce(String msg) {
        if (LOGGED.add(msg)) {
            log(msg);
        }
    }

    private static void log(String msg) {
        XposedBridge.log(TAG + msg);
    }
}
