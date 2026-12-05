package com.jeelsboobz.danabypass;

import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Debug;
import android.os.Process;
import android.os.SystemClock;

import java.io.File;
import java.io.IOException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

/**
 * DANA 2.154.0 (id.dana) environment bypass.
 *
 * Detection surfaces handled:
 *  - installed package blocklists (Magisk, LSPosed, Shamiko, Xposed, cloners, capture apps)
 *  - su / Magisk / Frida / Xposed file paths and shell probes
 *  - system properties (debuggable, verified boot, tags, qemu, adb)
 *  - debugger state and hooking-framework classes on the classloader
 *  - DANA telemetry verdicts (root/hook/emulator/tamper) reported to the server
 *  - DANA's installed-root-app worker (WorkManager) reporting
 *  - DANA DFP app-checker package list
 *  - Alipay security SDK root/emulator helpers
 *
 * Strategy: hide the environment from every generic probe, force every
 * reported verdict to false, and keep a short kill guard armed in case a
 * verdict still reaches finishAffinity / killProcess / System.exit.
 */
public final class BypassHooks {

    private static final String TAG = "[DanaBypass] ";

    /** loader of this module, used to avoid hiding our own classes from ourselves */
    private static ClassLoader sModuleLoader;

    /** kill guard window, ms */
    private static final long KILL_GUARD_MS = 300000L;
    private static volatile long sKillGuardUntil = 0L;

    private static final Set<String> RISK_PACKAGES = new HashSet<String>(Arrays.asList(
            // DANA's own blocklist (classes2.dex, bmvt)
            "com.topjohnwu.magisk",
            "eu.chainfire.supersu",
            "com.kingoapp.root",
            "com.kingroot.kinguser",
            "com.saurik.Cydia",
            "org.coolstar.SileoStore",
            "xyz.willy.Zebra",
            "com.pwn20wnd.unc0ver",
            "org.lsposed.magisk.shamiko",
            "me.gm.cleaner.hidemyapplist",
            "de.robv.android.xposed.installer",
            "org.lsposed.manager",
            "com.saurik.substrate",
            "io.virtualapp",
            "com.lody.virtual",
            "com.lbe.parallel.intl",
            "com.excelliance.dualaid",
            "com.applisto.appcloner",
            "com.suyu.gomultiple",
            "com.bluestacks.launcher",
            "com.bignox.app",
            "com.genymotion.genyd",
            "com.ldmnq.laodong",
            "com.lexa.fakegps",
            "com.gsm.jkjm",
            "com.guoshi.httpcanary",
            "app.greyshirts.sslcapture",
            // extra root managers / hiders
            "io.github.huskydg.magisk",
            "io.github.vvb2060.magisk",
            "com.noshufou.android.su",
            "com.noshufou.android.su.elite",
            "com.koushikdutta.superuser",
            "com.thirdparty.superuser",
            "com.yellowes.su",
            "me.weishu.kernelsu",
            "me.weishu.kernelsu.next",
            "com.rifsxd.kernelsu",
            "com.rifsxd.ksunext",
            "com.devadvance.rootcloak",
            "com.devadvance.rootcloakplus",
            "com.formyhm.hideroot",
            "com.formyhm.hiderootpremium",
            "com.amphoras.hidemyroot",
            "com.amphoras.hidemyrootadfree",
            "com.slcatlols.hidemyroot",
            "org.meowcat.edxposed.manager",
            "io.github.lsposed.manager",
            // this module
            "com.jeelsboobz.danabypass"
    ));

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
        hookKillGuard(cl);
        armKillGuard();
        hookDexguardBridge(cl);
        hookDexLoading(cl);
        hookDanaTelemetry(cl);
        hookDanaInstalledApps(cl);
        hookDanaRaspConfig(cl);
        hookDanaRaspEnforcement(cl);
        hookDanaUpdate(cl);
        hookDeviceUtils(cl);
        hookAlipaySecurity(cl);
        log("hooks installed");
    }

    // ------------------------------------------------------- DANA verdicts

    /**
     * bmhz holds the root/hook/emulator/tamper verdict flags that feed
     * SecuritySignalsInfo and the DFP telemetry payload. Force everything false
     * and swallow the CSV setter used by the native bridge.
     */
    private static void hookDanaTelemetry(ClassLoader cl) {
        try {
            Class<?> verdicts = XposedHelpers.findClassIfExists("bmhz", cl);
            if (verdicts != null) {
                XC_MethodHook swallow = new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        param.setResult(null);
                    }
                };
                for (String setter : new String[]{"g", "i", "n", "j", "f"}) {
                    XposedBridge.hookAllMethods(verdicts, setter, swallow);
                }
                XC_MethodHook forceFalse = new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        if (Boolean.class.equals(((Method) param.method).getReturnType())
                                || Boolean.TYPE.equals(((Method) param.method).getReturnType())) {
                            param.setResult(Boolean.FALSE);
                        }
                    }
                };
                for (String getter : new String[]{"a", "b", "c", "d", "e"}) {
                    XposedBridge.hookAllMethods(verdicts, getter, forceFalse);
                }
                for (Method m : verdicts.getDeclaredMethods()) {
                    if ("d".equals(m.getName()) && m.getParameterTypes().length == 1
                            && m.getParameterTypes()[0] == String.class) {
                        XposedBridge.hookMethod(m, swallow);
                    }
                }
                log("bmhz verdicts neutralized");
            }
        } catch (Throwable t) {
            log("hookDanaTelemetry bmhz: " + t);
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

        try {
            Class<?> telemetry = XposedHelpers.findClassIfExists("bmhn", cl);
            if (telemetry != null) {
                for (Method m : telemetry.getDeclaredMethods()) {
                    if (countBooleanParams(m) >= 5) {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) {
                                param.setResult(null);
                            }
                        });
                        log("TelemetrySDK verdict bridge blocked: " + m.getName());
                    }
                }
            }
        } catch (Throwable t) {
            log("hookDanaTelemetry report: " + t);
        }
    }

    private static int countBooleanParams(Method m) {
        int n = 0;
        for (Class<?> c : m.getParameterTypes()) {
            if (c == Boolean.class || c == Boolean.TYPE) {
                n++;
            }
        }
        return n;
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
     * featureDexguard{Root,Hook,Tamper}Check, and SplitConfigEntityData
     * exposes them as Rx Observables. Force all of them off.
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

        try {
            Class<?> split = XposedHelpers.findClassIfExists("wsk", cl);
            Class<?> observable = XposedHelpers.findClassIfExists("io.reactivex.Observable", cl);
            if (split == null || observable == null) {
                return;
            }
            final Method just = observable.getMethod("just", Object.class);
            for (String name : new String[]{
                    "isDexguardRootCheckEnable",
                    "isDexguardHookCheckEnable",
                    "isDexguardTamperCheckEnable"}) {
                try {
                    XposedBridge.hookAllMethods(split, name, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                param.setResult(just.invoke(null, Boolean.FALSE));
                            } catch (Throwable ignored) {
                            }
                        }
                    });
                } catch (Throwable ignored) {
                }
            }
            log("DexGuard split config flags forced off");
        } catch (Throwable t) {
            log("hookDanaRaspConfig split: " + t);
        }
    }

    /**
     * DexGuard RASP enforcement sink: UnsafeDeviceActivity.show(Application,
     * UnsafeStatus) and its Companion both launch the block screen, while
     * RaspUtils.d(UnsafeStatus) records the verdict. Neutralize all three.
     */
    private static void hookDanaRaspEnforcement(ClassLoader cl) {
        XC_MethodHook noop = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                armKillGuard();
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
                                                    "unsafe_status") + stackBrief());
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
                    if ("d".equals(m.getName()) && params.length == 1 && params[0] == status) {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) {
                                armKillGuard();
                                String verdict = String.valueOf(param.args[0]);
                                try {
                                    verdict = String.valueOf(XposedHelpers.callMethod(
                                            param.args[0], "getStatus"));
                                } catch (Throwable ignored) {
                                }
                                log("RASP verdict: " + verdict + stackBrief());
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
     * bbcx.$$a is DANA's real RASP reporter: it logs the verdict to
     * Crashlytics, launches UnsafeDeviceActivity, feeds the telemetry SDK and
     * calls the status sink. Block it as a second line of defense behind the
     * gwx normalization.
     */
    private static void hookDexguardBridge(ClassLoader cl) {
        try {
            Class<?> rasp = XposedHelpers.findClassIfExists("bbcx", cl);
            if (rasp != null) {
                XposedBridge.hookAllMethods(rasp, "$$a", new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        armKillGuard();
                        logOnce("bbcx.$$a blocked");
                        param.setResult(null);
                    }
                });
                log("bbcx RASP reporter blocked");
            }
        } catch (Throwable t) {
            log("hookDexguardBridge bbcx: " + t);
        }
    }

    /**
     * DexGuard decrypts its runtime classes from an in-memory dex. Hook
     * gwx as soon as the dex is loaded so its tamper callback can be
     * normalized before any check runs.
     */
    private static void hookDexLoading(ClassLoader cl) {
        try {
            Class<?> imdcl = XposedHelpers.findClassIfExists(
                    "dalvik.system.InMemoryDexClassLoader", cl);
            if (imdcl != null) {
                XposedBridge.hookAllConstructors(imdcl, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        if (!(param.thisObject instanceof ClassLoader)) {
                            return;
                        }
                        ClassLoader loader = (ClassLoader) param.thisObject;
                        for (String name : new String[]{"gwx"}) {
                            try {
                                inspectDecryptedClass(loader.loadClass(name));
                            } catch (ClassNotFoundException ignored) {
                            } catch (Throwable t) {
                                log("decrypted load " + name + ": " + t);
                            }
                        }
                    }
                });
                log("InMemoryDexClassLoader hook installed");
            }
        } catch (Throwable t) {
            log("hookDexLoading: " + t);
        }
    }


    /**
     * Forced-update flow: the server config yields valid/latest versions,
     * Version.getUpdateOption() returns FORCE/OPTIONAL/NO_UPDATES, bojs maps it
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
            Class<?> model = XposedHelpers.findClassIfExists("bojm", cl);
            Class<?> appOption = XposedHelpers.findClassIfExists(
                    "id.dana.utils.appupdate.AppUpdateOption", cl);
            if (model != null && appOption != null) {
                final Object noUpdates = XposedHelpers.getStaticObjectField(appOption, "NO_UPDATES");
                for (final Method m : model.getDeclaredMethods()) {
                    if (m.getParameterTypes().length == 0 && m.getReturnType() == appOption) {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                param.setResult(noUpdates);
                            }
                        });
                    }
                }
                log("AppUpdateOption model forced NO_UPDATES");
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

    private static void inspectDecryptedClass(Class<?> loaded) {
        if ("gwx".equals(loaded.getName())) {
            hookDecryptedClass(loaded);
        }
    }

    private static final Set<String> HOOKED_DECRYPTED = Collections.synchronizedSet(new HashSet<String>());

    /**
     * gwx.e is DexGuard's tamper callback: it compares two values and, on a
     * mismatch, runs its self-destruct (huge int[] allocation, index -1,
     * verdict reporting, UnsafeDeviceActivity). Normalize the comparison so
     * the checker sees a matching environment.
     */
    private static void hookDecryptedClass(final Class<?> cls) {
        if (!HOOKED_DECRYPTED.add(cls.getName())) {
            return;
        }
        log("decrypted class loaded: " + cls.getName());
        for (final Method m : cls.getDeclaredMethods()) {
            if (!"e".equals(m.getName())) {
                continue;
            }
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        Object[] arr = param.args != null && param.args.length > 0
                                && param.args[0] instanceof Object[]
                                ? (Object[]) param.args[0] : null;
                        if (arr != null && arr.length > 3
                                && arr[1] instanceof int[] && arr[3] instanceof int[]) {
                            ((int[]) arr[3])[0] = ((int[]) arr[1])[0];
                            logOnce("gwx#e verdict normalized");
                            return;
                        }
                        logOnce("gwx#e blocked (unexpected args)");
                        param.setResult(null);
                    }
                });
            } catch (Throwable ignored) {
            }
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

    private static void hookPackageManager(ClassLoader cl) {
        try {
            Class<?> apm = XposedHelpers.findClass("android.app.ApplicationPackageManager", cl);
            for (final Method m : apm.getDeclaredMethods()) {
                String name = m.getName();
                if ("getPackageInfo".equals(name) || "getApplicationInfo".equals(name)) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if (param.args == null || param.args.length == 0
                                    || !(param.args[0] instanceof String)) {
                                return;
                            }
                            String pkg = (String) param.args[0];
                            if (RISK_PACKAGES.contains(pkg)) {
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
                            Object result = param.getResult();
                            if (!(result instanceof List)) {
                                return;
                            }
                            List<?> in = (List<?>) result;
                            ArrayList<Object> out = new ArrayList<Object>(in.size());
                            for (Object item : in) {
                                String pkg = packageNameOf(item);
                                if (pkg == null || !RISK_PACKAGES.contains(pkg)) {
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

    private static String packageNameOf(Object item) {
        try {
            Object pkg = XposedHelpers.getObjectField(item, "packageName");
            return pkg instanceof String ? (String) pkg : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    // --------------------------------------------------------------- kill guard

    private static void hookKillGuard(ClassLoader cl) {
        XC_MethodHook guard = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (isKillGuarded()) {
                    param.setResult(null);
                }
            }
        };
        try {
            XposedHelpers.findAndHookMethod(System.class, "exit", int.class, guard);
        } catch (Throwable t) {
            log("System.exit: " + t);
        }
        try {
            XposedHelpers.findAndHookMethod(Runtime.class, "exit", int.class, guard);
        } catch (Throwable t) {
            log("Runtime.exit: " + t);
        }
        try {
            XposedHelpers.findAndHookMethod(Runtime.class, "halt", int.class, guard);
        } catch (Throwable t) {
            log("Runtime.halt: " + t);
        }
        try {
            XposedHelpers.findAndHookMethod(Process.class, "killProcess", int.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if (isKillGuarded()
                                    && ((Integer) param.args[0]) == Process.myPid()) {
                                param.setResult(null);
                            }
                        }
                    });
        } catch (Throwable t) {
            log("Process.killProcess: " + t);
        }
        try {
            Class<?> activity = XposedHelpers.findClass("android.app.Activity", cl);
            XposedBridge.hookAllMethods(activity, "finishAffinity", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (isKillGuarded()) {
                        param.setResult(null);
                    }
                }
            });
        } catch (Throwable t) {
            log("finishAffinity: " + t);
        }
    }

    static void armKillGuard() {
        boolean wasArmed = isKillGuarded();
        sKillGuardUntil = SystemClock.elapsedRealtime() + KILL_GUARD_MS;
        if (!wasArmed) {
            log("kill guard armed");
        }
    }

    private static boolean isKillGuarded() {
        return SystemClock.elapsedRealtime() < sKillGuardUntil;
    }

    // -------------------------------------------------------------------- utils

    private static final Set<String> LOGGED = Collections.synchronizedSet(new HashSet<String>());

    private static String stackBrief() {
        StringBuilder sb = new StringBuilder();
        int n = 0;
        for (StackTraceElement e : Thread.currentThread().getStackTrace()) {
            if (e.getClassName().startsWith("com.jeelsboobz.danabypass")) {
                continue;
            }
            sb.append("\n  at ").append(e);
            if (++n >= 14) {
                break;
            }
        }
        return sb.toString();
    }

    private static void logOnce(String msg) {
        if (LOGGED.add(msg)) {
            log(msg);
        }
    }

    private static void log(String msg) {
        XposedBridge.log(TAG + msg);
    }
}
