package com.jeelsboobz.danabypass;

import java.util.Arrays;
import java.util.List;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class MainHook implements IXposedHookLoadPackage {

    public static final List<String> HOOK_PACKAGES = Arrays.asList("id.dana");

    @Override
    public void handleLoadPackage(final XC_LoadPackage.LoadPackageParam lpparam) {
        if (!HOOK_PACKAGES.contains(lpparam.packageName)) {
            return;
        }
        try {
            BypassHooks.install(lpparam.classLoader);
            XposedBridge.log("[DanaRiskBypass] hooks installed");
        } catch (Throwable t) {
            XposedBridge.log("[DanaRiskBypass] install failed: " + t);
            XposedBridge.log(t);
        }
    }
}
