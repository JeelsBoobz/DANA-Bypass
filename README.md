# DANA Bypass — LSPosed module

Bypass deteksi root/hook/tamper dan paksa update untuk DANA.

- Target: `id.dana` (DANA 2.154.0)
- Module package: `com.jeelsboobz.danabypass`
- Entry: `com.jeelsboobz.danabypass.MainHook`
- Scope: `id.dana` (declared in `res/values/arrays.xml`)

## Detection chain (hasil reversing)

```
DexGuard RASP (dex terenkripsi, didekripsi runtime)
  └─ gwx.e(Object[] objArr)
       ├─ bandingkan objArr[1][0] vs objArr[3][0]
       └─ mismatch = tamper response:
            ├─ alokasi int[] raksasa + index -1  -> OOM / ArrayIndexOutOfBounds
            ├─ bbcx.$$a
            │    ├─ iez (Crashlytics) + RaspUtils.d(UnsafeStatus)
            │    ├─ UnsafeDeviceActivity.show()  ROOTED/TAMPERED/EMULATOR/HOOKED
            │    └─ TelemetrySDK.reportSecurityVerdicts(...)
            └─ hba.d().d(...)  (laporan detail)
  └─ dipanggil dari SendMoneyActivity.onCreate -> gww.a -> gwx.e
```

Sumber sinyal lain:

```
bmvt (DFP config)            -> blocklist paket root/hook/cloner
InstalledRootAppWorker       -> scan & upload paket root ke server
bmhz / SecuritySignalsInfo   -> verdict root/hook/emulator/tamper ke telemetry
bokx.d(Context), avzf         -> cek su path, Build.TAGS, Superuser.apk
Version.getUpdateOption()    -> FORCE / OPTIONAL / NO_UPDATES
BaseActivity.applyUpdateOption() -> dialog paksa update + silent updater
```

Kelas checker (`gwx`/`gww`) didekripsi runtime dari in-memory dex, jadi hook
dipasang saat dex itu dimuat (`InMemoryDexClassLoader`), bukan lewat nama statis.

## Yang di-hook (`BypassHooks.java`)

- **Environment masks**: `File.exists` (su, Magisk, SuperSU, Frida, Xposed,
  LSPosed, Riru, Zygisk, KernelSU, Shamiko), `Runtime.exec`/`ProcessBuilder`
  untuk shell probe, `SystemProperties` (debuggable, verified boot, tags, qemu,
  adb), `Debug.isDebuggerConnected`/`waitingForDebugger`, `Build.TAGS/TYPE`.
- **Package visibility**: `ApplicationPackageManager.getPackageInfo`,
  `getApplicationInfo`, `getInstalledPackages`, `getInstalledApplications`
  difilter dengan blocklist risiko.
- **Classloader**: `loadClass` menyembunyikan `de.robv.android.xposed.*`,
  `org.lsposed.*`, `io.github.libxposed.*`, `com.jeelsboobz.danabypass.*`.
- **DANA telemetry**: verdict `bmhz` dipaksa false, `SecuritySignalsInfo`
  dibersihkan, bridge verdict `TelemetrySDK` diblokir.
- **DANA app checker**: `InstalledRootAppWorker.sendRecordData` dibisukan,
  daftar paket `DanaDfpConfigEntity` dikosongkan.
- **DexGuard RASP**: flag startup dipaksa off; jalur `UnsafeDeviceActivity`
  dan sink `RaspUtils` di-no-op; `gwx.e` dinormalisasi agar checker melihat
  environment cocok; `bbcx.$$a` diblokir.
- **Device utils**: `avzf.isRooted/isEmulator`, `bokx`, flag model `Device`,
  `AOMPDeviceUtils.isRooted`, Crashlytics `CommonUtils.isRooted`.
- **App update**: `Version.getUpdateOption()` dan model `bojm` dipaksa
  `NO_UPDATES`; `BaseActivity.applyUpdateOption()` diblokir.
- **Kill guard**: 5 menit setelah hook terpasang (re-arm tiap verdict),
  `System.exit`, `Runtime.exit/halt`, `Process.killProcess(self)`, dan
  `Activity.finishAffinity` ditahan.

## Build

Android Studio / Gradle: buka folder ini, jalankan `:app:assembleRelease`.
`app/build.gradle` memakai `compileSdk 33`, `minSdk 26`, Xposed API 82.

CI: `.github/workflows/release.yml` (JDK 11, `./gradlew :app:assembleRelease`,
upload APK ke GitHub Release).

## Install

```sh
su -c 'pm install -r /sdcard/DanaBypass_v1.0.apk'
```

Lalu di LSPosed Manager:

1. Aktifkan module **DANA Bypass**.
2. Scope: centang **DANA** (`id.dana`).
3. Force stop DANA, buka lagi.

## Verifikasi

```sh
logcat -s LSPosed-Bridge | grep DanaBypass
```

Harus muncul `hooks installed` plus satu baris per surface yang dinetralkan.
Kalau ada hook yang gagal, nama class-nya dicatat dan perlu re-check ke APK
DANA versi baru.

## Batasan

- Hanya enforcement lokal dan sinyal yang terlihat dari Java. Checker native
  Turing/SecurityGuard/DexGuard tetap menghitung token sendiri; skor risiko
  server-side tetap bisa bereaksi terhadap attestation hardware dan sinyal
  native.
- Risk token Turing tidak dipalsukan (palsu = gagal validasi server).
- Play Integrity / key attestation tidak disentuh.
- Nama kelas obfuscated (`bmhz`, `bmvt`, `wsk`, `bokx`, `avzf`, `gwx`, ...)
  spesifik versi; setiap update DANA perlu verifikasi ulang.
