# DANA Risk Bypass — LSPosed module

Bypass deteksi root/hook/tamper dan paksa update untuk DANA.
- Module package: `com.jeelsboobz.danabypass`
- Entry: `com.jeelsboobz.danabypass.MainHook`
- Scope: `id.dana` (declared in `res/values/arrays.xml`)
- Tested: DANA 2.155.0, versionCode 21550009

## Prinsip

Satu-satunya yang stabil antar build:

1. **Nama milik DANA sendiri** — `id.dana.onboarding.unsafe.*`,
   `id.dana.util.RaspUtils`, `id.dana.domain.*`, `id.dana.telemetrysdk.*`.
   Package dan nama class ini tidak diobfuscate.
2. **Nama method framework** — `startActivity`, `execStartActivity`,
   `loadClass`, `File.exists`, `SecuritySignalsInfo` builder, dst.
3. **String resource** — `unsafe_status`, `featureDexguard*Check`,
   `applyUpdateOption`.
4. **Shape kode** — interface satu method, perbandingan `int[]`, field
   `AtomicBoolean`, constructor ber-`List`.

Nama acak (`bfsr`, `bnga`, `bpig`, `gxv`, ...) berubah tiap build. Selalu
turun dari anchor stabil ke kelas acak, bukan sebaliknya.

## Permukaan proteksi

```
DexGuard RASP — dex tambahan dienkripsi di disk, didekripsi saat runtime,
dimuat lewat InMemoryDexClassLoader (build acuan: 18 dex, 6 unik).

  InMemoryDexClassLoader(ByteBuffer)
    └─ guard callback: kelas implements interface satu method a(Object[])
         ├─ payload Object[]: string + beberapa token int
         ├─ tiap callback bandingkan satu pasangan token,
         │  mis. objArr[3][0] vs objArr[1][0]
         └─ mismatch = tamper response:
              ├─ laporan detail lewat hao.a().d(...) / e(...)
              ├─ crash proses: Toast.makeText(null, 1/(x%2))
              │    -> ArithmeticException: divide by zero
              └─ UnsafeDeviceActivity ROOTED/TAMPERED/EMULATOR/HOOKED
    └─ thread periodik memicu ulang callback (~10 detik)

Enforcement:
  RaspUtils.e(UnsafeStatus)        -> sink verdict
  kelas RASP (build acuan: bfsr)   -> Intent reflektif ke UnsafeDeviceActivity
  kelas lain (bpqx/aufj/yth/aakn)  -> bangun Intent UnsafeDeviceActivity
  bnga (AtomicBoolean root/hook/tamper/emulator)
    └─ SecuritySignalsInfo         -> verdict ke TelemetrySDK

Sinyal lain:
  StartupConfig.getFeatureDexguard{Root,Hook,Tamper}Check  -> flag server
  DanaDfpConfigEntity              -> blocklist paket root/hook/cloner
  InstalledRootAppWorker           -> scan & upload paket root ke server
  avzf / awfh / bokx               -> cek su path, Build.TAGS, Superuser.apk
  Version.getUpdateOption()        -> FORCE / OPTIONAL / NO_UPDATES
  BaseActivity.applyUpdateOption() -> dialog paksa update + silent updater
```

## Yang di-hook (`BypassHooks.java`)

- **Environment masks**: `File.exists` (su, Magisk, SuperSU, Frida, Xposed,
  LSPosed, Riru, Zygisk, KernelSU, Shamiko), `Runtime.exec`/`ProcessBuilder`
  untuk shell probe, `SystemProperties` (debuggable, verified boot, tags, qemu,
  adb), `Debug.isDebuggerConnected`/`waitingForDebugger`, `Build.TAGS/TYPE`.
- **Package visibility**: `ApplicationPackageManager.getPackageInfo`,
  `getApplicationInfo`, `getInstalledPackages`, `getInstalledApplications`
  menyembunyikan semua paket non-system. Hanya paket platform dan `id.dana`
  yang terlihat, jadi root manager/cloner/Xposed/GPS spoofer baru otomatis
  tersembunyi tanpa daftar manual.
- **Classloader**: `loadClass` menyembunyikan `de.robv.android.xposed.*`,
  `org.lsposed.*`, `io.github.libxposed.*`, `com.jeelsboobz.danabypass.*`.
- **Telemetry**: kelas flag verdict (build acuan: `bnga`) dinolkan,
  `SecuritySignalsInfo` dibersihkan: setiap argumen boolean di constructor
  dipaksa `false`.
- **App checker**: `InstalledRootAppWorker.sendRecordData` dibisukan, daftar
  paket `DanaDfpConfigEntity` dikosongkan.
- **DexGuard RASP**: flag startup dipaksa off; `UnsafeDeviceActivity` dan sink
  `RaspUtils` di-no-op; tiap `InMemoryDexClassLoader` dipindai, semua kelas
  guard (interface satu metode `a(Object[])`, mis. `gxv`/`gwm.b`/`gwv.a`)
  di-hook dan token int di payload disamakan, sehingga setiap pasangan token
  yang dibandingkan cocok dan thread periodik tidak crash/report. Hook dipasang
  by shape, bukan by name.
- **Launch guard**: `startActivity`/`execStartActivity` pada `Activity`,
  `ContextWrapper`, `ContextImpl`, `Instrumentation` mencegat Intent yang
  menargetkan `id.dana.onboarding.unsafe.UnsafeDeviceActivity` — menutup jalur
  Intent reflektif yang tidak lewat `show()`. Backstop `finish()` di `onCreate`
  activity itu.
- **Device utils**: `avzf.isRooted/isEmulator`, `bokx`, flag model `Device`,
  `AOMPDeviceUtils.isRooted`, Crashlytics `CommonUtils.isRooted`, helper
  Alipay security SDK, flag root `ARiver` (mini-program/H5).
- **App update**: `Version.getUpdateOption()`, model update (build acuan:
  `bpig`), dan `BaseActivity.applyUpdateOption()` dipaksa `NO_UPDATES`.

---

# Analisa

## 0. Ambil APK dan versi

```sh
su -c 'dumpsys package id.dana | grep -E "versionName|versionCode"'
su -c 'pm path id.dana'
```

Split ada di `/data/app/~~*/id.dana-*/`. Salin semua keluar:

```sh
su -c 'for p in $(pm path id.dana | sed "s/package://"); do
         cp "$p" /data/local/tmp/$(basename "$p"); done'
```

Decompile per APK (jangan digabung; grep lintas folder lebih aman):

```sh
mkdir -p /data/local/tmp/dana && cd /data/local/tmp/dana
for apk in /data/local/tmp/*.apk; do
  apktool d -f -r -o "out_$(basename "${apk%.apk}")" "$apk"
done
```

Semua grep di bawah memakai `out_*/smali*/` supaya kena semua split.
`jadx -d jadx_out base.apk` kalau butuh Java yang lebih enak dibaca.

## 1. Peta anchor

| Surface | Anchor stabil | Yang dicari di sekitarnya |
|---|---|---|
| Block screen | `id.dana.onboarding.unsafe.UnsafeDeviceActivity` + `$UnsafeStatus` + string `unsafe_status` | `show(...)`, `Companion.a(...)`, pembangun `Intent`, `onCreate` |
| Verdict sink | `id.dana.util.RaspUtils` | method dengan **satu param `UnsafeStatus`** — nama method acak, tipe tidak |
| Guard flags server | `id.dana.domain.featureconfig.model.StartupConfig` | getter `getFeatureDexguard{Root,Hook,Tamper}Check` → `Boolean` |
| Enforcement caller | grep class block screen | file yang juga punya `Landroid/content/Intent;` dan `Ljava/lang/reflect/Method;` |
| Verdict flags | `id.dana.telemetrysdk.model.SecuritySignalsInfo` | builder-nya; kelas yang dipanggil untuk isi boolean |
| DFP checker | `id.dana.trust.fingerprint.dfp.config.model.DanaDfpConfigEntity` | field `appList:Ljava/util/List;`, constructor |
| Root worker | `id.dana.backgroundwork.InstalledRootAppWorker` | method yang menerima `List` (upload paket) |
| Update model | `id.dana.core.base.baseclasses.BaseActivity.applyUpdateOption(<model>)` | tipe param = kelas model; getter yang return `AppUpdateOption` |
| Update sumber | `id.dana.domain.version.Version.getUpdateOption` + `Version$UpdateOption` | `FORCE`/`OPTIONAL`/`NO_UPDATES` |

## 2. Dari anchor ke kelas acak

### a) Block screen dan semua pemanggilnya

```sh
grep -rn "Lid/dana/onboarding/unsafe/UnsafeDeviceActivity;" out_*/smali*/ \
  | cut -d: -f1 | sort -u
```

Yang penting: file yang **juga** berisi Intent + reflection — itu pembangun
Intent manual yang tidak lewat `show()`:

```sh
for f in $(grep -rl "Lid/dana/onboarding/unsafe/UnsafeDeviceActivity;" out_*/smali*/); do
  grep -q "Landroid/content/Intent;" "$f" && grep -q "Ljava/lang/reflect/Method;" "$f" && echo "$f"
done
```

Jumlah dan nama pemanggil bisa berubah tiap build. Jangan kejar satu per satu —
launch guard di framework menangkap semuanya; recipe ini untuk konfirmasi jalur
masih ada.

### b) Sink verdict

```sh
grep -rn "Lid/dana/util/RaspUtils;->" out_*/smali*/
```

Hook method dengan descriptor
`(Lid/dana/onboarding/unsafe/UnsafeDeviceActivity$UnsafeStatus;)V`.
Nama method jangan dipakai sebagai kunci.

### c) Flag verdict ke telemetry

```sh
grep -rln "SecuritySignalsInfo" out_*/smali*/
```

Buka builder (`buildSecuritySignalsInfo`), lihat kelas apa yang dipanggil untuk
tiap boolean. Kandidat punya banyak `AtomicBoolean` statis:

```sh
grep -rl "Ljava/util/concurrent/atomic/AtomicBoolean;" out_*/smali*/ \
  | xargs grep -l "SecuritySignalsInfo\|InitRequest\|UpdateTokenRequest" 2>/dev/null
```

Hook by shape: getter `()Ljava/lang/Boolean;` → `Boolean.FALSE`; method `()V`
→ no-op. Jangan hardcode nama kelas.

### d) Model update

```sh
grep -rn "applyUpdateOption" out_*/smali*/
```

Descriptor param memberi nama kelas model. Konfirmasi dengan kelas yang punya
field `AppUpdateOption` dan getter yang me-return-nya:

```sh
grep -rn "Lid/dana/utils/appupdate/AppUpdateOption;" out_*/smali*/
```

Hook getter → `NO_UPDATES`, ditambah `Version.getUpdateOption` dan
`BaseActivity.applyUpdateOption` sebagai lapisan lain.

### e) DFP dan root worker

```sh
grep -rn "DanaDfpConfigEntity" out_*/smali*/ | grep -v "model/DanaDfpConfigEntity"
grep -rn "InstalledRootAppWorker" out_*/smali*/ | head
```

Entity: kosongkan argumen `List` di constructor. Worker: no-op method yang
menerima `List` (nama bisa berubah, tipe tidak).

## 3. Guard callback DexGuard (tidak ada di APK)

Kelas guard hanya ada di memori. Frida tidak bisa (anti-debug DANA), jadi pakai
probe Xposed sementara di module ini:

```java
// probe sementara — jangan ikut release
Class<?> imdcl = XposedHelpers.findClass(
        "dalvik.system.InMemoryDexClassLoader", cl);
XposedBridge.hookAllConstructors(imdcl, new XC_MethodHook() {
    @Override protected void afterHookedMethod(MethodHookParam p) {
        Object a = p.args[0];
        if (a instanceof ByteBuffer) {
            write((ByteBuffer) a);
        } else if (a instanceof ByteBuffer[]) {
            for (ByteBuffer b : (ByteBuffer[]) a) write(b);
        }
    }
});
```

```java
private static int seq;
private static void write(ByteBuffer b) {
    ByteBuffer d = b.duplicate();
    byte[] buf = new byte[d.remaining()];
    d.get(buf);
    File dir = new File("/data/data/id.dana/cache/danadiag");
    dir.mkdirs();
    try (FileOutputStream o = new FileOutputStream(
            new File(dir, "d" + (seq++) + ".dex"))) {
        o.write(buf);
    } catch (Throwable ignored) {
    }
}
```

Ambil hasilnya:

```sh
su -c 'chmod -R 777 /data/data/id.dana/cache/danadiag'
su -c 'cp -r /data/data/id.dana/cache/danadiag /sdcard/danadump'
jadx -d jadx_guard /sdcard/danadump/*.dex
```

Cari shape, bukan nama:

```sh
grep -rn "void a(Object\[\]" jadx_guard | head
grep -rn "int\[\]) objArr\[" jadx_guard | head
```

Ciri callback guard:

- implements interface dengan tepat satu method `void a(Object[])`;
- body membandingkan dua token int, mis.
  `int i = ((int[]) objArr[3])[0]; int i2 = ((int[]) objArr[1])[0];`;
- mismatch → laporan `hao.a().d(...)`, crash `Toast.makeText(null, x/(y%2))`,
  atau `UnsafeDeviceActivity`;
- dipanggil ulang thread periodik.

Hook: semua kelas yang implements interface itu; samakan semua token int di
payload (module menyamakan ke nilai token pertama). Jangan `setResult(null)` —
body tetap harus jalan supaya state internal tetap valid. Token di build
ber-hook memang berbeda; itu kondisi normal, bukan tanda rusak.

Alternatif yang lebih murah (belum dipakai): hook
`dalvik.system.BaseDexClassLoader.loadClass`, filter `thisObject` yang
`InMemoryDexClassLoader`, lalu shape-check hasilnya. Menghindari memuat semua
kelas dex lebih awal, tapi belum diverifikasi untuk build ini.

## 4. Verifikasi runtime

```sh
su -c 'logcat -c'
su -c 'am force-stop id.dana'
su -c 'monkey -p id.dana -c android.intent.category.LAUNCHER 1'
sleep 30
su -c 'logcat -d' | grep 'DanaRiskBypass]'
su -c 'logcat -d -b crash | tail'
```

| Log line | Arti kalau **tidak** muncul |
|---|---|
| `DexGuard runtime loader hook installed` | DexGuard ganti mekanisme load (bukan `InMemoryDexClassLoader`). Cek `grep -rn InMemoryDexClassLoader` di dump. |
| `DexGuard callback guarded: <kelas>` | Shape guard berubah, atau kelas belum ter-load saat scan. Bandingkan dengan hasil jadx. |
| `DexGuard payload <kelas>: ...` | Pasangan token berbeda, dipaksa sama. Normal. Kalau muncul tanpa `guarded`, hook guard meleset. |
| `DexGuard startup flags forced off` | Model `StartupConfig` / nama getter berubah. |
| `RaspUtils verdict sink blocked` | Class atau `UnsafeStatus` berubah. |
| `UnsafeDeviceActivity entry points blocked` | `show`/`Companion` berubah nama. |
| `UnsafeDeviceActivity launch guard installed on N methods` | Signature `startActivity` framework berubah (jarang). |
| `UnsafeDeviceActivity start dropped: startActivity` | Jalur reflektif mencoba tampil dan dicegat. |
| `UnsafeDeviceActivity launched, status=...` | Ada jalur lain lolos ke `onCreate`; backstop `finish()` menutup. Selidiki jalurnya. |
| `version update option ... -> NO_UPDATES` / model update forced / `BaseActivity update dialog blocked` | Rantai update berubah; ulangi recipe 2d. |

Kriteria lulus: proses hidup >60 detik, `logcat -b crash` kosong, tidak ada
`status=ROOTED/TAMPERED/HOOKED/EMULATOR`, layar utama terbuka.

## 5. Jebakan umum

- Hook `findClass` tidak melihat kelas guard: DANA memanggil `loadClass`
  langsung pada loader in-memory, dan `findClass` hanya menerima miss kelas
  dari dex lain.
- `setResult(null)` pada string decryptor merusak `Class.forName` berikutnya →
  NPE. Untuk callback guard, ubah payload, jangan blokir method.
- Nama method di kelas DANA bisa berubah; kunci hook ke tipe parameter atau
  kelas stabil.
- `XposedHelpers.findClassIfExists` yang null tidak melempar error — hook-nya
  hilang tanpa jejak. Selalu cocokkan dengan tabel verifikasi, jangan asumsi.
- `pm install -r` bisa mengosongkan scope LSPosed. Kalau hook tidak muncul sama
  sekali, cek `modules_state`/`scope`, bukan kode.
- Scan guard memuat semua kelas in-memory lebih awal; static initializer jalan
  di luar urutan normal DANA. Uji ulang tiap update.

## Build

Android Studio / Gradle: buka folder ini, jalankan `:app:assembleRelease`.
`app/build.gradle` memakai `compileSdk 33`, `minSdk 26`, Xposed API 82.

Tanpa Gradle (on-device): `javac` ke `classes/`, `d8` ke `classes.dex`,
masukkan ke APK module, `zipalign`, lalu `apksigner`.

CI: `.github/workflows/release.yml` (JDK 11, `./gradlew :app:assembleRelease`,
upload APK ke GitHub Release).

## Install

```sh
su -c 'pm install -r DanaRiskBypass_v1.1.apk'
```

Lalu di LSPosed Manager:

1. Aktifkan module **DANA Risk Bypass**.
2. Scope: centang **DANA** (`id.dana`).
3. Force stop DANA, buka lagi.

## Batasan

- Hanya enforcement lokal dan sinyal yang terlihat dari Java. Checker native
  Turing/SecurityGuard/DexGuard tetap menghitung token sendiri; skor risiko
  server-side tetap bisa bereaksi terhadap attestation hardware dan sinyal
  native.
- Risk token Turing tidak dipalsukan (palsu = gagal validasi server).
- Play Integrity / key attestation tidak disentuh.
- Guard callback hanya ada di memori; tanpa probe dump, build baru tidak bisa
  dianalisa secara statis.
