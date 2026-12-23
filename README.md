# linepay-root-vguard-bypass

讓 LINE Pay 不再因為 root 跳「裝置不安全」。Zygisk 模組(ReZygisk / KernelSU,arm64)。

涵蓋兩個入口(都用同一套 V-Key vGuard,`libvosWrapperEx.so` 位元組完全相同):
- **LINE Pay** 獨立 app(`com.linepaytw.upay`)
- **LINE** app(`jp.naver.line.android`)→ 錢包 → LINE Pay

完整逆向分析見 `docs/VGUARD_ANALYSIS.md`。

![screenshot](docs/screenshot.png)

---

## 一句話原理

vGuard 所有 root/hook 偵測最後都呼叫**同一個回報函式** `sub_606B8(bit)` 把威脅 bit 寫進
bitmask。模組 inline-hook 這個函式,讓它**什麼都不報**(不設 bit、不升級、順手清空 bitmask)。
不管哪條檢查、用什麼手段,全部在這裡被吞掉。

```c
sub_606B8(int bit)   @ 0x606B8
    *(uint32_t*)*qword_FA0B8 |= (1 << bit);   // mask 指標在 0xFA0B8
    sub_59124(<severity>);                    // 升級嚴重度
```

## 關鍵發現(為什麼是這樣打)

1. **檢查跑在 app zygote**(`com.linepaytw.upay_zygote`),不是 main process。
   zygote 跑完把 bit 寫進 bitmask,fork 出的 main / isolated 子進程用 COW 繼承。
   → 模組必須 arm **所有** nice_name 含 `com.linepaytw.upay` 的進程(含 zygote),只打 main 太晚。
2. **vGuard 用 raw syscall**(`svc #0`)存取 `/sys/fs/selinux/`,繞過 libc。
   → hook libc `open`/`read`/`write` 攔不到;只能 hook vGuard 自己的函式。
3. 這台實際觸發的三條(都設 bit 5):
   - `sub_A8394` — KernelSU `u:r:ksu:s0` domain
   - `sub_99B90` — KSU sepolicy `zygote→adb_data_file`
   - `sub_8C958` — Xposed/Vector `xposed_*` type
   (這些是 SELinux policy 指紋,umount/maps/mountinfo 藏不掉;詳見分析文件。)

---

## 怎麼修(LINE Pay 更新後偵測又出現時)

offset 是寫死在 `src/main/cpp/module.cpp`,對應**這一版** `libvosWrapperEx.so`。
app 更新換了那個 .so,offset 會跑掉 → guard 偵測到 prologue 不符就**fail-open**(略過 hook、
顯示警告,但**不會 crash**)。logcat `VGB` 會印 `GUARD MISMATCH`。修法:

1. 從手機拉出新的 lib:
   ```sh
   adb shell 'su -c "cat /data/app/*/com.linepaytw.upay*/split_config.arm64_v8a.apk"' > base.apk  # 或直接 adb pull apk
   unzip -o <apk> lib/arm64-v8a/libvosWrapperEx.so
   ```
2. 丟進 IDA,找 `sub_606B8`:它的特徵是
   `*(DWORD*)*qword_XXXXX |= (1<<a1)` 後面接一串 `if (v & mask) return sub_YYYYY(...)`
   的 severity 分派。xref 它的函式有 ~25 個(整個威脅目錄)——最多 caller 的那個就是。
3. 更新 `module.cpp` 裡這兩個常數 + guard bytes:
   ```c
   OFF_REPORT   = 0x606B8        // sub_606B8 新位址
   OFF_MASKPTR  = 0xFA0B8        // sub_606B8 裡 adrp/ldr 取的那個 qword 位址
   PRO_REPORT[8]= {…}            // sub_606B8 開頭 8 bytes(get_bytes 抓)
   ```
4. `./build.sh` → 用 manager 重裝 + **重開機**。

> 要確認是哪條檢查觸發:把 `r_report` 改成印 caller —
> `LOGI("bit %d caller +0x%lx", bit, (uintptr_t)__builtin_return_address(0) - g_bias);`
> 開 LINE Pay、看 `VGB` log 的 offset,拿去 IDA 查落在哪個函式。

### 鐵則
- **絕對不要 hot-swap 正在跑的模組 .so**(`cp` 蓋過去)→ ReZygisk 載到壞檔,LINE Pay 在 fork 時 SIGSEGV。每次改都要 **manager 重裝 + 重開機**。

---

## 效能 / 記憶體

被動模組,無常駐服務、無 polling、無背景執行緒,只在 app fork 的 specialize 階段跑。

- **全系統成本**:每個 app 啟動多 2 個 `strstr`(比對進程名),非目標進程立刻 return。量不出來。
- **目標 app**(LINE / LINE Pay):1 個 `android_dlopen_ext` hook + 1 個 `sub_606B8` hook;`sub_606B8` 只在偵測命中時被呼叫,非 hot path。
- **記憶體**:非目標 app 與 system_server 在 specialize 後呼叫 `DLCLOSE_MODULE_LIBRARY`,Zygisk 會把本 .so 卸載 → 不留 RSS。只有目標 app 常駐(callback 住在 .so 裡,不能卸)。

## Build / Install

只需要 **Android NDK**(內建 CMake + Ninja),不用 Android Studio / Gradle。

```sh
export ANDROID_NDK_HOME=~/Library/Android/sdk/ndk/<version>   # 不設的話 build.sh 會自己找
./build.sh
```

產出 `dist/vguard_bypass-vX.Y.zip`(含 `zygisk/arm64-v8a.so` + `module.prop` + installer）。
→ KernelSU manager → Modules → Install from storage → 選 zip → **重開機** → 開 LINE Pay。

### 驗證
```sh
adb logcat -s VGB
```
看到 `hooked sub_606B8` + `threat report bit N suppressed`,且前景是 `MainActivity`(不是
`VGuardDetectionActivity`)就成功。

### 檔案結構
```
module.prop              # 模組中繼資料(id=vguard_bypass)
build.sh                 # build + 打包(NDK CMake)
template/                # 原樣打包進 zip(customize.sh、META-INF installer)
src/main/cpp/
  module.cpp             # 主程式(offset、hook、guard 都在這)
  zygisk.hpp             # Zygisk API v4
  CMakeLists.txt, exports.map
  And64InlineHook/       # build.sh 自動抓(hook engine,靜態編進去)
```
