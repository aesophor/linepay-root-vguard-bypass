# LINE Pay (V-Key vGuard) 偵測分析

- **App:** `com.linepaytw.upay`(LINE Pay TW)
- **RASP:** V-Key vGuard —— native libs `libvosWrapperEx.so`(984K,V-OS 引擎)、`libchecks.so`(25K)
- **裝置:** BlackBerry Q25,BenOS ROM,KernelSU-Next(kernel 3.2.0 / 33129),manager `kwlkkw.odbaum.pebxnq` v3.2.0-spoofed
- **模組:** rezygisk v1.0.0 (515)、zygisk_vector (Vector by JingMatrix v2.2)、playintegrityfix-benos、tricky_store、TA_enhanced
- **日期:** 2026-12-22

---

## 結論(TL;DR)

**vGuard 主要靠查 SELinux policy 抓這台裝置,不是靠 mount / maps / mountinfo。**

它透過 `/sys/fs/selinux/` 直接問 kernel 的 loaded policy:
1. 某些 SELinux **domain / type 是否存在**(KernelSU、Xposed、LSPosed 會新增)
2. 某些 **av rule 是否被允許**(這些框架為了運作而 patch 進去的)

最致命的一條:`u:r:ksu:s0` 這個 KernelSU 專屬 domain 存在於 policy 裡 —— adb root shell 的 `id` 回的就是 `context=u:r:ksu:s0`。只要 KernelSU 在跑,這個 domain 就在,vGuard 一查就中。

一直在調的隱藏(ReZygisk、KSU umount denylist、maps hiding、mountinfo)對這些**完全無效**,因為 vGuard 根本不看那些檔案。

---

## 分析方法

### 1. 執行期讀 threat bitmask(決定性的一步)

vGuard 的威脅回報函式 `sub_606B8(bit)` 只是把第 `bit` 位設進一個全域 bitmask:

```c
__int64 sub_606B8(char a1) {
  v1 = *(_DWORD *)qword_FA0B8 | (1 << a1);   // 設 bit
  *(_DWORD *)qword_FA0B8 = v1;
  ... sub_59124(severity)                     // 映射到 severity code 回報給 Java
}
```

- 全域位於 `libvosWrapperEx.so` 的 `.bss`,vaddr `0xFA0B8`(存的是指標,指向實際的 4-byte bitmask)。
- 讀法(需要 root,app 正在失敗):
  1. `/proc/<pid>/maps` 找 `split_config.arm64_v8a.apk` 裡 offset `0x119c000` 的 mapping(= lib 的 vaddr 0,因為 lib 在 apk 內是 **stored 未壓縮**)。該 mapping 起始 VA = load base。
  2. `ptr = *(u64*)(base + 0xFA0B8)`;`bitmask = *(u32*)ptr`。
  3. 注意:Android shell 的 `$(())` 是 32-bit,base 會被截斷 —— 要在 Mac 端算 64-bit 位址再餵給 `dd`。

**實測結果:`BITMASK = 0x20` → 只有 bit 5。**

### 2. bit 5 的 severity 對應

`sub_606B8` 內的 bit→severity:bit 24/25/26 → `0x30000000`/`0x40000000`(最高);bit 5 → `0x9000000`。

### 3. 字串混淆

所有偵測字串都是**執行期逐位元解碼**的(所以 `strings` / grep 抓不到),只有 `/rezygisk/` 被留成明文(疏忽)。每個檢查把字串解到固定的 `.bss` scratch buffer,再呼叫共用的查詢函式。

---

## bit 5 cluster 完整目錄

上層 dispatcher:`sub_924E4`,依序呼叫下列檢查,每個命中就 `sub_606B8(5)`。

| 函式 | 檢查內容 | 解碼出的字串 | 這台 |
|---|---|---|---|
| `sub_A8394` | **KernelSU 偵測** | `u:r:ksu:s0`、`u:object_r:ksu_file:s0`、rule `kernel→adb_data_file:file:read` | ✅ 必中 |
| `sub_99B90` | KSU sepolicy patch | rule `zygote→adb_data_file:dir:search` 被允許 | ✅ 很可能 |
| `sub_8C228` | LSPosed / Xposed | `u:object_r:lsposed_file:s0`、rule `system_server→apk_data_files:file:execute` | 視安裝 |
| `sub_8C958` | Xposed / dex2oat | `u:object_r:xposed_data:s0`、`u:object_r:xposed_file:s0`、rule `dex2oat→dex2oat_exec:execute_no_trans` | 視 Vector |
| `sub_984E4` | fd table 異常 | 開 `/proc/self/status`,needle `FDSize`,`> 256` 就報 | ✅ 會中(但可能普遍) |
| `sub_99160` | ReZygisk path | 開 `/proc/self/mountinfo`,找 `/rezygisk/` | ❌ 沒中(已藏住) |
| `sub_A74C8` | **Magisk 偵測** | `u:r:magisk:s0`、`u:object_r:magisk_file:s0`、rule `rootfs→tmpfs:filesystem:associate`、rule `kernel→tmpfs:fifo_file:open` | ❌ 沒中(這台是 KSU 不是 Magisk) |

### 共用查詢函式

- `sub_8574C(scontext, tcontext, tclass, perm)` → 查 av rule 是否**允許**。流程:`sub_869C8` 取得 allowed vector(hex,`strtol base16`)→ 組出 `/sys/fs/selinux/class/<class>/perms/<perm>` 路徑讀出 perm bit index → 回傳 `(allowed & (1<<(idx-1))) != 0`。4 個參數都是**明文 C 字串**。
- `sub_86514` / `sub_868AC` / `sub_881C4`:測某個 SELinux **context / type 是否存在**(三種測法);參數 `a1` = 明文 context 字串。
- **⚠️ 全部走 raw syscall**:底層 `sub_86720`(context 寫入)、`sub_869C8`(access 讀取)直接用 `svc #0`(`__NR_openat`/`__NR_write`/`__NR_read`/`__NR_close`)存取 selinuxfs,**不經過 libc `open`/`write`/`read` wrapper**。所以 hook libc wrapper 完全攔不到(實測:hook 有裝上,但一條 query 都沒攔到)。dynsym 裡雖有 `open`/`read`,那是別處用的。

### 繞過方式(linepay-root-vguard-bypass 模組)—— ✅ 實測可用

因為 raw syscall 攔不到 libc,改成 hook vGuard 自己的函式。試過兩版:

- (無效)分別 hook 4 個 SELinux helper(`sub_8574C`/`sub_86514`/…)檢查字串參數 → **沒攔到**,因為這台實際觸發 bit 5 的檢查(很可能 `sub_984E4` FDSize)不走那幾個函式。
- (**可用**)直接 hook **唯一的 choke point**:threat reporter `sub_606B8(bit)` @ `0x606B8`。所有檢查命中都呼叫它來 OR bit 進 bitmask(`*(u32*)*qword_FA0B8 |= 1<<bit`)並經 `sub_59124` 升級 severity。替換成:不設 bit、不呼叫 `sub_59124`、順手把 bitmask 清 0。不管哪個檢查、用什麼 syscall,全部在此被吞掉。

實測 log:`hooked sub_606B8 → threat report bit 5 suppressed`,前景 activity 變成 `MainActivity`(不是 `VGuardDetectionActivity`),過關。

### 到底是哪幾條在觸發(用 caller return address 追出來)

在 `sub_606B8` 的 hook 裡印 `__builtin_return_address(0) - bias`,抓到三個 caller,全部設 bit 5:

| caller offset | 函式 | 檢查 |
|---|---|---|
| +0xa8dcc | `sub_A8394` | **KernelSU** —— `u:r:ksu:s0` domain、`ksu_file` type、`kernel→adb_data_file:read` |
| +0x99f94 | `sub_99B90` | **KSU sepolicy** —— `zygote→adb_data_file:dir:search` 被允許 |
| +0x8cae4 | `sub_8C958` | **Xposed(Vector)** —— `xposed_data`/`xposed_file` type、dex2oat tamper |

**關鍵:這三條全跑在 app zygote(`com.linepaytw.upay_zygote`),不是 main process。** vGuard 在 zygote 階段 init 並跑完檢查,把 bit 5 寫進 bitmask;zygote fork 出 main / isolated(`VosService`,`isolatedProcess=true` + `useAppZygote=true`)子進程後,子進程**透過 COW 繼承**已設好的 bitmask。這解釋了為什麼早期在 main process hook 那 4 個 SELinux helper 完全沒攔到 —— 檢查根本沒在 main 跑。

→ **最終確認:最早的判斷(KSU 的 SELinux domain 是關鍵指紋)是對的**,只是地點在 zygote。V-Key 用 `isolatedProcess`/`useAppZygote` + raw syscall,就是要讓人很難在對的進程、對的層攔截。繞過模組因此要涵蓋 zygote(nice_name 含 `com.linepaytw.upay` 就 arm)。

實作細節:Zygisk module(ReZygisk 載入)+ And64InlineHook(靜態,單一 .so),注入所有 nice_name 含 `com.linepaytw.upay` 的進程(**含 app zygote** `com.linepaytw.upay_zygote`,因為檢查在那跑;以及 main、isolated VosService),`postAppSpecialize` hook `android_dlopen_ext` 等 `libvosWrapperEx.so` 載入後再 hook `sub_606B8`。用 `sub_606B8` 的 prologue bytes 當 guard,app 更新 offset 變動時 fail-open(略過,不 crash)。模組在 `/Users/aesophor/Code/q25/line-pay/linepay-root-vguard-bypass/`(production = v0.8)。

**教訓:** 不要 hot-swap 正在運作的 Zygisk module .so(`cp` 蓋過去會讓 ReZygisk 載到壞檔,LINE Pay 在 fork 時 SIGSEGV,pc 在 stack)。每次改都要用 manager 重裝 + 重開機。

---

## FDSize 檢查的細節(`sub_984E4`)

- 解碼路徑 = `/proc/self/status`,needle = `FDSize`,門檻 256。
- 實測:LINE Pay 274 個開啟 fd → FDSize=512 > 256。但 launcher 也是 512,所以單純「>256」會誤判所有機器。
- 合理解釋:vGuard 在啟動**極早期**檢查,乾淨機器那一刻 fd table 還是預設 256;注入框架在 fork 時先開了一堆 fd(觀察到大量重複的 `/dev/ashmem` handle)把表撐過 256。但無法 100% 確認時序,**不是最可靠的那條**。

---

## Magisk 偵測的細節(`sub_A74C8`)

同樣是 OLLVM flatten + 逐 byte 解碼。解出 9 條字串,全部命中就 `sub_606B8(5)`:

1. `sub_86514("u:r:magisk:s0")` → magisk domain 是否存在
2. `sub_868AC` / `sub_881C4("u:object_r:magisk_file:s0")` → magisk_file type 是否存在(兩種測法)
3. `sub_8574C("u:object_r:rootfs:s0", "u:object_r:tmpfs:s0", "filesystem", "associate")` → 是否允許 `rootfs→tmpfs:filesystem:associate`(Magisk 把 tmpfs 蓋在 rootfs 上的指紋)
4. `sub_8574C("u:r:kernel:s0", "u:object_r:tmpfs:s0", "fifo_file", "open")` → 是否允許 `kernel→tmpfs:fifo_file:open`(MagiskInit 在 tmpfs 裡的 fifo)

→ 這些全是 **Magisk** 指紋。這台跑 KernelSU,`magisk*` context 不存在,所以 `sub_A74C8` 幾乎確定**不中**。bit 5 在這台的真正觸發點仍是 `sub_A8394`(`u:r:ksu:s0`)。`sub_A74C8` 只是把同一個 bit 5 的涵蓋範圍擴到 Magisk 使用者。

---

## 已排除 / 更正

- **`/proc/net/unix` 不是管道**:rezygiskd 的 socket(`/data/adb/rezygisk/*.sock`)確實出現在 `/proc/net/unix`,但 SELinux 擋掉 `untrusted_app` 讀取(實測 `avc denied ... proc_net ... permissive=0`)。Android 9+ 起 untrusted_app 不能讀 `/proc/net/`。
- **maps hiding 有效**:forked app 的 `/proc/self/maps` 查 `rezygisk` = 0,注入的 .so 顯示為模組名(如 `zygisk_vector`)。
- **mountinfo `/rezygisk/` 沒洩漏**:~37 次重啟,失敗的 process 其 mountinfo/maps 都查不到 `/rezygisk/`。
- **Vector 不是主因**:停用 `zygisk_vector` + 重開機後仍被擋。

---

## 修法方向(未實作)

核心:**loaded SELinux policy 裡有 KernelSU 的 `ksu` domain 與相關 rule**,這是最硬的指紋。

- umount / maps / mountinfo 隱藏 → 無效。
- 可能方向:讓 policy 裡不出現 `ksu` domain 與那些 av rule(KSU 運作本身需要它們,極難);或 hook/patch `libvosWrapperEx.so` 的查詢函式(`sub_8574C` / `sub_86514` 等)讓它永遠回「不存在 / 不允許」;或 hook JNI 層。
- `/rezygisk/` 那條已經靠現有隱藏藏住了,不用管。

---

## 檔案 / artifact

- `apk/base.apk`、`apk/arm64.apk` —— 從裝置 pull
- `arm64_extract/lib/arm64-v8a/` —— 解出的 native libs(`.so.i64` = IDA DB)
- IDA session(libvosWrapperEx.so)關鍵位址:`sub_606B8`=0x606b8、global=0xFA0B8、dispatcher `sub_924E4`=0x924e4、查詢 `sub_8574C`=0x8574c

## 待辦

1. ~~完整分析 `sub_A74C8`~~ ✅ 已完成(Magisk SELinux 偵測,見上)。bit 5 cluster 全部 7 個函式已解完。
2. 若要修:決定走 native hook/patch 還是 policy 層。
