# LINE Pay (V-Key vGuard) 偵測分析

- **App:** `com.linepaytw.upay`(LINE Pay TW)
- **RASP:** V-Key vGuard —— native libs `libvosWrapperEx.so`(984K,V-OS 引擎)、`libchecks.so`(25K)
- **裝置:** BlackBerry Q25,BenOS ROM,KernelSU-Next(kernel 3.2.0 / 33129)+ ReZygisk + Vector(JingMatrix)
- **日期:** 2026-12-22

---

## 結論(TL;DR)

**vGuard 靠查 SELinux policy 抓這台裝置,不是靠 mount / maps / mountinfo。**

它透過 `/sys/fs/selinux/` 直接問 kernel 的 loaded policy:某些 domain/type 是否存在、某些 av rule 是否被允許。這台實際觸發的是 **KernelSU 的 SELinux 指紋**(`u:r:ksu:s0` domain + KSU patch 的 rule),外加 Vector 的 Xposed 指紋。

一直在調的隱藏(ReZygisk、KSU umount denylist、maps/mountinfo hiding)對這些**完全無效**,因為 vGuard 根本不看那些檔案。policy 是全系統單一份,也沒辦法只對 vGuard 說謊 → 所以繞過改走 hook(見 `../README.md`)。

---

## 分析方法

### 1. 執行期讀 threat bitmask(決定性的一步)

威脅回報函式 `sub_606B8(bit)` 把第 `bit` 位 OR 進一個全域 bitmask:

```c
__int64 sub_606B8(char a1) {
  *(_DWORD *)qword_FA0B8 |= (1 << a1);   // 設 bit(qword_FA0B8 存的是指標)
  ... sub_59124(severity)                 // 映射 severity code 回報給 Java
}
```

讀法(需 root,app 正在失敗):`/proc/<pid>/maps` 找 lib 的 load base → `ptr = *(u64*)(base+0xFA0B8)` → `bitmask = *(u32*)ptr`。(base 要在 Mac 端算 64-bit,Android shell `$(())` 會截斷。)

**實測:`BITMASK = 0x20` → 只有 bit 5。**

### 2. bit 5 → severity

`sub_606B8` 內:bit 24/25/26 → `0x30000000`/`0x40000000`(最高);bit 5 → `0x9000000`。

### 3. 字串混淆

所有偵測字串**執行期逐 byte 解碼**(`strings`/grep 抓不到),只有 `/rezygisk/` 留成明文(疏忽)。每個檢查把字串解到固定 `.bss` scratch buffer,再呼叫共用查詢函式。

---

## bit 5 cluster 完整目錄

上層 dispatcher `sub_924E4` 依序呼叫下列檢查,命中就 `sub_606B8(5)`。「這台」欄位是用 hook 裡的 caller return address 實測確認的。

| 函式 | 檢查內容 | 解碼出的字串 | 這台 |
|---|---|---|---|
| `sub_A8394` | **KernelSU** | `u:r:ksu:s0`、`u:object_r:ksu_file:s0`、rule `kernel→adb_data_file:file:read` | ✅ **觸發** |
| `sub_99B90` | KSU sepolicy patch | rule `zygote→adb_data_file:dir:search` 被允許 | ✅ **觸發** |
| `sub_8C958` | Xposed / dex2oat | `u:object_r:xposed_data:s0`、`xposed_file`、rule `dex2oat→dex2oat_exec:execute_no_trans` | ✅ **觸發**(Vector) |
| `sub_8C228` | LSPosed / Xposed | `u:object_r:lsposed_file:s0`、rule `system_server→apk_data_files:file:execute` | ❌ 沒觸發 |
| `sub_984E4` | fd table 異常 | `/proc/self/status` 的 `FDSize > 256` | ❌ 沒觸發(見下,已排除) |
| `sub_99160` | ReZygisk path | `/proc/self/mountinfo` 找 `/rezygisk/` | ❌ 沒觸發(已藏) |
| `sub_A74C8` | **Magisk** | `u:r:magisk:s0`、`magisk_file`、rule `rootfs→tmpfs:…associate`、`kernel→tmpfs:fifo_file:open` | ❌ 沒觸發(這台是 KSU) |

### 共用查詢函式(都走 raw syscall ⚠️)

- `sub_8574C(scon, tcon, tclass, perm)` → 查 av rule 是否**允許**(讀 `/sys/fs/selinux/class/<class>/perms/<perm>` 取 perm bit index,再對 allowed vector)。4 個參數都是明文 C 字串。
- `sub_86514` / `sub_868AC` / `sub_881C4(ctx)` → 測某 context/type 是否**存在**(三種測法);參數明文。
- **底層 `sub_86720`(寫 context)、`sub_869C8`(讀 access)直接用 `svc #0`**(`__NR_openat`/`write`/`read`/`close`)存取 selinuxfs,**不經 libc wrapper**。→ hook libc `open`/`read`/`write` 完全攔不到(實測:hook 裝上但 0 query)。

---

## 真正觸發的三條,全在 app zygote

在 `sub_606B8` hook 裡印 `__builtin_return_address(0) - bias`,抓到三個 caller(都設 bit 5):`+0xa8dcc → sub_A8394`、`+0x99f94 → sub_99B90`、`+0x8cae4 → sub_8C958`。

**關鍵:這三條全跑在 app zygote(`com.linepaytw.upay_zygote`),不是 main process。** vGuard 在 zygote 階段 init 並跑完檢查,把 bit 5 寫進 bitmask;zygote fork 出 main / isolated(`VosService`,`isolatedProcess=true` + `useAppZygote=true`)後,子進程**透過 COW 繼承**。這解釋了為什麼早期在 main process hook SELinux helper 完全沒攔到 —— 檢查根本沒在 main 跑。V-Key 用 `isolatedProcess`/`useAppZygote` + raw syscall,就是要讓人很難在對的進程、對的層攔。

→ 繞過模組因此 arm **所有** nice_name 含 `com.linepaytw.upay` 的進程(含 zygote)。choke-point hook `sub_606B8` 的細節與維護見 `../README.md`。

---

## Magisk 偵測細節(`sub_A74C8`,這台不中)

同樣 OLLVM flatten + 逐 byte 解碼,全部命中才 `sub_606B8(5)`:
1. `sub_86514("u:r:magisk:s0")` → magisk domain 存在?
2. `sub_868AC`/`sub_881C4("u:object_r:magisk_file:s0")` → magisk_file type 存在?
3. `sub_8574C("…rootfs…","…tmpfs…","filesystem","associate")` → Magisk 把 tmpfs 蓋 rootfs 的指紋
4. `sub_8574C("u:r:kernel:s0","…tmpfs…","fifo_file","open")` → MagiskInit 的 fifo

全是 Magisk 指紋;這台跑 KSU,`magisk*` context 不存在 → 不中。它只是把 bit 5 的涵蓋擴到 Magisk 使用者。

## FDSize(`sub_984E4`)—— 調查後排除

路徑 `/proc/self/status`、needle `FDSize`、門檻 256。實測 LINE Pay 274 fd → FDSize=512 > 256,但 **launcher 也是 512**,單純「>256」會誤判所有機器。caller trace 也確認它**沒有**在這台觸發 bit 5。先前「bit 5 可能來自 FDSize」的猜測**已否定**,真正來源是上面那三條 SELinux 檢查。

## 已排除 / 更正

- **`/proc/net/unix` 不是管道**:rezygiskd socket 確實出現在 `/proc/net/unix`,但 Android 9+ SELinux 擋 `untrusted_app` 讀 `/proc/net/`(實測 avc denied, permissive=0)。
- **maps hiding 有效**:forked app 的 `/proc/self/maps` 查 `rezygisk` = 0,注入 .so 顯示為模組名。
- **mountinfo `/rezygisk/` 沒洩漏**:~37 次重啟,失敗 process 都查不到。
- **Vector 不是唯一主因**:停用 `zygisk_vector` + 重開機後仍被擋(KSU 的兩條照中)。

---

## 關鍵位址(libvosWrapperEx.so)

`sub_606B8`=0x606B8(reporter)、global mask ptr=0xFA0B8、dispatcher `sub_924E4`=0x924E4、av-rule 查詢 `sub_8574C`=0x8574C。prologue guard bytes:`C8 04 00 D0 08 5D 40 F9`。
