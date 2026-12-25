# 《恶意不息》金色武器无损分离宝石补丁（职业测试版）

适用于《恶意不息》（No Rest for the Wicked）Steam 职业测试版（`experimental` 分支，已于 Build 37072 实测通过）的独立轻量化补丁。

- **单一精准改动**：让游戏内所有**金色武器**和白色装备一样，在附魔师（埃莉诺）处支持**无损分离宝石**（保留武器、宝石退回背包），原版金币花费不变，不影响蓝装/紫装/防具及其他游戏系统。
- **免 MelonLoader 零前置**：单文件 `winhttp.dll` 即放即用，无额外运行库依赖。
- **兼容独立汉化补丁（`version.dll`）**：本补丁使用 `winhttp.dll`，与常见独立汉化补丁的 `version.dll` 互不覆盖、可直接共存。

---

## 下载方式

前往本仓库右侧 **[Releases](https://github.com/summercat-hub/nrftw-golden-gem-extract/releases/latest)** 页面，下载压缩包（或直接下载 `winhttp.dll`）。

---

## 安装方式

### Windows（推荐）
1. 先关闭游戏，**建议提前备份存档**（路径通常为 `%USERPROFILE%\AppData\LocalLow\Moon Studios\NoRestForTheWicked\SavesPTR202611`）。
2. 在 Steam 库中右键《恶意不息》→ **管理** → **浏览本地文件**，打开游戏根目录（可以看到 `NoRestForTheWicked.exe`）。
3. 将 `winhttp.dll` 复制到该根目录中：
   - 如果你已安装了独立汉化补丁 `version.dll`，将 `winhttp.dll` 与其**并列存放即可，不要删除或覆盖 `version.dll`**。
4. 正常启动游戏，前往附魔师处选中镶有宝石的金色武器，底部会出现「分离宝石」提示，按对应按键即可选择宝石并无损拆下。

### Steam Deck / Linux（Proton）
将 `winhttp.dll` 放入游戏根目录后，在 Steam 游戏属性 → 启动选项中填入：
- 仅使用本补丁：
  ```text
  WINEDLLOVERRIDES="winhttp=n,b" %command%
  ```
- 同时使用独立汉化补丁（`version.dll`）与本补丁：
  ```text
  WINEDLLOVERRIDES="version,winhttp=n,b" %command%
  ```

### 如何确认是否生效
启动游戏后，游戏根目录会自动生成 `golden_gem_extract.log`。用记事本打开看到以下字样即代表加载成功：
```text
[READY] Golden Weapon Safe Gem Extract v1.1.0 active! (7/7 sites patched, gold cost untouched)
```

---

## 卸载方式

关闭游戏后，直接删除游戏根目录里的 `winhttp.dll`（以及可选删除 `golden_gem_extract.log`）即可 100% 恢复原版，不会影响其他汉化补丁或存档。

---

## 注意事项

1. **仅限单人离线使用**：游戏底层采用 Photon Quantum 帧同步模拟，联机模式下如队友未安装相同补丁可能导致状态不同步（Desync）。
2. **使用前请备份存档**：测试版游戏更新频繁，首次使用或游戏大版本更新后建议先备份存档并拿闲置装备测试。
3. **加载器冲突说明**：
   - 与 `version.dll` 独立汉化补丁**完全兼容**；
   - 与 BepInEx 等同样占用 `winhttp.dll` 文件名的加载器**不能直接混装**（同名文件会互相覆盖）。
4. **杀软误报说明**：未签名的原生 DLL 在运行期对游戏内存打补丁，可能会被 Windows Defender 或部分杀毒软件启发式误报。本项目全部源码公开，可自行审查或从源码编译。
5. **版本兼容机制**：补丁启动时通过 IL2CPP 接口动态解析符号并严格校验全部 7 处调用点；如果未来游戏更新导致结构变化，补丁会自动中止且不修改任何游戏内存，避免引发闪退。

---

## 从源码编译

需要 Windows x64 环境与 Rust（MSVC 工具链）：

```powershell
cargo build --release
```

编译产物位于 `target/release/winhttp.dll`。
