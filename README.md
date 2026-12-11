# Tesla Dashboard for 小米手环 10

小米手环表盘，横向 Tesla BLE 仪表盘，适用于小米手环 10 标准版国行 `o66cn`、固件 `3.1.28`。仅在焕新model3上测试，其他车型尚未测试。表盘显示车速、续航和车内外温度，车辆电量和功率分别用顶部、底部的指示条表示。右上角圆点显示连接状态，五格竖杠显示手环自身电量。纯蓝牙连接，存在延迟和丢包情况，仅作为娱乐项目。

![Tesla Dashboard 最新横向首页，中央显示大字号车速](preview.png)

![实车对比，手环和中控均显示车速 0 km/h、剩余续航 192 km](docs/in-car.png)

## Quick Start

### 1. 准备编译环境

只需 Python 3.9 或更高版本。仓库提供预编译的 [payload.bin](prebuilt/payload.bin) 与 [profile.lua](prebuilt/profile.lua)，两者与 VIN 和车辆密钥无关。默认打包无需安装 Clang、链接器或 Lua。

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

### 2. 配置车辆

仓库已包含以下两份构建输入，克隆后即可使用。构建脚本会自动读取并校验哈希。

| 本地路径 | 内容 | SHA-256 |
|---|---|---|
| `firmware/vela_ap.bin` | `o66cn 3.1.28` 的 AP 载荷 | `fb726472416e99ba11d1c20ce8f0d4f0831a6e9a673d63bb5918e2c3921d8845` |
| `firmware/watchface-template.bin` | 固件 ROMFS 中 `/120917353507/resource.bin` | `5a065e845d4da2478e71f109789bfa1d5bf080b46393a121357045913253602c` |

首次构建时复制示例配置。

```sh
cp -n config/vehicle.example.yaml config/vehicle.local.yaml
```

打开 `config/vehicle.local.yaml`，填写 `vehicle.vin` 的 17 位 VIN。保留示例配置中的 `o66cn`、`3.1.28` 和 `212 × 520` 物理显示参数。横向界面由表盘在该物理画布上绘制。

然后生成车辆专用的 P-256 密钥。已有授权密钥时跳过这一步，继续使用原密钥。

```sh
python tools/keygen.py --output config/local-vehicle.key
```

### 3. 编译与安装

```sh
python tools/build.py
```

使用 AstroBox 安装 `dist/TeslaDashboard.bin`。覆盖安装后重启手环，使新版原生 BLE 载荷生效。安装包内含 VIN 和私钥，请仅用于自己的手环。

首次注册时，在车内启动表盘，打开车辆连接页。手环显示钥匙注册请求已发送后，先把已授权的实体钥匙卡贴到中央控制台读卡区，再按中控弹窗确认。表盘申请 `Vehicle Monitor` 权限。同一把密钥后续升级可继续使用。

## 修改原生代码后重新编译

安装支持 `arm-none-eabi` 的 Clang 和 `ld.lld`（也可用 `arm-none-eabi-ld`），再执行以下命令。可选用 `LUAC=/path/to/luac5.4` 检查打包后的 Lua 语法。

```sh
python tools/build.py --rebuild-native
```

确认原生变更后，把新生成的 `dist/payload.bin` 和 `dist/profile.lua` 一并更新到 `prebuilt/`。个人安装包和生成的 `dist/build/main.lua` 内含本地凭据。

## 打开车辆连接页

在横向表盘首页，**轻点右上角的蓝牙状态圆点或五格手环电量区域**即可打开车辆连接页。该页可查看认证状态和错误、连接或断开车辆。点右上角「日志」查看诊断记录，点左上角「返回」回到首页。

## 运行行为

- **认证成功后**，表盘申请常亮。断开车辆连接、认证失效或退出表盘时释放常亮，手环按系统设定的亮屏时长自动熄屏。
- **停车断开** 需要连续收到 P 挡数据。首次读到 P 挡满 30 秒后，下一次行驶数据仍确认 P 挡时，表盘主动断开、释放常亮并暂停重连。随后手环按系统亮屏时长熄屏。再次点亮屏幕或在连接页手动连接即可恢复。
- **屏幕熄灭后**，表盘暂停扫描、自动重连及车辆数据轮询，保留仍然就绪的 BLE 链路。手动点亮屏幕后，如果自动连接仍启用，表盘会恢复扫描并按需重连；已有链路则重新认证。
- **建议设置**：把手环亮屏时长设为 **1分钟**。关闭所有自动健康检测以节省电量。
- 日志分两段循环写入，运行日志最多 64 KiB，重启记录最多 8 KiB。

## Future Work

- [ ] 为小米手环 10 设计并 3D 打印一个车载外壳，固定手环在方向盘上方或者空调出风口。

## 参考项目

- [MiBandBLE](https://github.com/sigmayl/MiBandBLE) — 小米手环 10 原生 BLE、固件 ABI 和表盘容器的上游项目。
- [Tesla vehicle-command](https://github.com/teslamotors/vehicle-command) — Tesla 官方 BLE 会话、VCSEC 公钥登记及车辆数据协议。
- [Vela Application Documentation](https://github.com/FangAiden/Vela_Application_Documentation) — Vela Lua、LVGL 和手环设备数据接口参考。
- [AstroBox NG](https://github.com/AstralSightStudios/AstroBox-NG) — 表盘安装工具。

密码学实现使用项目内附的 BearSSL 代码，版权与许可见 [BearSSL LICENSE](native/tesla/bearssl/LICENSE.txt)。
