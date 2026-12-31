# UFI210 固件功能说明：蓝牙、8080 网页面板、USB 模式切换与升级

本文档描述在 `3899/ufi210-debian`（MSM8909 / Snapdragon 210，target `zu02-dw01`）基础上新增的四项功能，
以及对应的实现位置和限制。

## 1. 蓝牙（BlueZ + 板载 WCN3620）

原固件内核配置已包含 `CONFIG_BT=y`、`CONFIG_BT_QCOMSMD=m`，但 rootfs 既没有 BlueZ 用户态，
也没有把 `bluetooth.service` 加入开机启动，因此蓝牙不可用。

现在：

- 内核配置 `configs/linux-msm8909-reference.config`：保留 `BT_QCOMSMD=m`（WCN3620 经
  `qcom,wcnss-bt` / `APPS_RIVA_BT_CMD`、`APPS_RIVA_BT_ACL` 的 SMD 通道），并把
  `BT_HCIUART`、`BT_HCIUART_QCA/BCM/INTEL/RTL/H4`、`BT_RFCOMM`、`BT_BNEP`、`BT_HIDP`、
  `BT_HCIBTUSB` 编为模块，额外支持 USB/UART 蓝牙适配器。
- 设备树：主线的 `qcom-msm8909.dtsi` 已在 `wcnss_ctrl` 下提供 `wcnss_bt: bluetooth { compatible = "qcom,wcnss-bt"; }`，
  无需修改 DTS 补丁；该节点的固件由已有的 WCNSS PIL 启动流程（`ufi210-wcnss-start`）加载，不再需要额外固件文件。
- rootfs：安装 `bluez`（随包安装 `dbus`），`/etc/bluetooth/main.conf` 设置 `[Policy] AutoEnable=true`，
  并在构建时 `systemctl enable bluetooth.service`。
- 构建脚本 `scripts/build_mainline_kernel.sh` 增加了对上述蓝牙模块是否构建为 `m` 的硬性检查。

说明：WCN3620 的蓝牙不经过 UART 而是 WCNSS SMD 通道，因此没有使用 `hci_uart` 的 serdev 绑定。

## 2. UFI00 的 8080 简易网页面板

从 `UFI00-debian13`（UFI103S，`/usr/local/lib/ufi103s`）移植：

- `/usr/local/lib/ufi103s/*.py`：`web.py`（纯标准库 HTTP 服务，监听 0.0.0.0:8080）、`storagemode.py`、
  `ssdmode.py`、`usbstore.py`、`upgrade_common.py`、`wifimgr.py`、`nasmount.py`。
- `/usr/local/share/ufi103s-web/*`：登录页、状态页、Wi-Fi、蓝牙、NAS、日志、音乐等静态资源。
- `/usr/local/sbin/ufi103s-*`：面板配套脚本（仅保留，不单独开机自启）。
- 新增 `ufi210-web.service`（`WantedBy=multi-user.target`），执行
  `/usr/bin/python3 /usr/local/lib/ufi103s/web.py`，端口由 `UFI103S_WEB_PORT=8080` 固定。
- 面板账号与密码：`root` / `password`。`/etc/ufi103s-web-auth.json` 使用 PBKDF2-HMAC-SHA256（200000 轮）
  的摘要生成（与 `web.py` 的 `verify_password()` 一致），并在 `/usr/lib/ufi210/defaults/` 保留一份出厂副本。
- 系统 SSH 密码：`ROOT_PASSWORD` 默认值由 `simadmin` 改为 `password`，`verify_debian_cache.sh` 的
  `EXPECTED_ROOT_HASH` 和 `audit_public_release.sh` 的 `root_password` 字段已同步更新。
- 面板的持久化目录 `/mnt/ufi103s/{state,backup,logs,upgrade,config,overlay}` 在 rootfs 中预创建（纯目录，无额外分区）。

限制：`ufi103s-*` 中与 UFI103S 硬件强相关的功能（外置 SSD 模式、`boot-full.img` 完整版切换、
mpd/BlueALSA 音乐播放）在 UFI210 上没有对应硬件/服务，面板相应页面会返回不可用状态，不影响其余页面。

## 3. 开机 90 秒自动切换 USB 工作模式、恢复出厂、保留数据升级

参考 UFI00 的 `ufi103s-usb-role`、`ufi103s-usb-mode` 与面板工厂复位标志实现：

- `ufi210-usb-mode {show|network|host}`：`network` 为默认的 RNDIS+ACM 复合 gadget；
  `host` 解绑 gadget 并把 OTG 控制器切换到 host 角色，状态写入 `/mnt/ufi103s/state/usb_mode`。
- `ufi210-usb-role-auto`（由 `ufi210-usb-role-auto.service` 开机启动）：等待 90 秒后检查
  `/sys/class/udc/<udc>/state`；若仍没有 USB 主机枚举设备（非 `configured`/`suspended`），自动切换到
  `host` 模式并记录日志；否则保持 `network`。可用 `/mnt/ufi103s/config/usb_auto` 的
  `enabled=0/1`、`delay=90`、`target=host|network` 覆盖。
  若控制器不支持 role 切换（`dr_mode="peripheral"` 时没有 role 文件），脚本记录日志并保持 `network`。
- 恢复出厂：面板 `POST /api/factory-reset` 写出 `/mnt/ufi103s/state/factory_reset` 后重启；
  开机时 `ufi210-factory-reset.service` 调用 `ufi210-factory-reset --boot` 执行（命令行可直接
  `ufi210-factory-reset [--reboot]`）。清除面板配置/状态/日志/升级暂存、用户新增的 NetworkManager 连接、
  蓝牙配对和 SSH 现场密钥，并回填出厂面板认证（`root/password`）与默认 Wi-Fi 配置。
- 保留数据升级：`ufi210-sysupgrade`，升级包为 `*.ufi210.tar.gz`（内部 `ufi210/` 目录）：
  - `ufi210/manifest`：`format_version=1`、`version`、`boot_sha256`、`overlay_sha256`
  - `ufi210/boot.img`（可选，必须 32 MiB，写入 `PARTLABEL=boot` 并回读 SHA256 校验）
  - `ufi210/overlay.tar.xz`（可选，相对根目录 `/` 的系统文件增量；拒绝绝对路径与 `..`）
  - `ufi210-sysupgrade apply <pkg> --keep-data`（默认）：应用前备份并在应用后回填
    `ufi103s-web-auth.json`、`ufi103s-wifi.json`、`ufi103s-nasmount.json`、NetworkManager 连接与蓝牙配对；
    解包显式排除 `/mnt/ufi103s` 与 `/usr/lib/ufi210/defaults`。
  - `ufi210-sysupgrade apply <pkg> --factory`：先恢复出厂再应用。
  - `ufi210-sysupgrade boot-apply` 由 `ufi210-upgrade.service` 在开机早期执行，
    自动应用 `/mnt/ufi103s/upgrade/pending.ufi210`。

限制：升级包只覆盖包内列出的文件，不做整分区重写；面板原有的 UFI103S squashfs 升级上传页面
（`UFI103S-SYSUPGRADE-V1` 格式）不适用于 UFI210 的 `dm-linear` 三区根卷。

## 4. 移植 UFI00 的网卡驱动

`configs/linux-msm8909-reference.config` 新增（均为 `=m`，由 `olddefconfig` 解析依赖）：

- USB 有线/蜂窝网卡：`USB_NET_RNDIS_HOST`、`USB_NET_QMI_WWAN`、`USB_NET_CDC_EEM`、`USB_NET_CDC_MBIM`、
  `USB_NET_HUAWEI_CDC_NCM`、`USB_NET_DM9601`、`USB_NET_SR9700`、`USB_NET_SR9800`、`USB_NET_SMSC75XX`、
  `USB_NET_SMSC95XX`、`USB_NET_GL620A`、`USB_NET_PLUSB`、`USB_NET_MCS7830`、`USB_NET_CX82310_ETH`、
  `USB_NET_KALMIA`、`USB_NET_INT51X1`、`USB_NET_CH9200`、`USB_NET_AQC111`（原有 `CDCETHER/CDC_NCM/
  AX8817X/AX88179_178A/RTL8152/CDC_SUBSET/NET1080/ZAURUS` 保持为 `m`）
- USB 串口/模组：`USB_WDM`、`USB_SERIAL_OPTION`、`USB_SERIAL_SIMPLE/GENERIC/CH341/PL2303/FTDI_SIO/QUALCOMM`
  （原有 `CP210X` 保持）
- USB Wi-Fi：`ATH9K_HTC`、`MT7601U`、`MT76x0U`、`MT76x2U`、`MT7663U`、`RT2X00`、`RT2800USB`、
  `RTL8187`、`RTL8192CU`、`RTL8192DU`、`RTL8XXXU`、`RTW88` 及其 USB 子驱动

构建脚本对核心子集（BT 模块、`USB_NET_RNDIS_HOST`、`USB_NET_QMI_WWAN`、`USB_NET_CDC_EEM`、
`USB_NET_CDC_MBIM`、`USB_NET_CDC_NCM`、`USB_NET_CDCETHER`、`USB_NET_AX8817X`、`USB_NET_AX88179_178A`、
`USB_NET_HUAWEI_CDC_NCM`、`USB_NET_SMSC95XX`、`USB_WDM`、`USB_SERIAL_OPTION`、`USB_RTL8152`）做硬性校验。

## 5. GitHub Actions 编译

`.github/workflows/build-firmware.yml`：

1. 从 `ci/stock-boot-ufi210-zy143l.img.xz.b64`（base64 文本，避免仓库出现二进制）解出 `resource/backup/19.boot.img`（32 MiB 原厂 Android boot，
   用于 QCDT/通用 boot 复用原厂头）；
2. 在 `resource/backup/0.modem/image/` 与 `persist/` 写入非空占位文件（rootfs 只生成符号链接，
   modem/persist 内容不打包、不进入发布物）；
3. `docker build` 构建器镜像，`docker run --privileged --tmpfs /build:7g` 执行
   `scripts/build_firmware.sh` 与 `scripts/verify_debian_large_rootfs.sh`；
4. 生成 `REPRODUCIBILITY.txt`（单次 CI 构建说明）后执行 `scripts/package_release_candidate.sh <版本>`；
5. 上传 `out/release-candidate/<版本>/*.zip` 等为 Actions 产物。

首次刷机请使用已有的 `install_debian_large_rootfs.ps1` 流程（fastboot 写入 boot/system/cache/userdata）。
