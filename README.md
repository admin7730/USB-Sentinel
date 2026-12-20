# USB Sentinel · USB 哨兵

Windows 11 桌面端 USB 设备管理工具。查看每个端口连接了什么，登记可信设备，在陌生设备接入时收到中英文提示。采用 Windows 原生设备安装策略，无需安装自定义驱动。

[下载安装包](https://github.com/admin7730/USB-Sentinel/releases/download/v1.0.0/USB-Sentinel-1.0.0-Setup-x64.exe) · [下载便携版](https://github.com/admin7730/USB-Sentinel/releases/download/v1.0.0/USB-Sentinel-1.0.0-Portable-x64.zip) · [校验文件](https://github.com/admin7730/USB-Sentinel/releases/download/v1.0.0/SHA256SUMS.txt)

![设备概览，使用模拟设备数据](docs/overview.png)

## 快速开始

需要 Windows 11 22H2 或更高版本的 x64 专业版、企业版或教育版，以及 Microsoft Edge WebView2 运行时。安装包和便携版均自带 .NET 运行时。便携版请完整解压后运行 `Sentinel.App.exe`。

1. 打开程序，核对自动扫描的设备。首次运行会建立本机基线，外设不会自动获得授权。
2. 在「身份验证」设置 USB 安全密钥或 Windows Hello，设置三个密保问题，妥善保管恢复密码。密钥模式还需绑定 Windows Hello，供找回时验证。
3. 在「USB 设备」中登记需要使用的外设。只有永久授权全部接口的设备才能加入整机安装例外。请单独登记需要重新接入的安全密钥。
4. 拔出陌生外设，在首页点击「开启防护」。开启不要求应用内身份验证，Windows 可能需要当前账户的管理员确认。
5. 防护开启时，关闭窗口会收进托盘。点击「关闭防护」，通过密钥或 Windows Hello 验证后撤回本次规则。验证取消或失败时，防护保持开启。升级或卸载前请关闭防护并退出程序。

## 陌生设备接入时

![USB 哨兵提示页，模拟 Windows 拒绝弹出的情况](docs/warning.png)

提示页会标明设备是否可能仍在运行。拔出全部异常设备后，程序复查连接状态并自动收起提示。点击「管理防护」可进入设置和账户恢复，系统规则保持不变。

**防护范围有限。** Windows 安装限制可能不影响已经安装的设备。对于新接入的未授权单盘 USB 大容量存储设备，程序尝试请求安全弹出。Windows 可以拒绝请求，弹出前可能已经发生读写。程序不会强制卸载磁盘，也不能保证阻止所有键盘、复合外设或 BadUSB。请先在可恢复的隔离机上验证。详见 [安全边界与恢复](SECURITY.md)。

## 从源码构建

在 Windows x64 上准备 .NET 10 SDK、Node.js、npm、PowerShell 7 和 Inno Setup 6。使用干净的工作目录，在仓库根目录运行以下命令。

```powershell
pwsh -File .\scripts\Build.ps1
```

构建脚本执行前端类型检查、隔离测试和自包含发布，将安装程序、便携包及 SHA-256 校验文件写入 `out`。如需单独运行测试，执行 `dotnet run --project tests -c Release`。测试使用当前用户下的临时注册表项，不操作真实设备安装策略。

## 许可

本项目采用 [MIT 许可](LICENSE)。随附组件的许可见 [第三方声明](ui/THIRD-PARTY.txt) 和发行包中的 Licenses 文件夹。

