[Setup]
AppId={{B78D52FC-5516-4D39-91A8-84507A09C52E}
AppName=USB 哨兵
AppVerName=USB 哨兵 0.3.0
AppVersion=0.3.0
AppPublisher=USB Sentinel contributors
AppPublisherURL=https://github.com/admin7730/USB-Sentinel
AppSupportURL=https://github.com/admin7730/USB-Sentinel/issues
DefaultDirName={autopf}\USB Sentinel
DefaultGroupName=USB 哨兵
DisableProgramGroupPage=yes
DisableWelcomePage=no
PrivilegesRequired=admin
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.22621
SetupIconFile=..\assets\sentinel.ico
UninstallDisplayIcon={app}\Sentinel.App.exe
OutputDir=..\out
OutputBaseFilename=USB-Sentinel-0.3.0-Setup-x64
Compression=lzma2/fast
SolidCompression=yes
CloseApplications=no
RestartApplications=no
AllowNoIcons=yes
VersionInfoVersion=0.3.0.0
[Messages]
WelcomeLabel1=欢迎安装 USB 哨兵
WelcomeLabel2=默认只扫描和记录 USB 设备。安装过程不会开启拦截、安装驱动或更改设备策略。%n%n请先退出正在运行的 USB 哨兵。此版本需要 Microsoft Edge WebView2 运行时。
ButtonNext=下一步(&N) >
ButtonBack=< 上一步(&B)
ButtonCancel=取消
ButtonInstall=安装(&I)
ButtonFinish=完成(&F)
FinishedHeadingLabel=USB 哨兵已安装
FinishedLabel=从开始菜单打开 USB 哨兵。首次使用请选择身份验证方式并保存恢复密码。
[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; Flags: unchecked
[Files]
Source: "..\out\USB-Sentinel\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
[Icons]
Name: "{group}\USB 哨兵"; Filename: "{app}\Sentinel.App.exe"
Name: "{autodesktop}\USB 哨兵"; Filename: "{app}\Sentinel.App.exe"; Tasks: desktopicon


