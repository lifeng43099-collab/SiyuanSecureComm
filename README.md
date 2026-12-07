# 思远安全通讯 SiyuanSecureComm

Android 原生 Kotlin 项目。

## 当前版本

0.1.0 - Android 工程基础版。

目前包含：
- Android 应用入口
- Jetpack Compose 基础界面
- Android 权限及应用配置
- GitHub Actions 云端构建配置

注意：当前版本尚未实现端到端加密、设备身份认证、
局域网发现、点对点消息传输或语音视频通信。
不得将当前基础版本作为已经具备安全通信能力的产品使用。

## 构建

使用 JDK 17、Gradle Wrapper 8.9、Android SDK 35。
运行：

    ./gradlew assembleDebug
