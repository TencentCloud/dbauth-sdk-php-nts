语言 : [🇺🇸](./README.md) | 🇨🇳
<h1 align="center">Tencent Cloud DBAuth SDK</h1>
<div align="center">
欢迎使用腾讯云数据库CAM验证SDK，该SDK为开发者提供了支持的开发工具，以访问腾讯云数据库CAM验证服务，简化了腾讯云数据库CAM验证服务的接入过程。
</div>

### 依赖环境

1. 依赖环境：PHP 7.4 版本及以上
2. PHP 扩展：
   - ext-openssl (用于加密解密)
   - ext-json (用于 JSON 处理)
   - ext-shmop (必需，用于 Token 缓存)
3. 使用前需要在腾讯云控制台启用CAM验证。
4. 在腾讯云控制台[账号信息](https://console.cloud.tencent.com/developer)
   页面查看账号APPID，[访问管理](https://console.cloud.tencent.com/cam/capi)页面获取 SecretID 和 SecretKey 。

**注意**：
- **进程管理**：
  - **所有平台（Windows/Linux/macOS）**：使用 `proc_open()` 实现后台定时器进程

- **清空共享内存**：
  - **在启动进程时**：需要调用 `DBAuthentication::clearCache()` 清空共享内存，避免访问到过期的 token
  
- **Token 缓存（必需）**：
  - 必须安装 **shmop** 扩展用于 Token 缓存
  - 用于实现跨进程 Token 共享（大幅提升性能，避免重复请求 CAM 服务）
  - **Windows、Linux 和 macOS 均支持**

### 使用

#### 安装 SDK

```bash
composer require tencentcloud/dbauth-sdk-php
```

#### 安装 PHP 扩展（必需）

必须安装 shmop 扩展用于 Token 缓存：

**Linux (Ubuntu/Debian)**
```bash
# shmop 通常已内置在 PHP 中，验证是否已启用
php -m | grep shmop

# 如果未启用，需要重新编译 PHP 并添加 --enable-shmop 选项
# 或安装包含 shmop 的 PHP 包
sudo apt-get update
sudo apt-get install php-common

# 重启 PHP-FPM
sudo systemctl restart php-fpm
```

**macOS**
```bash
# shmop 通常已内置在 PHP 中，验证是否已启用
php -m | grep shmop

# 如果未启用，可能需要在 php.ini 中启用
# 或通过 Homebrew 重新安装 PHP
brew reinstall php

# 如果使用 PHP-FPM
brew services restart php
```

**Windows**
```bash
# shmop 通常已内置在 PHP 中，验证是否已启用
php -m | grep shmop

# 如果未启用，在 php.ini 中取消注释或添加：
extension=shmop

# 重启 Web 服务器
```

**配置 (php.ini)**
```ini
extension=shmop        ; 启用 shmop 扩展
```

**注意**：shmop 扩展是必需的，如果未安装，SDK 将无法正常工作。

### 示例 - 连接到数据库实例

**重要注意事项：**

在使用SDK之前，请注意以下重要步骤：

1. **进程启动时**：调用 `DBAuthentication::clearCache()` 清空共享内存，避免访问到过期的token。
2. **进程结束时**：调用 `TencentCloud\DBAuth\Internal\TimerManager::cancelAllTimers()` 正确清理定时器资源。

```php
<?php
require_once 'vendor/autoload.php';

use TencentCloud\Common\Credential;
use TencentCloud\Common\Profile\ClientProfile;
use TencentCloud\Common\Profile\HttpProfile;
use TencentCloud\DBAuth\DBAuthentication;
use TencentCloud\DBAuth\Model\GenerateAuthenticationTokenRequest;
use TencentCloud\DBAuth\Internal\Constants;
use TencentCloud\DBAuth\Internal\TimerManager;

// 定义数据库连接参数
$region = "ap-guangzhou";
$instanceId = "cdb-123456";
$userName = "camtest";
$host = "gz-cdb-123456.sql.tencentcdb.com";
$port = 3306;
$dbName = "test";
$ak = getenv("TENCENTCLOUD_SECRET_ID");
$sk = getenv("TENCENTCLOUD_SECRET_KEY");

// 清空共享内存（重要：在启动进程时调用，避免访问到过期的token）
DBAuthentication::clearCache();

// 获取连接
$connection = getDBConnectionUsingCam($ak, $sk, $region, $instanceId, $userName, $host, $port, $dbName);

// 验证连接是否成功
$stmt = $connection->query("SELECT 'Success!';");
foreach ($stmt as $row) {
    echo $row[0] . "\n"; // Success!
}

// 关闭连接
$stmt = null;
$connection = null;

// 取消所有定时器（重要：在进程结束时调用，正确清理定时器资源）
TimerManager::cancelAllTimers();

// 使用CAM获取数据库连接
function getDBConnectionUsingCam($secretId, $secretKey, $region, $instanceId, $userName, $host, $port, $dbName) {
    $credential = new Credential($secretId, $secretKey);
    $maxAttempts = 3;
    $lastException = null;

    for ($attempt = 1; $attempt <= $maxAttempts; $attempt++) {
        try {
            // 获取认证Token
            $authToken = getAuthToken($region, $instanceId, $userName, $credential);
            
            $connectionUrl = "mysql:host=$host;port=$port;dbname=$dbName;charset=utf8mb4";
            $pdo = new PDO($connectionUrl, $userName, $authToken, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            ]);
            
            // 测试连接
            $pdo->query("SELECT 'Success'");
            
            return $pdo;
            
        } catch (PDOException $e) {
            $lastException = $e;
            echo "连接失败。尝试 $attempt 失败。\n";
            sleep(5);
        }
    }

    echo "所有尝试均失败。错误: " . $lastException->getMessage() . "\n";
    throw $lastException;
}

// 获取认证Token
function getAuthToken($region, $instanceId, $userName, $credential) {
    // 实例化一个client选项，可选的，没有特殊需求可以跳过
    $httpProfile = new HttpProfile();
    $httpProfile->setEndpoint(Constants::CAM_ENDPOINT);
    
    $clientProfile = new ClientProfile();
    $clientProfile->setHttpProfile($httpProfile);
    
    // 创建一个GenerateAuthenticationTokenRequest对象，ClientProfile是可选的
    $request = GenerateAuthenticationTokenRequest::builder()
        ->region($region)
        ->instanceId($instanceId)
        ->userName($userName)
        ->credential($credential)
        ->clientProfile($clientProfile)
        ->build();

    return DBAuthentication::generateAuthenticationToken($request);
}
```

### 错误码

参见 [错误码](https://cloud.tencent.com/document/product/598/33168)。

### 局限性

使用 CAM 数据库身份验证时存在一些限制。以下内容来自 CAM
身份验证文档。

当您使用 CAM 数据库身份验证时，您的应用程序必须生成 CAM 身份验证令牌。然后，您的应用程序使用该令牌连接到数据库实例或集群。

我们建议如下：

* 使用 CAM 数据库身份验证作为临时、个人访问数据库的机制。
* 仅对可以轻松重试的工作负载使用 CAM 数据库身份验证。
