Language : 🇺🇸 | [🇨🇳](./README.zh-CN.md)
<h1 align="center">Tencent Cloud DBAuth SDK</h1>
<div align="center">
Welcome to the Tencent Cloud DBAuth SDK, which provides developers with supporting development tools to access the Tencent Cloud Database CAM verification service, simplifying the access process of the Tencent Cloud Database CAM verification service.
</div>

### Dependency Environment

1. Dependency Environment: PHP 7.4 and above.
2. PHP Extensions:
   - ext-openssl (for encryption/decryption)
   - ext-json (for JSON processing)
   - ext-shmop (required, for token caching)
3. Before use, CAM verification must be enabled on the Tencent Cloud console.
4. On the Tencent Cloud console, view the account APPID on
   the [account information](https://console.cloud.tencent.com/developer) page, and obtain the SecretID and SecretKey on
   the [access management](https://console.cloud.tencent.com/cam/capi) page.

**Note**:
- **Process Management**:
  - **All Platforms (Windows/Linux/macOS)**: Uses `proc_open()` for background timer processes
  
- **Clear Shared Memory**:
  - **When starting the process**: Call `DBAuthentication::clearCache()` to clear shared memory and avoid accessing expired tokens
  
- **Token Caching (Required)**:
  - **shmop** extension is required for token caching
  - Used for cross-process token sharing (significantly improves performance, avoids duplicate CAM service requests)
  - **Supported on Windows, Linux, and macOS**

### USAGE

#### Install SDK

```bash
composer require tencentcloud/dbauth-sdk-php
```

#### Install PHP Extensions (Required)

shmop extension is required for token caching:

**Linux (Ubuntu/Debian)**
```bash
# shmop is usually built into PHP, verify if it's enabled
php -m | grep shmop

# If not enabled, you may need to recompile PHP with --enable-shmop
# or install PHP package that includes shmop
sudo apt-get update
sudo apt-get install php-common

# Restart PHP-FPM
sudo systemctl restart php-fpm
```

**macOS**
```bash
# shmop is usually built into PHP, verify if it's enabled
php -m | grep shmop

# If not enabled, you may need to enable it in php.ini
# or reinstall PHP via Homebrew
brew reinstall php

# If using PHP-FPM
brew services restart php
```

**Windows**
```bash
# shmop is usually built into PHP, verify if it's enabled
php -m | grep shmop

# If not enabled, uncomment or add in php.ini:
extension=shmop

# Restart web server
```

**Configuration (php.ini)**
```ini
extension=shmop        ; Enable shmop extension
```

**Note**: shmop extension is required. If not installed, the SDK will not work properly.

#### Indirect Dependencies

For tencentcloud/tencentcloud-sdk-php and above.

### Example - Connect to a Database Instance

**Important Notes:**

Before using the SDK, please note the following important steps:

1. **Process Startup**: Call `DBAuthentication::clearCache()` when starting your process to clear shared memory and avoid accessing expired tokens.
2. **Process Termination**: Call `TencentCloud\DBAuth\Internal\TimerManager::cancelAllTimers()` when your process ends to properly clean up timer resources.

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

// Define parameters for Authentication Token
$region = "ap-guangzhou";
$instanceId = "cdb-123456";
$userName = "camtest";
$host = "gz-cdb-123456.sql.tencentcdb.com";
$port = 3306;
$dbName = "test";
$ak = getenv("TENCENTCLOUD_SECRET_ID");
$sk = getenv("TENCENTCLOUD_SECRET_KEY");

// Clear cache (Important: Call this when starting the process to avoid accessing expired tokens)
DBAuthentication::clearCache();

// Get the connection
$connection = getDBConnectionUsingCam($ak, $sk, $region, $instanceId, $userName, $host, $port, $dbName);

// Verify the connection is successful
$stmt = $connection->query("SELECT 'Success!';");
foreach ($stmt as $row) {
    echo $row[0] . "\n"; // Success!
}

// Close the connection
$stmt = null;
$connection = null;

// Cancel all timers (Important: Call this when the process ends to properly clean up timer resources)
TimerManager::cancelAllTimers();

// Get a database connection using CAM Database Authentication
function getDBConnectionUsingCam($secretId, $secretKey, $region, $instanceId, $userName, $host, $port, $dbName) {
    $credential = new Credential($secretId, $secretKey);
    $maxAttempts = 3;
    $lastException = null;

    for ($attempt = 1; $attempt <= $maxAttempts; $attempt++) {
        try {
            // Get the authentication token using the credentials
            $authToken = getAuthToken($region, $instanceId, $userName, $credential);
            
            $connectionUrl = "mysql:host=$host;port=$port;dbname=$dbName;charset=utf8mb4";
            $pdo = new PDO($connectionUrl, $userName, $authToken, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            ]);
            
            // Test connection
            $pdo->query("SELECT 'Success'");
            
            return $pdo;
            
        } catch (PDOException $e) {
            $lastException = $e;
            echo "Connection failed. Attempt $attempt failed.\n";
            sleep(5);
        }
    }

    echo "All attempts failed. Error: " . $lastException->getMessage() . "\n";
    throw $lastException;
}

// Get an authentication token
function getAuthToken($region, $instanceId, $userName, $credential) {
    // Instantiate a client profile, optional, can be skipped if there are no special requirements
    $httpProfile = new HttpProfile();
    $httpProfile->setEndpoint(Constants::CAM_ENDPOINT);
    
    $clientProfile = new ClientProfile();
    $clientProfile->setHttpProfile($httpProfile);
    
    // Create a GenerateAuthenticationTokenRequest object, ClientProfile is optional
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

### Error Codes

Refer to the [error code document](https://cloud.tencent.com/document/product/598/33168) for more information.

### Limitations

There are some limitations when you use CAM database authentication. The following is from the CAM authentication
documentation.

When you use CAM database authentication, your application must generate an CAM authentication token. Your application
then uses that token to connect to the DB instance or cluster.

We recommend the following:

* Use CAM database authentication as a mechanism for temporary, personal access to databases.
* Use CAM database authentication only for workloads that can be easily retried.
