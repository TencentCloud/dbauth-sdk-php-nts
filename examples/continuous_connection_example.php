<?php
/**
 * DBAuth SDK PHP - Continuous Connection Example
 *
 * Continuous database connection example
 * Continuously performs database connections in a loop
 *
 * Usage:
 * 1. Set environment variables:
 *    export TENCENTCLOUD_SECRET_ID="your_secret_id"
 *    export TENCENTCLOUD_SECRET_KEY="your_secret_key"
 *
 * 2. Modify the configuration parameters below
 *
 * 3. Run the script:
 *    php examples/continuous_connection_example.php
 */

// Disable deprecation warnings (PHP 8.5 compatibility)
// TencentCloud SDK's AbstractModel uses deprecated ReflectionProperty::setAccessible()
// This does not affect functionality but will produce warning messages
error_reporting(E_ALL & ~E_DEPRECATED & ~E_USER_DEPRECATED);

require_once __DIR__ . '/../vendor/autoload.php';

// Check if required extensions are loaded
if (!extension_loaded('pdo_mysql')) {
    // Collect debug information
    $phpVersion = phpversion();
    $extDir = ini_get('extension_dir');
    $loadedExts = get_loaded_extensions();
    sort($loadedExts);

    die("Error: PDO_MySQL extension is not loaded\n\n" .
        "Current PHP environment information:\n" .
        "  - PHP Version: {$phpVersion}\n" .
        "  - Extension Directory: {$extDir}\n" .
        "  - Loaded Extensions: " . implode(', ', $loadedExts) . "\n\n" .
        "Solution: Enable PDO_MySQL extension\n\n" .
        "If php_pdo_mysql.dll file is missing, please reinstall PHP:\n" .
        "Additional checks:\n" .
        "1. Run 'php -m' to view loaded modules\n" .
        "2. Check 'php --ini' to view configuration file location\n" .
        "Note: This example requires PDO_MySQL extension to connect to MySQL database.\n");
}

use TencentCloud\Common\Credential;
use TencentCloud\Common\Exception\TencentCloudSDKException;
use TencentCloud\Common\Profile\ClientProfile;
use TencentCloud\Common\Profile\HttpProfile;
use TencentCloud\DBAuth\DBAuthentication;
use TencentCloud\DBAuth\Internal\Constants;
use TencentCloud\DBAuth\Model\GenerateAuthenticationTokenRequest;

// ==================== Configuration Parameters ====================
$region = "ap-guangzhou";           // Database region
$instanceId = "cdb-test123";       // Database instance ID
$userName = "test_dbauth";          // Database username
$host = "gz-cdb-test123.sql.tencentcdb.com";  // Database connection address
$port = 3306;                       // Database port
$dbName = "testdb";            // Database name
$interval = 1;                     // Execution interval (seconds)
$connectionTimeout = 5;            // Connection timeout (seconds)
$maxRetryAttempts = 3;             // Maximum retry attempts

// Ensure execution interval is at least 1 second to prevent high CPU usage
$interval = max(1, (int)$interval);

// Build configuration array
$config = [
    'region' => $region,
    'instanceId' => $instanceId,
    'userName' => $userName,
    'host' => $host,
    'port' => $port,
    'dbName' => $dbName,
    'connectionTimeout' => $connectionTimeout,
    'maxRetryAttempts' => $maxRetryAttempts,
];

// ==================== Read Credentials from Environment Variables ====================
$secretId = getenv("TENCENTCLOUD_SECRET_ID");
$secretKey = getenv("TENCENTCLOUD_SECRET_KEY");

if (!$secretId || !$secretKey) {
    die("Error: Environment variables TENCENTCLOUD_SECRET_ID and TENCENTCLOUD_SECRET_KEY must be set\n\n" .
        "Please set environment variables first:\n" .
        "  export TENCENTCLOUD_SECRET_ID=\"TENCENTCLOUD_SECRET_ID\"\n" .
        "  export TENCENTCLOUD_SECRET_KEY=\"TENCENTCLOUD_SECRET_KEY\"\n");
}

// Create credential object
$credential = new Credential($secretId, $secretKey);

// Execution counters
$successCount = 0;
$failureCount = 0;
$runCount = 0;
$maxRunCount = 100;  // Maximum execution count

// Main loop
while ($runCount < $maxRunCount) {
    if ($runCount === 0) {
        // clean up shared memory
        echo "Cleaning up shared memory...\n";
        DBAuthentication::clearCache();
    }

    $runCount++;
    $startTime = microtime(true);

    echo sprintf("[#%d] %s - Starting execution...\n", $runCount, date('Y-m-d H:i:s'));

    try {
        // Execute database query
        performQuery($credential, $config);

        $duration = round((microtime(true) - $startTime) * 1000, 2);
        $successCount++;

        echo "Execution successful! Duration: {$duration}ms\n";
        echo "   Statistics: Success $successCount times, Failure $failureCount times, Success rate: " .
            round(($successCount / $runCount) * 100, 2) . "%\n";

    } catch (Exception $e) {
        $duration = round((microtime(true) - $startTime) * 1000, 2);
        $failureCount++;

        echo "Execution failed! Duration: {$duration}ms\n";
        echo "   Error message: " . $e->getMessage() . "\n";
        echo "   Statistics: Success $successCount times, Failure $failureCount times, Success rate: " .
            round(($successCount / max($runCount, 1)) * 100, 2) . "%\n";
    }

    echo str_repeat("─", 80) . "\n\n";

    // Wait for specified interval before continuing to next execution
    sleep($interval);

    if ($runCount == $maxRunCount) {
        \TencentCloud\DBAuth\Internal\TimerManager::cancelAllTimers();
    }
}

/**
 * Execute database query
 *
 * @param Credential $credential TencentCloud credential
 * @param array $config Database configuration array containing:
 *                      - region: Database region
 *                      - instanceId: Database instance ID
 *                      - userName: Database username
 *                      - host: Database host address
 *                      - port: Database port
 *                      - dbName: Database name
 *                      - connectionTimeout: Connection timeout (seconds)
 *                      - maxRetryAttempts: Maximum retry attempts
 * @throws Exception Throws exception when connection or query fails
 */
function performQuery(Credential $credential, array $config) {
    // Example SQL statement (using parameterized query)
    $sql = "SELECT ? AS message, NOW() AS `current_time`";

    // Get database connection
    $pdo = getDBConnectionUsingCAM($credential, $config);

    try {
        // Execute query (using parameterized query to prevent SQL injection)
        $statement = $pdo->prepare($sql);
        $statement->execute(['Success!']);

        // Get result
        $result = $statement->fetch(PDO::FETCH_ASSOC);

        if ($result) {
            echo "   Query result: {$result['message']}\n";
            echo "   Server time: {$result['current_time']}\n";
        } else {
            throw new Exception("Query returned no results");
        }

    }catch (Exception $e) {
        throw new Exception("Query failed: " . $e->getMessage(), 0, $e);
    } finally {
        // Close connection
        $statement = null;  // Close statement
        $pdo = null;
    }
}

/**
 * Get database connection using CAM database authentication
 *
 * Includes automatic retry mechanism
 *
 * @param Credential $credential TencentCloud credential
 * @param array $config Database configuration array containing:
 *                      - region: Database region
 *                      - instanceId: Database instance ID
 *                      - userName: Database username
 *                      - host: Database host address
 *                      - port: Database port
 *                      - dbName: Database name
 *                      - connectionTimeout: Connection timeout (seconds)
 *                      - retryInterval: Retry interval (seconds)
 *                      - maxRetryAttempts: Maximum retry attempts
 * @return PDO PDO connection object
 * @throws Exception Throws exception when all retries fail
 */
function getDBConnectionUsingCAM(Credential $credential, array $config): PDO {
    // Extract configuration
    $region = $config['region'];
    $instanceId = $config['instanceId'];
    $userName = $config['userName'];
    $host = $config['host'];
    $port = $config['port'];
    $dbName = $config['dbName'];
    $connectionTimeout = $config['connectionTimeout'];
    $maxAttempts = $config['maxRetryAttempts'];
    $connectionUrl = "mysql:host=$host;port=$port;dbname=$dbName;charset=utf8mb4";

    $lastException = null;

    for ($attempt = 1; $attempt <= $maxAttempts; $attempt++) {
        try {
            // Get authentication token (Token will be automatically refreshed in the background)
            $authToken = getAuthToken($region, $instanceId, $userName, $credential);

            if ($attempt > 1) {
                echo "   [Retry $attempt/$maxAttempts] Attempting to connect with new Token...\n";
            }

            // Create PDO connection
            $pdo = new PDO(
                $connectionUrl,
                $userName,
                $authToken,
                [
                    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_TIMEOUT => $connectionTimeout,
                    PDO::ATTR_EMULATE_PREPARES => false,
                ]
            );

            // Connection successful
            if ($attempt > 1) {
                echo "   Retry successful!\n";
            }

            return $pdo;

        } catch (Exception $e) {
            $lastException = $e;
            $errorType = $e instanceof PDOException ? 'Connection' : 'Token acquisition';

            if ($attempt < $maxAttempts) {
                echo "   {$errorType} failed (attempt $attempt/$maxAttempts): " . $e->getMessage() . "\n";
            }
        }
    }

    // All retries failed
    throw new Exception("All connection attempts failed ($maxAttempts attempts): " . $lastException->getMessage());
}

/**
 * Get database authentication token
 *
 * @param string $region Database region
 * @param string $instanceId Database instance ID
 * @param string $userName Database username
 * @param Credential $credential TencentCloud credential
 * @return string Authentication token (database password)
 * @throws TencentCloudSDKException Throws exception when token acquisition fails
 */
function getAuthToken(
    string $region,
    string $instanceId,
    string $userName,
    Credential $credential
): string {
    // Configure HTTP Profile (optional)
    $httpProfile = new HttpProfile();
    $httpProfile->setEndpoint(Constants::CAM_ENDPOINT);

    // Configure Client Profile (optional)
    $clientProfile = new ClientProfile();
    $clientProfile->setHttpProfile($httpProfile);

    // Build request
    $request = GenerateAuthenticationTokenRequest::builder()
        ->region($region)
        ->instanceId($instanceId)
        ->userName($userName)
        ->credential($credential)
        ->clientProfile($clientProfile)  // Optional
        ->build();

    // Generate authentication token
    // Token will be automatically refreshed in a separate child process in the background, no configuration needed
    return DBAuthentication::generateAuthenticationToken($request);
}
