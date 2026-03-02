<?php
/**
 * Example demonstrating fallback mechanism
 *
 * The SDK will try to read password from a local file if CAM service is unavailable.
 * File location: ~/.com.tencentcloudapi/tencentcloud-dbauth-sdk-php-zts/input/{region}_{instanceId}_{userName}.pwd
 *
 * Usage:
 * 1. Set environment variables:
 *    export TENCENTCLOUD_SECRET_ID="your_secret_id"
 *    export TENCENTCLOUD_SECRET_KEY="your_secret_key"
 *
 * 2. Modify the configuration variables in the script:
 *    - $region: Database region (default: ap-guangzhou)
 *    - $instanceId: Database instance ID
 *    - $userName: Database username
 *    - $fallbackPassword: Fallback password for testing
 *
 * 3. Run the script:
 *    php examples/fallback_example.php
 */

// Suppress deprecated warnings from third-party libraries
error_reporting(E_ALL & ~E_DEPRECATED);

require_once __DIR__ . '/../vendor/autoload.php';

use TencentCloud\Common\Credential;
use TencentCloud\DBAuth\DBAuthentication;
use TencentCloud\DBAuth\Internal\TimerManager;
use TencentCloud\DBAuth\Model\GenerateAuthenticationTokenRequest;
use TencentCloud\Common\Exception\TencentCloudSDKException;
use TencentCloud\DBAuth\Internal\Constants;
use TencentCloud\DBAuth\Utils\Utils;


// Step 1: Create fallback password file
/**
 * @param string $region Database region
 * @param string $instanceId Database instance ID
 * @param string $userName Database username
 * @param string $password Fallback password
 * @return string Path to the created fallback file
 * @throws Exception If parameters are invalid or file operations fail
 */
function setupFallbackFile(string $region, string $instanceId, string $userName, string $password): string {
    // Validate input parameters
    if (empty($region) || empty($instanceId) || empty($userName) || empty($password)) {
        throw new Exception("All parameters (region, instanceId, userName, password) are required");
    }

    $filePath = Utils::generateInputFilePath($region, $instanceId, $userName);

    // Create directory recursively if it doesn't exist
    $directory = dirname($filePath);
    if (!is_dir($directory) && !mkdir($directory, Constants::DIR_PERMISSION, true)) {
        throw new Exception("Failed to create directory: {$directory}");
    }

    $result = file_put_contents($filePath, $password);
    if ($result === false) {
        throw new Exception("Failed to write fallback password file: {$filePath}");
    }
    chmod($filePath, Constants::FILE_PERMISSION);  // Owner: rw-, Group: ---, Others: ---

    echo "Fallback file created: {$filePath}\n";
    return $filePath;
}

try {
    // Database configuration - replace with your actual values
    $region = "ap-guangzhou";           // region
    $instanceId = "cdb-xxx";            // instanceId
    $userName = "your_username";        // userName
    $fallbackPassword = "your_password"; // fallback password

    // clear cache
    DBAuthentication::clearCache();

    // Create fallback password file
    $fallbackFile = setupFallbackFile($region, $instanceId, $userName, $fallbackPassword);

    echo "\nNow, if CAM service is unavailable, the SDK will use the fallback password.\n";
    echo "The fallback file will expire after 24 hours (in the token object).\n\n";

    // Create credential (use environment variables for security)
    $accessKeyId = getenv('TENCENTCLOUD_SECRET_ID');
    $secretKey = getenv('TENCENTCLOUD_SECRET_KEY');

    if (!$accessKeyId || !$secretKey) {
        throw new Exception('Environment variables TENCENTCLOUD_SECRET_ID and TENCENTCLOUD_SECRET_KEY are required');
    }

    $credential = new Credential($accessKeyId, $secretKey);

    // Build request
    $request = GenerateAuthenticationTokenRequest::builder()
        ->region($region)
        ->instanceId($instanceId)
        ->userName($userName)
        ->credential($credential)
        ->build();

    // Generate token
    $token = DBAuthentication::generateAuthenticationToken($request);

    echo "Token generated successfully.\n";
    echo "\nIf CAM service was unavailable, the SDK used the fallback mechanism.\n";
} catch (TencentCloudSDKException | Exception $e) {
    echo "SDK Error: " . $e->getMessage() . "\n";
    exit(Constants::EXIT_SDK_ERROR);
} finally {
    // Clean up timers even on error
    TimerManager::cancelAllTimers();
    // Cleanup - delete fallback file
    unlink($fallbackFile);
    echo "\nFallback file deleted.\n";
}
