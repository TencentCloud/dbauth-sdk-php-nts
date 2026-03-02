<?php
/**
 * Simple example of using DBAuth SDK
 */

// Suppress deprecated warnings from third-party libraries (PHP 8.5 compatibility)
error_reporting(E_ALL & ~E_DEPRECATED);

require_once __DIR__ . '/../vendor/autoload.php';

use TencentCloud\Common\Credential;
use TencentCloud\Common\Profile\ClientProfile;
use TencentCloud\Common\Profile\HttpProfile;
use TencentCloud\DBAuth\DBAuthentication;
use TencentCloud\DBAuth\Internal\Constants;
use TencentCloud\DBAuth\Model\GenerateAuthenticationTokenRequest;
use TencentCloud\Common\Exception\TencentCloudSDKException;
use TencentCloud\DBAuth\Internal\TimerManager;

try {
    // 1. Create credential (use environment variables for security)
    $accessKeyId = getenv('TENCENTCLOUD_SECRET_ID');
    $secretKey = getenv('TENCENTCLOUD_SECRET_KEY');

    // clear cache
    DBAuthentication::clearCache();
    
    if (!$accessKeyId || !$secretKey) {
        throw new Exception('Environment variables TENCENTCLOUD_SECRET_ID and TENCENTCLOUD_SECRET_KEY are required');
    }
    
    $credential = new Credential($accessKeyId, $secretKey);

    $httpProfile = new HttpProfile();
    $httpProfile->setEndpoint(Constants::CAM_ENDPOINT);

    // Configure Client Profile (optional)
    $clientProfile = new ClientProfile();
    $clientProfile->setHttpProfile($httpProfile);

    // 2. Build request
    $request = GenerateAuthenticationTokenRequest::builder()
        ->region("ap-guangzhou")  // Your database region 
        ->instanceId("cdb-test123")  // Your database instance ID
        ->userName("test_dbauth")  // Database username
        ->credential($credential)
        ->clientProfile($clientProfile)  // Optional
        ->build();

    // 3. Generate authentication token
    $token = DBAuthentication::generateAuthenticationToken($request);

    // 4. Use the token as database password
    echo "Authentication token generated successfully!\n\n";

    // 5. Connect to database using the token
    echo "You can now use this token to connect to your database\n";

} catch (TencentCloudSDKException|Exception $e) {
    echo "Error: " . $e->getMessage() . "\n";
    echo "Error Code: " . $e->getErrorCode() . "\n";
    echo "Request ID: " . $e->getRequestId() . "\n";
} finally {
    // Clean up timers even on error
    TimerManager::cancelAllTimers();
}

