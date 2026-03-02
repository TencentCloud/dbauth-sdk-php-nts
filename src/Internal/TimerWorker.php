<?php
/**
 * Copyright (c) 2024 Tencent Cloud
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/**
 * Timer Worker Script
 * 
 * This script is executed as a separate process to handle timer tasks.
 * It receives parameters via command line arguments and executes the token refresh logic.
 * 
 * Usage:
 *   php timer_worker.php <authKey> <delaySeconds> <callbackDataBase64>
 * 
 * Arguments:
 *   - authKey: Authentication key identifier
 *   - delaySeconds: Delay time in seconds before executing the task
 *   - callbackDataBase64: Base64 encoded JSON callback data
 */

// Mark this script as running in a timer worker process
// This is used by TimerManager to avoid blocking when creating nested timers
define('DBAUTH_TIMER_WORKER', true);

// Exit codes
define('EXIT_SUCCESS', 0);
define('EXIT_FAILURE', 1);

// Suppress deprecated warnings from Google Protobuf library
// This prevents the "Using null as an array offset is deprecated" warnings
// while still allowing other important error reporting
error_reporting(E_ALL & ~E_DEPRECATED & ~E_USER_DEPRECATED);

// Helper function to log to console
function logMessage(string $message): void {
    // Use Utils::getFormattedTime to get China timezone time with milliseconds
    $timestamp = \TencentCloud\DBAuth\Utils\Utils::getFormattedTime();
    $logLine = "[{$timestamp}] {$message}";
    
    // Output to console (STDOUT)
    echo $logLine . PHP_EOL;
    flush(); // Force immediate output
}

/**
 * Find and load Composer autoloader
 * 
 * This function searches for the Composer autoloader in multiple possible locations
 * to support different installation scenarios (SDK as dependency, development mode, etc.)
 * 
 * @return string|null The path to the autoloader if found, null otherwise
 */
function findAutoloader(): ?string {
    $possiblePaths = [
        dirname(__DIR__, 4) . DIRECTORY_SEPARATOR . 'autoload.php',
        dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'autoload.php',
        dirname(__DIR__, 3) . DIRECTORY_SEPARATOR . 'autoload.php',
    ];
    
    foreach ($possiblePaths as $path) {
        if (file_exists($path)) {
            return $path;
        }
    }
    
    // Log all searched paths if not found
    $searchedPaths = implode("\n  - ", $possiblePaths);
    logMessage("[DBAuth Timer] ERROR: Autoloader not found. Searched paths:\n  - {$searchedPaths}");
    
    return null;
}


/**
 * Decrypt a single credential field using AES-256-GCM
 *
 * @param string $encrypted Base64 encoded encrypted data (nonce + tag + ciphertext)
 * @return string Decrypted credential string
 * @throws Exception If decryption fails
 */
function decryptCredentials(string $encrypted): string {
    $key = deriveEncryptionKey();
    $raw = base64_decode($encrypted);
    
    if ($raw === false || strlen($raw) < 28) {
        throw new Exception('Invalid encrypted data format');
    }
    
    $nonce = substr($raw, 0, 12);
    $tag = substr($raw, 12, 16);
    $ciphertext = substr($raw, 28);
    
    $plaintext = openssl_decrypt(
        $ciphertext,
        'aes-256-gcm',
        $key,
        OPENSSL_RAW_DATA,
        $nonce,
        $tag
    );
    
    if ($plaintext === false) {
        throw new Exception('Failed to decrypt credentials');
    }
    
    return $plaintext;
}

/**
 * Derive encryption key from process-specific information
 *
 * Uses HKDF to derive a 32-byte key from multiple factors including:
 * - Current user name (cross-platform)
 * - Hostname
 * - SDK directory path
 *
 * Note: Do NOT use getmypid() or $_SERVER['SCRIPT_FILENAME'] here
 * - getmypid(): parent and child processes have different PIDs
 * - SCRIPT_FILENAME: different for parent (phpunit) and child (TimerWorker.php)
 * Use only stable factors that are identical across parent and child processes.
 *
 * @return string 32-byte encryption key
 */
function deriveEncryptionKey(): string {
    $factors = [
        get_current_user(),  // Cross-platform: returns current process owner's username
        php_uname('n'),      // Hostname
        __DIR__,             // SDK directory path
    ];
    
    // Use HKDF to derive key
    return hash_hkdf('sha256', implode('|', $factors), 32, 'dbauth-credential-encryption');
}

// Find and load autoloader  (support multiple installation scenarios)
$autoloaderPath = findAutoloader();
if ($autoloaderPath === null) {
    exit(EXIT_FAILURE);
}

require_once $autoloaderPath;

// Parse command line arguments
if ($argc < 4) {
    logMessage("[DBAuth Timer] ERROR: Invalid arguments count (expected 4, got {$argc})");
    exit(EXIT_FAILURE);
}

// ============================================================================
// Main logic execution starts here
// ============================================================================

$authKey = $argv[1];
$delaySeconds = (int)$argv[2];
$callbackDataBase64 = $argv[3];

// Decode callback data
$callbackDataJson = base64_decode($callbackDataBase64);
if ($callbackDataJson === false) {
    logMessage("[DBAuth Timer] ERROR: Failed to decode callback data (base64_decode failed)");
    exit(EXIT_FAILURE);
}

$callbackData = json_decode($callbackDataJson, true);
if ($callbackData === null) {
    logMessage("[DBAuth Timer] ERROR: Failed to parse callback data JSON error: " . json_last_error_msg());
    exit(EXIT_FAILURE);
}

// Extract timerId and timerKey for cooperative cancellation
$timerId = $callbackData['timerId'] ?? '';
$timerKey = $callbackData['timerKey'] ?? '';

try {
    // Step 1: Sleep for the specified delay
    if ($delaySeconds > 0) {
        logMessage("[DBAuth Timer] Sleeping for {$delaySeconds} seconds (timerId={$timerId})");
        sleep($delaySeconds);
    }
    
    // Step 2: Cooperative Cancellation Check - Final check after sleep using SharedMemoryCache
    if (!empty($timerKey) && !empty($timerId)) {
        $currentTimerId = \TencentCloud\DBAuth\Internal\SharedMemoryCache::readTimerState($timerKey);
        
        if ($currentTimerId !== $timerId) {
            logMessage("[DBAuth Timer] Timer cancelled (replaced) after sleep: myTimerId={$timerId}, currentTimerId={$currentTimerId}");
            exit(EXIT_SUCCESS);
        }
    }
    
    // Step 4: Validate callback data
    if (empty($callbackData)) {
        logMessage("[DBAuth Timer] Invalid callback data");
        exit(EXIT_FAILURE);
    }
    
    // Step 5: Validate and decrypt credentials
    logMessage("[DBAuth Timer] Starting token refresh for timerId={$timerId}");
    
    if (empty($callbackData["secretId"]) || empty($callbackData["secretKey"])) {
        logMessage("[DBAuth Timer] ERROR: Missing encrypted secretId or secretKey");
        exit(EXIT_FAILURE);
    }
    
    // Decrypt each credential field
    $secretId = decryptCredentials($callbackData["secretId"]);
    $secretKey = decryptCredentials($callbackData["secretKey"]);
    if (empty($secretId) || empty($secretKey)) {
        logMessage("[DBAuth Timer] ERROR: Decrypted credentials are invalid");
        exit(EXIT_FAILURE);
    }
    
    // Step 6: Create credential (DO NOT log sensitive information)
    $credential = new \TencentCloud\Common\Credential(
        $secretId,
        $secretKey,
    );
    
    // Step 7: Build request using Builder pattern
    $requestBuilder = \TencentCloud\DBAuth\Model\GenerateAuthenticationTokenRequest::builder()
        ->region($callbackData["region"])
        ->instanceId($callbackData["instanceId"])
        ->userName($callbackData["userName"])
        ->credential($credential);

    // Step 8:If clientProfile exists, deserialize and set it
    if (!empty($callbackData['clientProfile'])) {
        $clientProfile = unserialize($callbackData['clientProfile'], ['allowed_classes' => [
            \TencentCloud\Common\Profile\ClientProfile::class,        // Main object
            \TencentCloud\Common\Profile\HttpProfile::class,          // Nested property
            \TencentCloud\Common\Profile\RegionBreakerProfile::class  // Nested property
        ]]);

        // Validate deserialization result
        if ($clientProfile === false) {
            logMessage("[DBAuth Timer] ERROR: Failed to deserialize client profile - invalid serialized data");
            exit(EXIT_FAILURE);
        } elseif (!($clientProfile instanceof \TencentCloud\Common\Profile\ClientProfile)) {
            // Strict type check: Root object MUST be ClientProfile, NOT HttpProfile or other types
            // This prevents malicious injection of HttpProfile or RegionBreakerProfile as root object
            logMessage("[DBAuth Timer] ERROR: Root object must be ClientProfile, got: " .
                (is_object($clientProfile) ? get_class($clientProfile) : gettype($clientProfile)));
            exit(EXIT_FAILURE);
        } else {
            // Type validation passed - safe to use
            $requestBuilder->clientProfile($clientProfile);
            logMessage("[DBAuth Timer] Client profile deserialized and set successfully");
        }
    }

    // Step 9: Build request and create signer
    $request = $requestBuilder->build();
    $signer = new \TencentCloud\DBAuth\Internal\Signer($request);
    
    // Step 10: Execute token refresh with error handling
    try {
        $newToken = $signer->buildAuthToken();
        logMessage("[DBAuth Timer] Token refreshed successfully (timerId={$timerId})");
        exit(EXIT_SUCCESS);
    } catch (\TencentCloud\Common\Exception\TencentCloudSDKException $e) {
        if (\TencentCloud\DBAuth\Internal\ErrorCodeMatcher::isUserNotificationRequired($e->getErrorCode())) {
            // If a user notification is required, remove the token from the cache
            logMessage("[DBAuth Timer] Failed to update the authentication token, error: " . $e->getMessage());
            \TencentCloud\DBAuth\Internal\TokenCache::removeAuthToken($callbackData['authKey']);
            exit(EXIT_FAILURE);
        }
        
        // If an internal error occurs, schedule retry with calculated delay
        logMessage("[DBAuth Timer] Failed to update the authentication token (internal error), Retry to update the token, error: " . $e->getMessage());

        $signer->updateAuthTokenTask(\TencentCloud\DBAuth\Utils\Utils::getCurrentTimeMillis()+\TencentCloud\DBAuth\Internal\Constants::TOKEN_UPDATE_INTERVAL);
        logMessage("[DBAuth Timer] Retry timer scheduled");
        exit(EXIT_SUCCESS); // Exit current process after scheduling retry
    }
    
} catch (\Exception $e) {
    $errorMsg = "Timer task execution failed: " . $e->getMessage() . "\nStack trace: " . $e->getTraceAsString();
    logMessage("[DBAuth Timer] ERROR: {$errorMsg}");
    exit(EXIT_FAILURE);
}
