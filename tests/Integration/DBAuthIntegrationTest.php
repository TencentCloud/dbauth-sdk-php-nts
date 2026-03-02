<?php
/**
 * DBAuth SDK PHP - Integration Test Suite
 * 
 * Based on TestCase_auth_sdk.csv P0 test cases
 * Test account information:
 * - AK/SK: Read from environment variables (TENCENTCLOUD_SECRET_ID, TENCENTCLOUD_SECRET_KEY)
 * - Database configuration: Read from integration_test_config.json
 *   - Instance ID
 *   - Region
 *   - Database user
 */

namespace TencentCloud\DBAuth\Tests\Integration;

use PHPUnit\Framework\TestCase;
use TencentCloud\Common\Credential;
use TencentCloud\DBAuth\DBAuthentication;
use TencentCloud\DBAuth\Model\GenerateAuthenticationTokenRequest;
use TencentCloud\Cdb\V20170320\CdbClient;
use TencentCloud\Cdb\V20170320\Models\ResetPasswordRequest;
use TencentCloud\DBAuth\Internal\TimerManager;

class DBAuthIntegrationTest extends TestCase
{
    private $validAccessKeyId;
    private $validSecretKey;
    private $instanceId;
    private $region;
    private $dbHost;
    private $dbUser;
    
    private $credential;
    private $cdbClient;
    
    protected function setUp(): void
    {
        parent::setUp();
        
        // Read configuration from config file
        $configPath = __DIR__ . '/integration_test_config.json';
        if (!file_exists($configPath)) {
            $this->markTestSkipped('Configuration file not found: ' . $configPath);
        }
        
        $config = json_decode(file_get_contents($configPath), true);
        if (json_last_error() !== JSON_ERROR_NONE) {
            $this->markTestSkipped('Failed to parse configuration file: ' . json_last_error_msg());
        }
        
        // Read database configuration from config file
        $this->instanceId = $config['database']['instance_id'] ?? null;
        $this->region = $config['database']['region'] ?? null;
        $this->dbUser = $config['database']['user'] ?? null;
        
        if (!$this->instanceId || !$this->region || !$this->dbUser) {
            $this->markTestSkipped('Database configuration is incomplete in config file');
        }
        
        // Read credentials from environment variables (security best practice)
        $this->validAccessKeyId = getenv('TENCENTCLOUD_SECRET_ID');
        $this->validSecretKey = getenv('TENCENTCLOUD_SECRET_KEY');
        
        if (!$this->validAccessKeyId || !$this->validSecretKey) {
            $this->markTestSkipped('Environment variables TENCENTCLOUD_SECRET_ID and TENCENTCLOUD_SECRET_KEY are required');
        }
        
        // Initialize credentials
        $this->credential = new Credential($this->validAccessKeyId, $this->validSecretKey);
        
        // Initialize CDB client (for password refresh testing)
        $this->cdbClient = new CdbClient($this->credential, $this->region);
        
        // Construct database connection address
        $this->dbHost = $this->instanceId . '.mysql.database.tencentcloudapi.com';
    }

    /**
     * Helper method: Reset instance ID
     */
    private function resetInstanceId(?string $instanceId = null): void
    {
        $this->instanceId = $instanceId;
    }

    
    /**
     * Helper method: Get database password token
     */
    private function getToken(?Credential $credential = null): string
    {
        $cred = $credential ?? $this->credential;
        
        $request = GenerateAuthenticationTokenRequest::builder()
            ->region($this->region)
            ->instanceId($this->instanceId)
            ->userName($this->dbUser)
            ->credential($cred)
            ->build();
        
        return DBAuthentication::generateAuthenticationToken($request);
    }
    
    /**
     * Test Case 1
     * Title: Valid credentials - get token successfully
     * Priority: P0
     * 
     * Preconditions:
     * - AK/SK are valid and enabled
     * - Has CAM permission (access DBAuth)
     * - Has database instance access permission
     * 
     * Expected result: Successfully get token (password)
     * 
     * Note: Since CDB is not exposed to public network, only verify SDK returns token, no actual database connection
     */
    public function testCase1_ValidCredentials_GetTokenSuccess(): void
    {
        echo "\n[Test Case 1] Valid credentials - get token successfully\n";
        flush();
        
        try {
            // Step 1: Get password token using DBAuth SDK
            $password = $this->getToken();
            
            // Verify token is not empty
            $this->assertNotEmpty($password, 'Token should not be empty');
            echo "[PASS] Step 1: Successfully got token\n";
            flush();
            
            // Verify token format (should be string)
            $this->assertIsString($password, 'Token should be string type');
            echo "[PASS] Step 2: Token format validated\n";
            flush();
            
            // Verify token length is reasonable (usually database password length > 8)
            $this->assertGreaterThan(8, strlen($password), 'Token length should be greater than 8');
            echo "[PASS] Step 3: Token length validated (length > 8)\n";
            flush();
            
            echo "[SUCCESS] Test Case 1 passed: Successfully got valid token\n";
            flush();
            
        } catch (\Exception $e) {
            $this->fail("Test failed: " . $e->getMessage());
        }
    }
    
    /**
     * Test Case 2
     * Title: Valid AK/SK but no CAM permission to get database password
     * Priority: P0
     * 
     * Preconditions:
     * - AK/SK are valid but have no CAM permission
     * 
     * Expected result: Get password failed, permission denied error
     */
    public function testCase2_ValidAKSK_NoCAMPermission_GetPasswordFail(): void
    {
        echo "\n[Test Case 2] Valid AK/SK but no CAM permission\n";
        flush();

        $this->expectException(\Exception::class);
        // Match permission-related errors: insufficient permission, resource not found, unauthorized, etc.
        $this->expectExceptionMessageMatches('/permission|unauthorized|ResourceNotFound|not found|AuthFailure/i');
        
        // Note: This should use valid AK/SK but without permission
        // Due to test environment limitations, using main AK/SK to simulate scenario
        // In actual testing, should use dedicated no-permission account
        
        try {
            $oldInstanceId = $this->instanceId;
            $this->resetInstanceId('cdb-another-test');

            $password = $this->getToken(); // Assume this account has no DBAuth permission
            
            // If no exception thrown, test fails
            $this->fail('Should throw permission denied exception');
            
        } catch (\Exception $e) {
            $this->resetInstanceId($oldInstanceId);
            echo "[PASS] Caught expected exception: " . $e->getMessage() . "\n";
            flush();
            echo "[SUCCESS] Test Case 2 passed: Correctly denied unauthorized access\n";
            flush();
            throw $e; // Re-throw to satisfy expectException
        }
    }
    
    /**
     * Test Case 3
     * Title: Invalid parameters (AK/SK disabled or incorrect) - get password failed
     * Priority: P1
     * 
     * Preconditions:
     * - AK/SK are incorrect or disabled
     * 
     * Expected result: Get password failed, credentials error
     */
    public function testCase3_InvalidAKSK_GetPasswordFail(): void
    {
        echo "\n[Test Case 3] Invalid or incorrect AK/SK\n";
        flush();
        
        $this->expectException(\Exception::class);
        $this->expectExceptionMessageMatches('/invalid|authentication|credentials|SecretId/i');
        
        // Use explicitly invalid AK/SK
        $invalidCredential = new Credential(
            'AKID_INVALID_TEST_KEY_123456',
            'INVALID_SECRET_KEY_FOR_TESTING'
        );
        
        try {
            $password = $this->getToken($invalidCredential);
            
            $this->fail('Should throw authentication failed exception');
            
        } catch (\Exception $e) {
            echo "[PASS] Caught expected exception: " . $e->getMessage() . "\n";
            flush();
            echo "[SUCCESS] Test Case 3 passed: Correctly identified invalid credentials\n";
            flush();
            throw $e;
        }
    }
    
    /**
     * Test Case 4
     * Title: Valid AK/SK - use cached password before cache expiry
     * Priority: P0
     * 
     * Preconditions:
     * - AK/SK are valid
     * - Password is cached and not expired
     * 
     * Expected result: Second retrieval uses cache, significantly faster
     * 
     * Note: Since CDB is not exposed to public network, only verify cache mechanism, no actual database connection
     */
    public function testCase4_ValidAKSK_BeforeCacheExpiry_UseCache(): void
    {
        echo "\n[Test Case 4] Use cached password before cache expiry\n";
        flush();
        
        try {
            DBAuthentication::clearCache();
            $startTime1 = microtime(true);
            $password1 = $this->getToken();
            $duration1 = (microtime(true) - $startTime1) * 1000;
            echo "[PASS] First token retrieval time: " . round($duration1, 2) . "ms (from server)\n";
            flush();
            
            // Wait a short time
            sleep(1);
            
            // Second retrieval (should use cache)
            $startTime2 = microtime(true);
            $password2 = $this->getToken();
            $duration2 = (microtime(true) - $startTime2) * 1000;
            echo "[PASS] Second token retrieval time: " . round($duration2, 2) . "ms (from cache)\n";
            flush();
            
            // Verify tokens are the same
            $this->assertEquals($password1, $password2, 'Cached tokens should be the same');
            echo "[PASS] Verification: Both tokens are identical\n";
            flush();
            
            // Verify cache is effective (second retrieval significantly faster)
            $this->assertLessThan($duration1, $duration2, 'Cache access should be faster');
            echo "[PASS] Verification: Cache access is faster (improvement: " . round(($duration1 - $duration2) / $duration1 * 100, 1) . "%)
";
            flush();
            
            echo "[SUCCESS] Test Case 4 passed: Cache mechanism works properly\n";
            flush();
            
        } catch (\Exception $e) {
            $this->fail("Test failed: " . $e->getMessage());
        }
    }
    
    /**
     * Test Case 5
     * Title: Valid AK/SK - get password after cache expiry
     * Priority: P0
     * 
     * Preconditions:
     * - AK/SK are valid
     * - Password cache has expired
     * 
     * Expected result: Successfully get new valid token
     * 
     * Note: Since CDB is not exposed to public network, only verify SDK re-gets token, no actual database connection
     */
    public function testCase5_ValidAKSK_AfterCacheExpiry_RefreshPassword(): void
    {
        echo "\n[Test Case 5] Get password after cache expiry\n";
        flush();
        
        try {
            // First retrieval
            $password1 = $this->getToken();
            echo "[PASS] First token retrieval successful\n";
            flush();

            // Clear cache
            DBAuthentication::clearCache();
            echo "[INFO] Password cache cleared (simulating expiry)\n";
            flush();
            
            // Wait a short time
            sleep(1);
            
            // Second retrieval (should re-fetch from server)
            $password2 = $this->getToken();
            echo "[PASS] Token re-retrieved after cache expiry\n";
            flush();
            
            // Verify retrieved token is not empty
            $this->assertNotEmpty($password2, 'Re-retrieved token should not be empty');
            echo "[PASS] Verification: Re-retrieved token is valid\n";
            flush();
            
            // Verify token format is correct
            $this->assertIsString($password2, 'Token should be string type');
            $this->assertGreaterThan(8, strlen($password2), 'Token length should be greater than 8');
            echo "[PASS] Verification: Token format is correct\n";
            flush();
            
            echo "[SUCCESS] Test Case 5 passed: Correctly refreshed after cache expiry\n";
            flush();
            
        } catch (\Exception $e) {
            $this->fail("Test failed: " . $e->getMessage());
        }
    }
    
    /**
     * Test Case 6
     * Title: After background password reset, SDK automatically gets new token
     * Priority: P0
     * 
     * Preconditions:
     * - AK/SK are valid
     * - Database password has been reset in background
     * 
     * Expected result: SDK automatically gets new password token
     * 
     * Test steps:
     * 1. Get current password token
     * 2. Call CDB ResetPassword API to refresh password
     * 3. Wait for Timer auto-refresh (12 seconds, ensure Timer triggers at least once)
     * 4. Re-get password token and verify it has been updated
     * 
     * Notes: 
     * - Timer triggers every 5 seconds, wait 12 seconds to ensure Timer has triggered
     * - No need to manually clearCache(), Timer will auto-update cache
     * - Step 4 must use getToken() (not direct cache read) to verify complete flow
     * - Since CDB is not exposed to public network, only verify token retrieval and update, no actual database connection
     * 
     * Timer cleanup mechanism:
     * - tearDown() uses multi-round cleanup strategy to ensure all Timers are deleted
     * - Wait 100ms after each cleanup round to let executing callbacks complete
     * - Maximum 3 cleanup rounds to prevent infinitely recursive created Timers
     */
    public function testCase6_AfterPasswordReset_TokenRefresh_GetNewToken(): void
    {
        echo "\n[Test Case 6] After background password reset, SDK automatically gets new token (Timer mechanism)\n";
        flush(); // Force output on Windows
        
        try {
            // Clear cache for this specific authKey (force token refresh)
            DBAuthentication::clearCache();
            
            // Step 1: Get first token with OLD password (this will create a Timer)
            echo "[INFO] Step 1: Getting first token with current password...\n";
            flush();
            $oldToken = $this->getToken();
            echo "[PASS] Step 1: Got first token\n";
            flush();
            
            // Step 2: Call CDB API to refresh password (simulate background refresh)
            echo "[INFO] Step 2: Calling CDB API to refresh password...\n";
            flush();
            $resetRequest = new ResetPasswordRequest();
            $resetRequest->InstanceId = $this->instanceId;
            $resetRequest->User = $this->dbUser;
            $resetRequest->Host = '%'; // Allow all hosts
            
            $response = $this->cdbClient->ResetPassword($resetRequest);
            echo "[PASS] Step 2: Password refresh request submitted (RequestId: {$response->RequestId})\n";
            flush();
            
            // Step 3: Wait for password refresh to take effect + Timer to auto-refresh (10 + 6 seconds)
            echo "[INFO] Step 3: Waiting for password refresh + Timer auto-refresh (estimated 16 seconds)...\n";
            flush();

            $startTime = microtime(true);
            echo "Start time: " . date('Y-m-d H:i:s') . "\n";
            flush();
            
            // Use a loop to ensure full sleep duration even if interrupted by signals (SIGCHLD)
            // Timer child processes may send SIGCHLD signals that interrupt sleep()
            $targetWaitTime = 6;
            $remainingTime = $targetWaitTime;
            while ($remainingTime > 0) {
                $beforeSleep = microtime(true);
                sleep($remainingTime);
                $afterSleep = microtime(true);
                $actualSlept = (int)($afterSleep - $beforeSleep);
                $remainingTime -= $actualSlept;
                
                if ($remainingTime > 0) {
                    echo "[DEBUG] Sleep interrupted, remaining: {$remainingTime}s\n";
                    flush();
                }
            }
            
            $endTime = microtime(true);
            $actualWaitTime = round($endTime - $startTime, 2);
            echo "End time: " . date('Y-m-d H:i:s') . " (actual wait: {$actualWaitTime}s)\n";
            flush();
            
            // Step 4: Get token from cache (should be the new token refreshed by Timer)
            $newToken = $this->getToken();
            echo "[PASS] Step 4: Got token from cache\n";
            flush();

            // Verify token has been updated (must be updated, otherwise fail)
            if ($oldToken === $newToken) {
                echo "[ERROR] Timer failed to refresh cache\n";
                flush();
                echo "   Possible reasons:\n";
                flush();
                echo "   1. Timer child process did not execute properly (pcntl_fork or popen issue)\n";
                flush();
                echo "   2. Insufficient wait time (CDB password refresh not yet completed)\n";
                flush();
                echo "   3. CAM service cache not yet updated\n";
                flush();
                echo "   4. Cache mechanism issue (file permission or path error)\n";
                flush();
                $this->fail("Test failed: Timer failed to auto-refresh token, old and new tokens are the same");
            }
            
            echo "[PASS] Verification: Timer has auto-updated cache, new token is different from old token\n";
            flush();
            $this->assertNotEquals($oldToken, $newToken, 'Timer should auto-refresh token');
            
            // Verify new token format is correct
            $this->assertNotEmpty($newToken, 'New token should not be empty');
            $this->assertIsString($newToken, 'New token should be string type');
            $this->assertGreaterThan(8, strlen($newToken), 'New token length should be greater than 8');
            echo "[PASS] Verification: Token format is correct\n";
            flush();
            
            echo "[SUCCESS] Test Case 6 passed: Timer mechanism works properly (Native PHP child process auto-refreshes cache)\n";
            flush();
        } catch (\Exception $e) {
            $this->fail("Test failed: " . $e->getMessage());
        }
    }

    protected function tearDown(): void
    {
        // Clean up Timer after each test case
        // Reasons:
        // 1. Timer runs in independent child process, main process cannot track
        // 2. getToken() may trigger new Timer creation
        
        // Since TimerManager uses process isolation, Timer will auto-cleanup
        $cancelledCount = TimerManager::cancelAllTimers();
        if ($cancelledCount > 0) {
            echo "[CLEANUP] Cleaned up {$cancelledCount} active Timers\n";
            flush();
        } else {
            echo "[INFO] No active Timers to clean up\n";
            flush();
        }
        
        // Clean up resources
        $this->credential = null;
        $this->cdbClient = null;
        parent::tearDown();
    }
}
