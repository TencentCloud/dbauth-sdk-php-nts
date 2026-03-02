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

namespace TencentCloud\DBAuth\Internal;

use Exception;
use TencentCloud\Cam\V20190116\Models\BuildDataFlowAuthTokenResponse;
use TencentCloud\Common\Exception\TencentCloudSDKException;
use TencentCloud\Cam\V20190116\CamClient;
use TencentCloud\Cam\V20190116\Models\BuildDataFlowAuthTokenRequest;
use TencentCloud\DBAuth\Model\GenerateAuthenticationTokenRequest;
use TencentCloud\DBAuth\Utils\Utils;

/**
 * Signer for building and managing authentication tokens.
 */
class Signer
{
    /**
     * @var string Base64 encoded auth key
     */
    private string $authKey;

    /**
     * @var GenerateAuthenticationTokenRequest Request object
     */
    private GenerateAuthenticationTokenRequest $request;

    /**
     * Constructor
     *
     * @param GenerateAuthenticationTokenRequest $request Request object
     */
    public function __construct(GenerateAuthenticationTokenRequest $request)
    {
        $this->request = $request;
        $this->authKey = $this->generateAuthKey();
    }

    /**
     * Get auth key
     *
     * @return string
     */
    public function getAuthKey(): string
    {
        return $this->authKey;
    }

    /**
     * Build authentication token (similar to Java version)
     *
     * @return Token The authentication token
     * @throws TencentCloudSDKException
     */
    public function buildAuthToken(): Token
    {
        Logger::info("Building authentication token for instance: {$this->request->getInstanceId()}, user: {$this->request->getUserName()}");

        try {
            // 1. Request the authentication token
            $token = $this->getAuthToken();
            $dateTime = new \DateTime('@' . (int)($token->getExpires() / 1000));
            $dateTime->setTimezone(new \DateTimeZone('Asia/Shanghai'));
            $expiryDate = $dateTime->format('Y-m-d H:i:s');
            Logger::info("Successfully got the authentication token, expiry: {$expiryDate}, instance: {$this->request->getInstanceId()}");
            $this->setTokenAndUpdateTask($token);
            return $token;
        } catch (TencentCloudSDKException $e) {
            // 2. If the error code requires user notification, throw the exception
            if (ErrorCodeMatcher::isUserNotificationRequired($e->getErrorCode())) {
                throw $e;
            }

            // 3. If the token generation fails, use the fallback token
            return $this->handleFallback($e);
        } catch (Exception $e) {
            // 4. Handle other exceptions (network errors, decryption failures, etc.)
            Logger::error("Unexpected exception during token generation: " . get_class($e) . " - " . $e->getMessage());

            // 5. Wrap non-SDK exceptions and try fallback
            $wrappedException = new TencentCloudSDKException(
                ErrorCodes::INTERNAL_ERROR,
                "Unexpected error: " . $e->getMessage(),
                ""
            );
            return $this->handleFallback($wrappedException);
        }
    }


    /**
     * Handle fallback token logic
     *
     * @param TencentCloudSDKException $e The original exception
     * @return Token The fallback token
     * @throws TencentCloudSDKException If no fallback token is available
     */
    private function handleFallback(TencentCloudSDKException $e): Token
    {
        $fallbackToken = TokenCache::fallback($this->request);
        if ($fallbackToken !== null) {
            Logger::warning("Using the fallback token due to primary token generation failure");
            $this->setTokenAndUpdateTask($fallbackToken);
            return $fallbackToken;
        }

        // If there is no fallback token, throw the exception
        throw $e;
    }

    /**
     * Returns the authentication token (similar to Java version)
     *
     * @return Token The authentication token
     * @throws TencentCloudSDKException If there is an error during the token generation
     */
    public function getAuthToken(): Token
    {
        $requestId = "";
        try {
            $response = $this->requestAuthToken();
            $requestId = $response->RequestId ?? "";

            if ($response->Credentials === null) {
                Logger::error("Failed to request AuthToken, credentials is null, requestId: {$requestId}");
                throw new TencentCloudSDKException(
                    ErrorCodes::INTERNAL_ERROR,
                    "Failed to request AuthToken, credentials is null",
                    $requestId
                );
            }

            $tokenResponse = $response->Credentials;

            // Validate required fields
            if (!isset($tokenResponse->Token)) {
                Logger::error("Failed to request AuthToken, token field is missing, requestId: {$requestId}");
                throw new TencentCloudSDKException(
                    ErrorCodes::INTERNAL_ERROR,
                    "Failed to request AuthToken, token field is missing",
                    $requestId
                );
            }

            if (!isset($tokenResponse->CurrentTime) || !isset($tokenResponse->NextRotationTime)) {
                Logger::error("Failed to request AuthToken, time fields are missing, requestId: {$requestId}");
                throw new TencentCloudSDKException(
                    ErrorCodes::INTERNAL_ERROR,
                    "Failed to request AuthToken, time fields are missing",
                    $requestId
                );
            }

            // Decrypt the authToken
            $encAuthToken = $tokenResponse->Token;
            $authToken = $this->decryptAuthToken($encAuthToken);

            if (Utils::isEmpty($authToken)) {
                Logger::error("Failed to decrypt AuthToken, authToken is empty, requestId: {$requestId}");
                throw new TencentCloudSDKException(
                    ErrorCodes::INTERNAL_ERROR,
                    "Failed to decrypt AuthToken, authToken is empty",
                    $requestId
                );
            }

            $camServerTime = $tokenResponse->CurrentTime;
            $authTokenExpires = $tokenResponse->NextRotationTime;

            // Validate time values are numeric
            if (!is_numeric($camServerTime) || !is_numeric($authTokenExpires)) {
                Logger::error("Failed to parse AuthToken, invalid time values, requestId: {$requestId}");
                throw new TencentCloudSDKException(
                    ErrorCodes::INTERNAL_ERROR,
                    "Failed to parse AuthToken, invalid time values",
                    $requestId
                );
            }

            // Calculate the expiry time of the authToken
            $expiry = $this->expiry((int)$camServerTime, (int)$authTokenExpires);
            return new Token($authToken, $expiry);

        } catch (TencentCloudSDKException $e) {
            // Re-throw SDK exceptions to preserve error codes
            Logger::error("Failed to get AuthToken: " . $e->getMessage());
            throw $e;
        } catch (Exception $e) {
            // Wrap other exceptions
            $errorMsg = "Failed to get AuthToken: " . $e->getMessage();
            Logger::error($errorMsg);
            throw new TencentCloudSDKException(
                ErrorCodes::INTERNAL_ERROR,
                $errorMsg,
                $requestId
            );
        }
    }

    /**
     * Sets the authentication token and updates the token update task
     *
     * @param Token $token The authentication token
     * @return void
     * @throws Exception
     */
    public function setTokenAndUpdateTask(Token $token): void
    {
        TokenCache::setAuthToken($this->authKey, $token);
        $this->updateAuthTokenTask($token->getExpires());
    }

    /**
     * Decrypt the authentication token
     *
     * @param string $encAuthToken The encrypted authentication token
     * @return string The decrypted authentication token
     * @throws TencentCloudSDKException If there is an error during the decryption
     */
    private function decryptAuthToken(string $encAuthToken): string
    {
        $tokenInfo = AuthTokenParser::parseAuthToken(
            $this->request->getInstanceId(),
            $this->request->getRegion(),
            $this->request->getUserName(),
            $encAuthToken
        );
        return $tokenInfo->getPassword();
    }

    /**
     * Calculate the expiry time of the authentication token
     *
     * @param int $camServerTime The current time of the CAM server
     * @param int $authTokenExpires The expiration time of the authentication token
     * @return int The expiry time of the authentication token
     */
    private function expiry(int $camServerTime, int $authTokenExpires): int
    {
        $currentTimeMillis = Utils::getCurrentTimeMillis();

        // If token is already expired or invalid, use default update interval
        if ($authTokenExpires <= $camServerTime) {
            Logger::warning("AuthToken expiry time is invalid or already expired, using default interval");
            return $currentTimeMillis + Constants::TOKEN_UPDATE_INTERVAL;
        }

        // Calculate remaining time in milliseconds
        $remainingTimeMs = ($authTokenExpires - $camServerTime);

        return $currentTimeMillis + $remainingTimeMs;
    }

    /**
     * Updates the authentication token task (similar to Java version)
     *
     * @param int $authTokenExpiry The expiry time of the authentication token
     * @return void
     * @throws Exception
     */
    public function updateAuthTokenTask(int $authTokenExpiry): void
    {
        // Calculate the remaining time before the token expires
        $remainingTimeBeforeExpiry = $authTokenExpiry - Utils::getCurrentTimeMillis();
        // Get the delay for the next token update
        $delayForNextTokenUpdate = $this->getDelayForNextTokenUpdate($remainingTimeBeforeExpiry);

        Logger::debug("Scheduling next token key update in {$delayForNextTokenUpdate} ms");

        $taskParams = $this->buildTaskParams($authTokenExpiry);
        TimerManager::saveTimer($this->authKey, $delayForNextTokenUpdate,  $taskParams);
    }

    /**
     * Returns the delay for the next token update (similar to Java version)
     *
     * @param int $remainingTimeBeforeExpiry The remaining time before the token expires
     * @return int The delay for the next token update
     */
    private function getDelayForNextTokenUpdate(int $remainingTimeBeforeExpiry): int
    {
        return min($remainingTimeBeforeExpiry, Constants::TOKEN_UPDATE_INTERVAL);
    }

    /**
     * Build task parameters for timer execution
     *
     * Note: Sensitive credentials (secretId, secretKey, token) are encrypted before being
     * included in the task parameters. The encryption uses AES-256-GCM with a derived key
     * based on process-specific information.
     *
     * @param int $authTokenExpiry The expiry time of the authentication token
     * @return array The task parameters
     * @throws Exception
     */
    private function buildTaskParams(int $authTokenExpiry): array
    {
        $clientProfile = $this->request->getClientProfile();
        
        // Encrypt each credential field separately
        return [
            'authKey' => $this->authKey,
            'region' => $this->request->getRegion(),
            'instanceId' => $this->request->getInstanceId(),
            'userName' => $this->request->getUserName(),
            'secretId' => $this->encryptCredentials($this->request->getCredential()->getSecretId()),
            'secretKey' => $this->encryptCredentials($this->request->getCredential()->getSecretKey()),
            'authTokenExpiry' => $authTokenExpiry,
            // Only serialize clientProfile if it's not null
            'clientProfile' => $clientProfile !== null ? serialize($clientProfile) : null
        ];
    }

    /**
     * Encrypt a single credential field using AES-256-GCM
     *
     * @param string $data The data to encrypt
     * @return string Base64 encoded encrypted data (nonce + tag + ciphertext)
     * @throws Exception If encryption fails
     */
    private function encryptCredentials(string $data): string
    {
        $key = $this->deriveEncryptionKey();
        $nonce = random_bytes(12);  // GCM recommended nonce size
        $tag = '';
        
        $ciphertext = openssl_encrypt(
            $data,
            'aes-256-gcm',
            $key,
            OPENSSL_RAW_DATA,
            $nonce,
            $tag
        );
        
        if ($ciphertext === false) {
            throw new Exception('Failed to encrypt credentials');
        }
        
        // Return nonce + tag + ciphertext as base64
        return base64_encode($nonce . $tag . $ciphertext);
    }

    /**
     * Derive encryption key from process-specific information
     *
     * Uses HKDF to derive a 32-byte key from multiple factors including:
     * - Current user name (cross-platform)
     * - Hostname
     * - SDK directory path
     *
     * @return string 32-byte encryption key
     */
    private function deriveEncryptionKey(): string
    {
        // Note: Do NOT use getmypid() or $_SERVER['SCRIPT_FILENAME'] here
        // - getmypid(): parent and child processes have different PIDs
        // - SCRIPT_FILENAME: different for parent (phpunit) and child (TimerWorker.php)
        // Use only stable factors that are identical across parent and child processes
        
        $factors = [
            get_current_user(),  // Cross-platform: returns current process owner's username
            php_uname('n'),      // Hostname
            __DIR__,             // SDK directory path
        ];
        
        // Use HKDF to derive key
        return hash_hkdf('sha256', implode('|', $factors), 32, 'dbauth-credential-encryption');
    }

    /**
     * Requests an authentication token from the server (similar to Java version)
     *
     * @return BuildDataFlowAuthTokenResponse An object containing the response with the authentication token and its expiry time
     * @throws TencentCloudSDKException
     */
    private function requestAuthToken(): BuildDataFlowAuthTokenResponse
    {
        $req = new BuildDataFlowAuthTokenRequest();
        $req->ResourceId = $this->request->getInstanceId();
        $req->ResourceRegion = $this->request->getRegion();
        $req->ResourceAccount = $this->request->getUserName();

        $client = $this->createCamClientWithTimeout();

        $lastException = null;
        for ($i = 0; $i < Constants::MAX_RETRY_COUNT; $i++) {
            try {
                return $client->BuildDataFlowAuthToken($req);
            } catch (TencentCloudSDKException $e) {
                $lastException = $e;
                Logger::error("Failed to request AuthToken, attempt " . ($i + 1) . "/" . Constants::MAX_RETRY_COUNT . ", error: " . $e->__toString());

                // Break immediately if user notification is required (no retry)
                if (ErrorCodeMatcher::isUserNotificationRequired($e->getErrorCode())) {
                    break;
                }

                // Add retry delay
                usleep(Constants::RETRY_DELAY_MICROSECONDS);
            } catch (Exception $e) {
                Logger::error("Failed to request AuthToken, attempt " . ($i + 1) . "/" . Constants::MAX_RETRY_COUNT . ", error: " . $e->__toString());
                $lastException = new TencentCloudSDKException(
                    ErrorCodes::INTERNAL_ERROR,
                    "Failed to request AuthToken, error: " . $e->getMessage(),
                    ""
                );

                // Add retry delay
                usleep(Constants::RETRY_DELAY_MICROSECONDS);
            }
        }

        // This should never be null, but add defensive check
        if ($lastException === null) {
            $lastException = new TencentCloudSDKException(
                ErrorCodes::INTERNAL_ERROR,
                "Failed to request AuthToken after " . Constants::MAX_RETRY_COUNT . " attempts",
                ""
            );
        }

        throw $lastException;
    }

    /**
     * Create CAM client with timeout settings
     *
     * @return CamClient
     */
    private function createCamClientWithTimeout(): CamClient
    {
        $clientProfile = $this->request->getClientProfile();

        if ($clientProfile !== null) {
            $client = new CamClient(
                $this->request->getCredential(),
                $this->request->getRegion(),
                $clientProfile
            );
        } else {
            $client = new CamClient(
                $this->request->getCredential(),
                $this->request->getRegion()
            );
            $httpProfile = $client->getClientProfile()->getHttpProfile();
            // Check if timeout methods exist (for compatibility with different SDK versions)
            // SDK default timeout is 0 (no timeout), we set it to 30 seconds
            if (method_exists($httpProfile, 'setWriteTimeout')) {
                $httpProfile->setWriteTimeout(Constants::HTTP_TIMEOUT);
            }
            if (method_exists($httpProfile, 'setReadTimeout')) {
                $httpProfile->setReadTimeout(Constants::HTTP_TIMEOUT);
            }
        }

        return $client;
    }

    /**
     * Generate auth key
     *
     * @return string Base64 encoded auth key
     */
    private function generateAuthKey(): string
    {
        $key = $this->request->getRegion() . Constants::DELIMITER .
            $this->request->getInstanceId() . Constants::DELIMITER .
            $this->request->getUserName() . Constants::DELIMITER .
            $this->request->getCredential()->getSecretId();

        return base64_encode($key);
    }
}
