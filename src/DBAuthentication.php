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

namespace TencentCloud\DBAuth;

use Exception;
use TencentCloud\Common\Exception\TencentCloudSDKException;
use TencentCloud\DBAuth\Internal\ErrorCodes;
use TencentCloud\DBAuth\Model\GenerateAuthenticationTokenRequest;
use TencentCloud\DBAuth\Internal\Signer;
use TencentCloud\DBAuth\Internal\TokenCache;
use TencentCloud\DBAuth\Internal\ErrorCodeMatcher;
use TencentCloud\DBAuth\Internal\Logger;
use TencentCloud\DBAuth\Internal\SharedMemoryCache;
use TencentCloud\DBAuth\Utils\Utils;


class DBAuthentication
{
    /**
     * Generate authentication token for database access
     *
     * This method will:
     * 1. Check if a valid cached token exists
     * 2. If token is valid and not expired, return it immediately
     * 3. If token is expired or doesn't exist, request a new token from CAM
     * 4. Cache the new token for future use
     * 5. Handle errors with fallback mechanism
     *
     * @param GenerateAuthenticationTokenRequest $request Request object containing credentials and database info
     * @return string Authentication token (database password)
     * @throws TencentCloudSDKException If token generation fails and requires user notification
     */
    public static function generateAuthenticationToken(GenerateAuthenticationTokenRequest $request): string
    {
        // Validate request parameters
        if ($request === null) {
            throw new TencentCloudSDKException(
                ErrorCodes::INVALIDPARAMETER_PARAMERROR,
                'The token request is invalid.'
            );
        }

        // Create signer
        $signer = new Signer($request);
        $authKey = $signer->getAuthKey();

        // Try to get cached token
        $cachedToken = TokenCache::getAuthToken($authKey);
        
        if ($cachedToken !== null) {
            $currentTime = Utils::getCurrentTimeMillis();
            
            // Check if token is still valid
            if (!$cachedToken->isExpired($currentTime)) {
                Logger::info("Using cached authentication token");
                return $cachedToken->getAuthToken();
            }
        }

        // Token expired or not exists, build new token
        try {
            $newToken = $signer->buildAuthToken();
            return $newToken->getAuthToken();

        } catch (TencentCloudSDKException $e) {
            Logger::error("Error occurred while generating authentication token: " . $e->getMessage() . ", ErrorCode: " . $e->getErrorCode());

            // If user notification is required, throw exception
            if (ErrorCodeMatcher::isUserNotificationRequired($e->getErrorCode())) {
                throw $e;
            }

            // Otherwise, try to use old cached token if available
            if ($cachedToken !== null) {
                Logger::info("Using fallback cached authentication token");
                return $cachedToken->getAuthToken();
            }

            // No fallback available, throw exception
            throw $e;
        } catch (Exception $e) {
            Logger::error("Unexpected error occurred while generating authentication token", ['exception' => $e->getMessage()]);

            // Try to use old cached token if available
            if ($cachedToken !== null) {
                Logger::info("Using cached authentication token");
                return $cachedToken->getAuthToken();
            }

            // No token available, wrap and throw as TencentCloudSDKException
            throw new TencentCloudSDKException(
                ErrorCodes::INTERNAL_ERROR,
                'Unexpected error: ' . $e->getMessage()
            );
        }
    }

    /**
     * Clear cached token for a specific request
     *
     * @return void
     */
    public static function clearCache(): void
    {
        SharedMemoryCache::cleanupAll();
    }
}
