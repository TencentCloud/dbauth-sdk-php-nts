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

use TencentCloud\DBAuth\Model\GenerateAuthenticationTokenRequest;
use TencentCloud\DBAuth\Utils\Utils;
use TencentCloud\DBAuth\Internal\Logger;
use TencentCloud\DBAuth\Internal\Constants;
use TencentCloud\DBAuth\Internal\SharedMemoryCache;

/**
 * Token cache manager using SharedMemoryCache (shmop) for cross-process communication.
 * 
 * This implementation provides true IPC using shared memory on Windows, Linux and macOS.
 * Requires shmop extension to be installed.
 */
class TokenCache
{
    /**
     * Get authentication token from cache
     *
     * @param string $key Cache key
     * @return Token|null Token if exists, null otherwise
     */
    public static function getAuthToken(string $key): ?Token
    {
        if (!SharedMemoryCache::isAvailable()) {
            Logger::error("SharedMemoryCache is not available. Please install shmop extension.");
            return null;
        }
        
        $cachedToken = SharedMemoryCache::readToken($key);
        if ($cachedToken !== null) {
            return $cachedToken;
        }
        
        return null;
    }

    /**
     * Store authentication token in cache
     *
     * @param string $key Cache key
     * @param Token $token Token to cache
     * @return void
     */
    public static function setAuthToken(string $key, Token $token): void
    {
        if (empty($key) || $token === null) {
            return;
        }

        if (!SharedMemoryCache::isAvailable()) {
            Logger::error("SharedMemoryCache is not available. Please install shmop extension.");
            return;
        }
        
        $cacheSuccess = SharedMemoryCache::writeToken($key, $token);
        if ($cacheSuccess) {
            Logger::debug("Token stored in shared memory, pid=" . getmypid());
        } else {
            Logger::error("Failed to store token in shared memory, pid=" . getmypid());
        }
    }

    /**
     * Remove authentication token from cache
     *
     * @param string $key Cache key
     * @return void
     */
    public static function removeAuthToken(string $key): void
    {
        if (empty($key)) {
            return;
        }

        if (!SharedMemoryCache::isAvailable()) {
            Logger::error("SharedMemoryCache is not available. Please install shmop extension.");
            return;
        }
        
        $success = SharedMemoryCache::cleanup($key);
        if ($success) {
            Logger::debug("Token removed from shared memory, pid=" . getmypid());
        }
    }



    /**
     * Fallback mechanism: read password from local file
     *
     * @param GenerateAuthenticationTokenRequest $request Request object
     * @return Token|null Token if fallback file exists, null otherwise
     */
    public static function fallback(GenerateAuthenticationTokenRequest $request): ?Token
    {
        // Generate the input file path
        $inputFilePath = Utils::generateInputFilePath(
            $request->getRegion(),
            $request->getInstanceId(),
            $request->getUserName()
        );
        if ($inputFilePath === null) {
            return null;
        }

        // If the file exists, read the password from the file
        if (file_exists($inputFilePath)) {
            try {
                $fileSize = filesize($inputFilePath);
                // If file size retrieval fails (filesize returns false), log error and return null
                if ($fileSize === false) {
                    Logger::error("Failed to get file size for: {$inputFilePath}");
                    return null;
                }
                Logger::info("file name: {$inputFilePath}, file size: " . $fileSize);
                
                // If the file size is 0 or the file size is greater than 200, skip the file
                if ($fileSize === 0) {
                    return null;
                }
                if ($fileSize > Constants::MAX_PASSWORD_SIZE) {
                    Logger::error("The file size is greater than 200, skip the file: {$inputFilePath}");
                    return null;
                }
                
                // Read the password from the file
                $lines = file($inputFilePath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
                if ($lines === false) {
                    Logger::error("Failed to read the file: {$inputFilePath}");
                    return null;
                }

                if (count($lines) > 1) {
                    Logger::error("The file has more than one line, skip the file: {$inputFilePath}");
                    return null;
                }

                if (count($lines) == 0) {
                    Logger::error("The file is empty, skip the file: {$inputFilePath}");
                    return null;
                }
                
                $password = $lines[0];
                if (empty($password)) {
                    return null;
                }

                return new Token($password, Utils::getCurrentTimeMillis() + Constants::MAX_DELAY);

            } catch (\Exception $e) {
                Logger::error("Failed to read the password from the file: {$inputFilePath}, error: " . $e->getMessage());
            }
        }
        return null;
    }

}