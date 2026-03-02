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

use TencentCloud\Common\Exception\TencentCloudSDKException;
use TencentCloud\DBAuth\Utils\Utils;
use Dataflow\AuthTokenInfo;

/**
 * Parser for decrypting and parsing authentication tokens.
 */
class AuthTokenParser
{
    /**
     * Parse and decrypt authentication token
     *
     * @param string $instanceId Database instance ID
     * @param string $region Region
     * @param string $userName Database username
     * @param string $token Encrypted token from CAM
     * @return AuthTokenInfo Parsed token info
     * @throws TencentCloudSDKException
     */
    public static function parseAuthToken(string $instanceId, string $region, string $userName, string $token): AuthTokenInfo
    {
        // Validate parameters
        if (Utils::isEmpty($instanceId) || Utils::isEmpty($region) || Utils::isEmpty($userName) || Utils::isEmpty($token)) {
            throw new TencentCloudSDKException(ErrorCodes::INVALIDPARAMETER_PARAMEMPTY, 'param empty');
        }

        // Generate seed key
        $seedKey = self::generateSeedKey($instanceId, $region, $userName);

        // Extract key and IV from seed key
        $key = substr($seedKey, 0, Constants::AES_KEY_LENGTH);
        $iv = substr($seedKey, Constants::SEED_KEY_IV_OFFSET, Constants::AES_IV_LENGTH);

        // Token format: HexHash(64 chars) + Base64(encrypted data)
        if (strlen($token) < Constants::SHA256_HEX_LENGTH) {
            throw new TencentCloudSDKException(ErrorCodes::INVALIDPARAMETER_AUTHTOKENILLEGAL, 'Token too short');
        }

        // Extract hex hash and Base64 encrypted data
        $expectedHash = substr($token, 0, Constants::SHA256_HEX_LENGTH);  // Hex string
        $encryptedDataBase64 = substr($token, Constants::SHA256_HEX_LENGTH);

        // Convert URL-safe Base64 to standard Base64 and decode
        $encryptedDataBase64 = Utils::urlSafeBase64ToStandard($encryptedDataBase64);
        $encryptedData = base64_decode($encryptedDataBase64);

        if ($encryptedData === false) {
            throw new TencentCloudSDKException(ErrorCodes::INVALIDPARAMETER_AUTHTOKENILLEGAL, 'Invalid token format');
        }

        // Decrypt the data
        $decryptedData = self::decrypt($encryptedData, $key, $iv);

        // Verify hash (both are hex strings)
        $actualHash = hash(Constants::SHA256, $decryptedData);
        // Convert both hashes to lowercase for case-insensitive comparison
        if (!hash_equals(strtolower($actualHash), strtolower($expectedHash))) {
            throw new TencentCloudSDKException(
                ErrorCodes::INVALIDPARAMETER_AUTHTOKENILLEGAL,
                'Token verification failed'
            );
        }

        // Skip first 4 bytes and parse protobuf
        if (strlen($decryptedData) < Constants::PROTOBUF_PREFIX_LENGTH) {
            throw new TencentCloudSDKException(ErrorCodes::INVALIDPARAMETER_AUTHTOKENILLEGAL, 'Decrypted data too short');
        }

        $protobufData = substr($decryptedData, Constants::PROTOBUF_PREFIX_LENGTH);

        // Parse protobuf message
        try {
            $authTokenInfo = new AuthTokenInfo();
            $authTokenInfo->mergeFromString($protobufData);
            return $authTokenInfo;
        } catch (\Exception $e) {
            throw new TencentCloudSDKException(
                ErrorCodes::INVALIDPARAMETER_AUTHTOKENILLEGAL,
                'Failed to parse token: ' . $e->getMessage()
            );
        }
    }

    /**
     * Generate seed key from instance info
     *
     * @param string $instanceId Database instance ID
     * @param string $region Region
     * @param string $userName Database username
     * @return string Seed key (64 characters)
     */
    private static function generateSeedKey(string $instanceId, string $region, string $userName): string
    {
        $input = $instanceId . Constants::DELIMITER . $region . Constants::DELIMITER . $userName;
        return hash(Constants::SHA256, $input);
    }

    /**
     * Decrypt data using AES-256-CBC
     *
     * @param string $encryptedData Encrypted data
     * @param string $key Encryption key
     * @param string $iv Initialization vector
     * @return string Decrypted data
     * @throws TencentCloudSDKException
     */
    private static function decrypt(string $encryptedData, string $key, string $iv): string
    {
        $decrypted = openssl_decrypt(
            $encryptedData,
            Constants::AES_CIPHER_METHOD,
            $key,
            OPENSSL_RAW_DATA,
            $iv
        );

        if ($decrypted === false) {
            throw new TencentCloudSDKException(
                ErrorCodes::INVALIDPARAMETER_AUTHTOKENILLEGAL,
                'Decryption failed'
            );
        }

        return $decrypted;
    }
}
