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

/**
 * Constants used throughout the DBAuth SDK.
 */
class Constants
{
    /**
     * Delimiter for constructing auth keys
     */
    const DELIMITER = '_';

    /**
     * Input path directory for fallback password files
     */
    const INPUT_PATH_DIR = '.com.tencentcloudapi/tencentcloud-dbauth-sdk-php-nts/input/';

    /**
     * Maximum delay time (24 hours in milliseconds)
     */
    const MAX_DELAY = 24 * 60 * 60 * 1000;

    /**
     * CAM service endpoint
     */
    const CAM_ENDPOINT = 'cam.tencentcloudapi.com';

    /**
     * SHA256 algorithm name
     */
    const SHA256 = 'sha256';

    /**
     * Maximum password file size in bytes
     */
    const MAX_PASSWORD_SIZE = 200;

    /**
     * Token update interval (5 seconds in milliseconds)
     */
    const TOKEN_UPDATE_INTERVAL = 5000;

    /**
     * Maximum retry count for API requests
     */
    const MAX_RETRY_COUNT = 3;

    /**
     * Retry delay in microseconds (100ms)
     */
    const RETRY_DELAY_MICROSECONDS = 100000;

    /**
     * HTTP timeout in seconds
     */
    const HTTP_TIMEOUT = 30;

    // File permissions
    /**
     * Directory permission: Owner: rwx, Group: ---, Others: ---
     */
    const DIR_PERMISSION = 0700;

    /**
     * File permission: Owner: rw-, Group: ---, Others: ---
     */
    const FILE_PERMISSION = 0600;

    /**
     * Exit code: SDK error (e.g., TencentCloudSDKException)
     */
    const EXIT_SDK_ERROR = 5;

    // AES encryption constants
    /**
     * AES-256 key length (32 bytes)
     */
    const AES_KEY_LENGTH = 32;

    /**
     * AES IV length (16 bytes)
     */
    const AES_IV_LENGTH = 16;

    /**
     * Seed key IV offset (skip character at index 32)
     */
    const SEED_KEY_IV_OFFSET = 33;

    /**
     * SHA256 hex string length (64 characters)
     */
    const SHA256_HEX_LENGTH = 64;

    /**
     * Protobuf data prefix length (4 bytes)
     */
    const PROTOBUF_PREFIX_LENGTH = 4;

    /**
     * AES cipher method
     */
    const AES_CIPHER_METHOD = 'AES-256-CBC';
}
