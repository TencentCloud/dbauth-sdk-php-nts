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

namespace TencentCloud\DBAuth\Tests;

use PHPUnit\Framework\TestCase;
use TencentCloud\DBAuth\Internal\ErrorCodeMatcher;

/**
 * Unit tests for ErrorCodeMatcher
 *
 * This test suite matches the Go version's error_code_matcher_test.go
 * Tests error code validation and user notification requirements
 */
class ErrorCodeMatcherTest extends TestCase
{
    /**
     * Test AuthFailure error code (standard case)
     * Go equivalent: TestIsUserNotificationRequired_AuthFailureError
     */
    public function testIsUserNotificationRequired_AuthFailureError()
    {
        $errorCode = "AuthFailure.InvalidSecretId";
        $this->assertTrue(
            ErrorCodeMatcher::isUserNotificationRequired($errorCode),
            "AuthFailure.InvalidSecretId should require user notification"
        );
    }

    /**
     * Test AuthFailure error code (lowercase)
     * Go equivalent: TestIsUserNotificationRequired_AuthFailureError_Lower
     */
    public function testIsUserNotificationRequired_AuthFailureError_Lower()
    {
        $errorCode = "authFailure.invalidSecretId";
        $this->assertTrue(
            ErrorCodeMatcher::isUserNotificationRequired($errorCode),
            "authFailure.invalidSecretId (lowercase) should require user notification"
        );
    }

    /**
     * Test ResourceNotFound.DataFlowAuthClose error code (standard case)
     * Go equivalent: TestIsUserNotificationRequired_ResourceNotFoundError
     */
    public function testIsUserNotificationRequired_ResourceNotFoundError()
    {
        $errorCode = "ResourceNotFound.DataFlowAuthClose";
        $this->assertTrue(
            ErrorCodeMatcher::isUserNotificationRequired($errorCode),
            "ResourceNotFound.DataFlowAuthClose should require user notification"
        );
    }

    /**
     * Test ResourceNotFound.DataFlowAuthClose error code (lowercase)
     * Go equivalent: TestIsUserNotificationRequired_ResourceNotFoundError_Lower
     */
    public function testIsUserNotificationRequired_ResourceNotFoundError_Lower()
    {
        $errorCode = "resourceNotFound.dataFlowAuthClose";
        $this->assertTrue(
            ErrorCodeMatcher::isUserNotificationRequired($errorCode),
            "resourceNotFound.dataFlowAuthClose (lowercase) should require user notification"
        );
    }

    /**
     * Test non-AuthFailure error code
     * Go equivalent: TestIsUserNotificationRequired_NonAuthFailureError
     */
    public function testIsUserNotificationRequired_NonAuthFailureError()
    {
        $errorCode = "InvalidParameter";
        $this->assertFalse(
            ErrorCodeMatcher::isUserNotificationRequired($errorCode),
            "InvalidParameter should NOT require user notification"
        );
    }

    /**
     * Test empty error code
     * Go equivalent: TestIsUserNotificationRequired_EmptyErrorCode
     */
    public function testIsUserNotificationRequired_EmptyErrorCode()
    {
        $errorCode = "";
        $this->assertFalse(
            ErrorCodeMatcher::isUserNotificationRequired($errorCode),
            "Empty error code should NOT require user notification"
        );
    }

    /**
     * Test null error code
     * Go equivalent: TestIsUserNotificationRequired_NilError
     */
    public function testIsUserNotificationRequired_NullError()
    {
        $errorCode = null;
        $this->assertFalse(
            ErrorCodeMatcher::isUserNotificationRequired($errorCode),
            "Null error code should NOT require user notification"
        );
    }

    /**
     * Test various AuthFailure prefixes
     * Additional test for comprehensive coverage
     */
    public function testIsUserNotificationRequired_VariousAuthFailures()
    {
        $authFailureCodes = [
            "AuthFailure.SignatureExpire",
            "AuthFailure.SecretIdNotFound",
            "AuthFailure.SignatureFailure",
            "AuthFailure.TokenFailure",
            "authfailure.unauthorized", // lowercase
            "AUTHFAILURE.INVALIDTOKEN", // uppercase
        ];

        foreach ($authFailureCodes as $code) {
            $this->assertTrue(
                ErrorCodeMatcher::isUserNotificationRequired($code),
                "Error code '{$code}' should require user notification"
            );
        }
    }

    /**
     * Test various non-notification-required error codes
     * Additional test for comprehensive coverage
     */
    public function testIsUserNotificationRequired_NonNotificationErrors()
    {
        $nonNotificationCodes = [
            "InternalError",
            "InvalidParameter.SecretIdInvalid",
            "LimitExceeded",
            "RequestLimitExceeded",
            "ResourceInUse",
            "ResourceNotFound.InstanceNotFound",
            "UnauthorizedOperation",
        ];

        foreach ($nonNotificationCodes as $code) {
            $this->assertFalse(
                ErrorCodeMatcher::isUserNotificationRequired($code),
                "Error code '{$code}' should NOT require user notification"
            );
        }
    }

    /**
     * Test case sensitivity for ResourceNotFound.DataFlowAuthClose
     * Additional test for comprehensive coverage
     */
    public function testIsUserNotificationRequired_CaseSensitivity()
    {
        $variations = [
            "ResourceNotFound.DataFlowAuthClose",
            "resourcenotfound.dataflowauthclose",
            "RESOURCENOTFOUND.DATAFLOWAUTHCLOSE",
            "resourceNotFound.dataFlowAuthClose",
        ];

        foreach ($variations as $code) {
            $this->assertTrue(
                ErrorCodeMatcher::isUserNotificationRequired($code),
                "Error code '{$code}' should require user notification (case-insensitive)"
            );
        }
    }
}
