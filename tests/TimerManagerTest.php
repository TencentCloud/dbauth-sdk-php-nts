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
use TencentCloud\DBAuth\Internal\TimerManager;
use TencentCloud\DBAuth\Internal\Constants;

/**
 * Unit tests for TimerManager (Pure PHP Implementation)
 * 
 * This test suite validates the pure PHP timer implementation
 * Tests timer creation, validation, and basic functionality
 * 
 * NOTE: New implementation uses process isolation (pcntl_fork/popen)
 * No external dependencies (Swoole/Laravel) required
 */
class TimerManagerTest extends TestCase
{
    /**
     * Helper method to create valid task parameters for testing
     *
     * @return array Complete task parameters required by TimerManager
     */
    private function createValidTaskParams(): array
    {
        return [
            'secretId' => 'test_secret_id',
            'secretKey' => 'test_secret_key',
            'region' => 'ap-guangzhou',
            'instanceId' => 'test_instance_id',
            'userName' => 'test_user',
            'authKey' => 'test_auth_key',
            'authTokenExpiry' => 3600,
        ];
    }

    protected function setUp(): void
    {
        // Clear all timers before each test
        TimerManager::cancelAllTimers();
        
        // Clear the global stop flag to allow new timers to be created
        \TencentCloud\DBAuth\Internal\SharedMemoryCache::cleanup('timer_stop_flag');
    }

    protected function tearDown(): void
    {
        // Clear all timers after each test
        TimerManager::cancelAllTimers();
    }

    /**
     * Test saving timer with valid key and delay
     * Go equivalent: TestSaveTimer_ValidKeyAndDelay
     *
     * NOTE: Timer execution is asynchronous in separate process,
     * so we only verify timer creation, not callback execution.
     * We use a very short delay (1ms) to minimize process overhead.
     */
    public function testSaveTimer_ValidKeyAndDelay()
    {
        $dummyCallback = function() {
            // This won't be executed in tests (process isolation)
        };

        // Use very short delay (1ms) to avoid creating long-running processes
        $taskParams = $this->createValidTaskParams();
        $timerId = TimerManager::saveTimer("validKey", 1, $taskParams);
        
        $this->assertEquals("validKey", $timerId, "Timer should return authKey as ID");
        
        // Give child process a moment to start and exit
        usleep(50000); // 50ms should be enough for 1ms timer
    }

    /**
     * Test saving timer with empty key
     * Go equivalent: TestSaveTimer_EmptyKey
     */
    public function testSaveTimer_EmptyKey()
    {
        $taskParams = $this->createValidTaskParams();
        $timerId = TimerManager::saveTimer("", 100, $taskParams);
        
        $this->assertNull($timerId, "Timer should not be created with empty key");
    }

    /**
     * Test saving timer with negative delay
     * Go equivalent: TestSaveTimer_NegativeDelay
     */
    public function testSaveTimer_NegativeDelay()
    {
        $taskParams = $this->createValidTaskParams();
        $timerId = TimerManager::saveTimer("validKey", -100, $taskParams);
        
        $this->assertNull($timerId, "Timer should not be created with negative delay");
    }

    /**
     * Test saving timer with zero delay
     * Go equivalent: TestSaveTimer_ZeroDelay
     */
    public function testSaveTimer_ZeroDelay()
    {
        $taskParams = $this->createValidTaskParams();
        $timerId = TimerManager::saveTimer("validKey", 0, $taskParams);
        
        $this->assertNull($timerId, "Timer should not be created with zero delay");
    }

    /**
     * Test saving timer with delay exceeding max delay
     * Go equivalent: TestSaveTimer_DelayExceedsMaxDelay
     */
    public function testSaveTimer_DelayExceedsMaxDelay()
    {
        $taskParams = $this->createValidTaskParams();
        $timerId = TimerManager::saveTimer("validKey", Constants::MAX_DELAY + 1, $taskParams);
        
        $this->assertNull($timerId, "Timer should not be created when delay exceeds MAX_DELAY");
    }

    /**
     * Test overwriting existing timer
     * Go equivalent: TestSaveTimer_OverwriteExistingTimer
     *
     * NOTE: In pure PHP implementation, timers cannot be truly overwritten
     * because they run in separate processes. This test verifies that
     * saveTimer can be called multiple times with the same key.
     * We use very short delays to minimize test time.
     */
    public function testSaveTimer_OverwriteExistingTimer()
    {
        $taskParams = $this->createValidTaskParams();

        // Save first timer (1ms)
        $timerId1 = TimerManager::saveTimer("validKey", 1, $taskParams);
        $this->assertEquals("validKey", $timerId1, "First timer should be created");

        // Overwrite with second timer (1ms)
        $timerId2 = TimerManager::saveTimer("validKey", 1, $taskParams);
        $this->assertEquals("validKey", $timerId2, "Second timer should be created");
        
        // Both return the same ID (authKey) since that's what we use as identifier
        $this->assertEquals($timerId1, $timerId2, "Timer IDs should be the same (authKey)");
        
        // Give processes time to complete
        usleep(50000); // 50ms
    }

    /**
     * Test canceling timer
     *
     * NOTE: Pure PHP implementation now supports cancellation via:
     * 1. Clearing APCu cache (cooperative cancellation)
     * 2. Terminating process (pcntl only)
     */
    public function testCancelTimer()
    {
        $taskParams = $this->createValidTaskParams();

        // Use 1000ms (1 second) delay to ensure timer is created and can be cancelled
        // before it executes. This avoids race conditions on Windows where process
        // startup is slower and very short delays (1ms) may cause timing issues.
        TimerManager::saveTimer("cancelKey", 1000, $taskParams);
        
        // Give Windows process time to start and write timer state
        usleep(100000); // 100ms

        $cancelled = TimerManager::cancelTimer("cancelKey");
        $this->assertTrue($cancelled, "Timer should be cancelled successfully");
        
        // Give process time to complete cleanup
        usleep(50000); // 50ms
    }

    /**
     * Test canceling non-existent timer
     */
    public function testCancelTimer_NonExistent()
    {
        $cancelled = TimerManager::cancelTimer("nonExistentKey");
        $this->assertFalse($cancelled, "Canceling non-existent timer should return false");
    }

    /**
     * Test canceling all timers
     *
     * NOTE: Pure PHP implementation now supports cancellation via:
     * 1. Clearing APCu cache (cooperative cancellation)
     * 2. Terminating processes (pcntl only)
     */
    public function testCancelAllTimers()
    {
        $taskParams = $this->createValidTaskParams();

        // Use 1000ms (1 second) delay to ensure timers are created and can be cancelled
        // before they execute. This avoids race conditions on Windows.
        TimerManager::saveTimer("key1", 1000, $taskParams);
        TimerManager::saveTimer("key2", 1000, $taskParams);
        TimerManager::saveTimer("key3", 1000, $taskParams);
        
        // Give Windows processes time to start and write timer states
        usleep(100000); // 100ms

        $cancelledCount = TimerManager::cancelAllTimers();
        $this->assertGreaterThan(0, $cancelledCount, "Should cancel at least one timer");
        
        // Give processes time to complete cleanup
        usleep(50000); // 50ms
    }

    /**
     * Test timer creation returns correct ID format
     * We use a short delay to minimize overhead.
     */
    public function testSaveTimer_ReturnsAuthKey()
    {
        $taskParams = $this->createValidTaskParams();

        $authKey = "test_auth_key_123";
        $timerId = TimerManager::saveTimer($authKey, 1, $taskParams);
        
        $this->assertEquals($authKey, $timerId, "Timer should return authKey as ID");
        $this->assertIsString($timerId, "Timer ID should be a string");
        
        // Give process time to complete
        usleep(50000); // 50ms
    }
}

