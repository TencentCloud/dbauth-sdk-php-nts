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
use RuntimeException;
use TencentCloud\DBAuth\Internal\SharedMemoryCache;



/**
 * Timer Manager for managing token refresh timers
 * 
 * Pure PHP implementation using process isolation for asynchronous timer functionality.
 * 
 * Implementation:
 * - Uses proc_open for cross-platform process isolation
 * - Uses SharedMemoryCache (shmop) for cross-process communication
 */
class TimerManager
{
    /**
     * Shared memory cache key prefix for storing timer IDs
     */
    private const TIMER_KEY_PREFIX = 'timer_state_';

    /**
     * Random bytes length for generating unique timer IDs
     */
    private const TIMER_ID_RANDOM_BYTES = 16;

    /**
     * Exit status code for successful process termination
     */
    private const EXIT_SUCCESS = 0;

    /**
     * Exit status code for failed process termination
     */
    private const EXIT_FAILURE = 1;

    /**
     * Milliseconds to seconds conversion factor
     */
    private const MS_TO_SECONDS = 1000;

    /**
     * Timer ID prefix for generating unique timer identifiers
     */
    private const TIMER_ID_PREFIX = 'timer_';

    /**
     * @var array Active timer tracking (authKey => timer ID mapping)
     * 
     * Scope: Parent process only
     * - This static variable is NOT shared across processes
     * - Used to track active timers for cleanup purposes
     * - Stores timer ID (string) for each authKey
     */
    private static $activeTimers = [];

    /**
     * Save a timer for the given auth key
     *
     * Creates a one-time timer that executes the callback after the specified delay.
     * The callback runs in a separate process (like Golang goroutine).
     *
     * @param string $authKey Auth key (unique identifier for the timer)
     * @param int $delayMs Delay in milliseconds
     * @param array $callbackData Optional data for Windows proc_open mode (to avoid Closure serialization)
     * @return string|null Timer ID (authKey) or null if validation fails
     * @throws Exception If random_bytes() fails (PHP 7.4+) or RandomException (PHP 8.2+)
     */
    public static function saveTimer(string $authKey, int $delayMs,  array $callbackData = []): ?string
    {
        // check required parameters
        $requiredKeys = ['secretId', 'secretKey', 'region', 'instanceId', 'userName', 'authKey', 'authTokenExpiry'];
        foreach ($requiredKeys as $key) {
            if (!isset($callbackData[$key])) {
                Logger::error("Missing required parameter: {$key}");
                return null;
            }
        }

        if (!SharedMemoryCache::isAvailable()) {
            Logger::error("SharedMemoryCache is not available. Please install shmop extension.");
            return null;
        }
        
        if (empty($authKey) || $delayMs <= 0 || $delayMs > Constants::MAX_DELAY) {
            Logger::error("saveTimer failed: invalid parameters (delay={$delayMs}ms)");
            return null;
        }

        // Convert milliseconds to seconds
        $delaySeconds = (int)($delayMs / self::MS_TO_SECONDS);

        // Generate a unique timer ID
        $timerId = self::TIMER_ID_PREFIX . bin2hex(random_bytes(self::TIMER_ID_RANDOM_BYTES));
        
        // Store the new timerId in shared memory (this will invalidate any existing timer with same authKey)
        $timerKey = self::TIMER_KEY_PREFIX . $authKey;
        $writeResult = SharedMemoryCache::writeTimerState($timerKey, $timerId);
        if ($writeResult === false) {
            Logger::error("Failed to write timer state to shared memory for authKey: {$authKey}");
            return null;
        }

        try {
            // Dispatch timer task to background process using popen (cross-platform)
            self::dispatchWithPopen($authKey, $delaySeconds, $callbackData, $timerId, $timerKey);
            return $authKey;
        } catch (Exception $e) {
            Logger::error("Failed to create timer: " . $e->getMessage());
            return null;
        }
    }

    /**
     * Cancel timer for the given auth key
     * 
     * Cancels a timer by removing its timerId from shared memory.
     * The running thread will detect this and exit via cooperative cancellation.
     *
     * @param string $authKey Auth key
     * @return bool True if timer was found and cancelled, false otherwise
     */
    public static function cancelTimer(string $authKey): bool
    {
        if (empty($authKey)) {
            return false;
        }
        
        $timerKey = self::TIMER_KEY_PREFIX . $authKey;
        $timerId = SharedMemoryCache::readTimerState($timerKey);
        
        if ($timerId !== null) {
            // Clean up timer state (timer_state_$authKey)
            SharedMemoryCache::cleanup($timerKey);
            
            // Clean up token cache ($authKey)
            SharedMemoryCache::cleanup($authKey);
            
            // Clean up active timer reference to prevent memory leak
            unset(self::$activeTimers[$authKey]);
            Logger::debug("Timer cancelled: timerId={$timerId}");
            return true;
        }
        
        Logger::debug("Timer not found for cancellation");
        return false;
    }

    /**
     * Cancel all timers
     * 
     * Cleans up all timer-related shared memory segments:
     * 1. Token cache ($authKey)
     * 2. Timer state (timer_state_$authKey)
     * 
     * Child processes will detect the cancellation through shared memory and exit automatically.
     *
     * @return int Number of timers canceled (based on active timers tracking)
     */
    public static function cancelAllTimers(): int
    {
        if (!SharedMemoryCache::isAvailable()) {
            Logger::error("SharedMemoryCache is not available. Please install shmop extension.");
            return 0;
        }
        
        $cancelledCount = count(self::$activeTimers);
        
        // Clean up all timer-related shared memory segments
        foreach (self::$activeTimers as $authKey => $pid) {
            // 1. Clean up timer state (timer_state_$authKey)
            $timerKey = self::TIMER_KEY_PREFIX . $authKey;
            SharedMemoryCache::cleanup($timerKey);
            
            // 2. Clean up token cache ($authKey)
            SharedMemoryCache::cleanup($authKey);
        }
        
        // Clean up all active timer references to prevent memory leak
        self::$activeTimers = [];
        Logger::debug("Cancelled {$cancelledCount} timers and cleaned up shared memory");
        return $cancelledCount;
    }


    /**
     * Dispatch timer using proc_open (cross-platform)
     *
     * Creates a background PHP process that:
     * 1. Sleeps for the specified delay
     * 2. Executes the callback
     * 3. Cleans up
     *
     * NOTE: Closures cannot be serialized for cross-process communication.
     * Solution: Pass callback data to external TimerWorker.php script.
     *
     * @param string $authKey Auth key
     * @param int $delaySeconds Delay in seconds
     * @param array $callbackData Serializable data to recreate callback logic
     * @param string $timerId
     * @param string $timerKey Shared memory cache key for this timer
     * @return void
     */
    private static function dispatchWithPopen(string $authKey, int $delaySeconds,  array $callbackData = [], string $timerId = '', string $timerKey = ''): void
    {
        // Get path to timer worker script
        $workerScript = __DIR__ . DIRECTORY_SEPARATOR . 'TimerWorker.php';
        
        if (!file_exists($workerScript)) {
            $errorMsg = "Timer worker script not found: {$workerScript}";
            Logger::error($errorMsg);
            throw new RuntimeException($errorMsg);
        }
        
        // Add timerId and timerKey to callback data for cooperative cancellation
        $callbackData['timerId'] = $timerId;
        $callbackData['timerKey'] = $timerKey;
        
        // Prepare callback data as base64 encoded JSON
        $jsonData = json_encode($callbackData, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($jsonData === false) {
            $errorMsg = "Failed to encode callback data to JSON: " . json_last_error_msg();
            Logger::error($errorMsg);
            throw new RuntimeException($errorMsg);
        }
        
        $callbackDataBase64 = base64_encode($jsonData);
        
        // Execute timer worker script in background
        $result = self::executeWorkerScript($workerScript, $authKey, $delaySeconds, $callbackDataBase64);
        
        if ($result === self::EXIT_SUCCESS) {
            self::$activeTimers[$authKey] = $timerId;
            Logger::debug("Timer dispatched successfully: timerId={$timerId}, delay={$delaySeconds}s");
        } else {
            Logger::error("Timer dispatch failed: timerId={$timerId}, delay={$delaySeconds}s, result={$result}");
        }
    }



    /**
     * Execute timer worker script in background
     * 
     * Uses proc_open() to avoid shell parsing and ensure complete process independence.
     * Child process inherits parent's stdout/stderr, allowing both to output to same console.
     * Parent process returns immediately without waiting for child to finish.
     * 
     * @param string $workerScript Path to timer_worker.php
     * @param string $authKey Authentication key
     * @param int $delaySeconds Delay in seconds
     * @param string $callbackDataBase64 Base64 encoded callback data
     * @return int Execution status (EXIT_SUCCESS on success, non-zero on failure)
     */
    private static function executeWorkerScript(string $workerScript, string $authKey, int $delaySeconds, string $callbackDataBase64): int
    {
        // Build command arguments (no shell escaping needed with proc_open)
        $phpPath = PHP_BINARY;
        $command = [$phpPath, $workerScript, $authKey, (string)$delaySeconds, $callbackDataBase64];

        // Configure process descriptors to inherit parent's stdout/stderr
        $nullDevice = (PHP_OS_FAMILY === 'Windows') ? 'NUL' : '/dev/null';
        
        $descriptors = [
            0 => ['file', $nullDevice, 'r'],      // stdin (redirected to null)
            1 => ['file', 'php://stdout', 'w'],   // stdout (inherit parent's stdout)
            2 => ['file', 'php://stderr', 'w'],   // stderr (inherit parent's stderr)
        ];

        // Start the process without shell interpretation
        // proc_open with array command bypasses shell, preventing command injection
        $pipes = [];
        $process = proc_open($command, $descriptors, $pipes);
        
        if (!is_resource($process)) {
            Logger::error("Failed to execute timer worker script: proc_open failed");
            return self::EXIT_FAILURE;
        }

        // Close any pipes (should be empty since we're using file descriptors)
        foreach ($pipes as $pipe) {
            if (is_resource($pipe)) {
                fclose($pipe);
            }
        }

        // Don't wait for child process - let it run independently in background
        // Child process will output to same console as parent
        // Note: We don't call proc_close() here to avoid blocking
        
        // Return success status (EXIT_SUCCESS = 0)
        return self::EXIT_SUCCESS;
    }
}
