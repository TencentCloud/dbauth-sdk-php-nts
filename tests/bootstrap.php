<?php
/**
 * PHPUnit Bootstrap File
 * 
 * This file is loaded before running tests.
 * It sets up autoloading and initializes the test environment.
 */

// Require Composer autoloader
$autoloadFiles = [
    __DIR__ . '/../vendor/autoload.php',
    __DIR__ . '/../../vendor/autoload.php',
    __DIR__ . '/../../../vendor/autoload.php',
];

$autoloaderFound = false;
foreach ($autoloadFiles as $file) {
    if (file_exists($file)) {
        require_once $file;
        $autoloaderFound = true;
        break;
    }
}

if (!$autoloaderFound) {
    fwrite(
        STDERR,
        'You need to set up the project dependencies using Composer:' . PHP_EOL .
        '    composer install' . PHP_EOL
    );
    exit(1);
}

// Display Timer implementation info
echo "\nUsing native PHP Timer (pcntl_fork/popen) - No external dependencies required\n\n";
