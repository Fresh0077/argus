<?php
$raw = base64_decode($_COOKIE['state'] ?? '');
$state = unserialize($raw);
echo json_encode($state);
