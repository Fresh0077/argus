<?php
$secret = getenv('APP_SECRET');
if (!$secret) {
    http_response_code(500);
    exit;
}
$payload = $_POST['payload'] ?? '';
$sig = $_POST['sig'] ?? '';
$expected = hash_hmac('sha256', $payload, $secret);
if (!hash_equals($expected, $sig)) {
    http_response_code(403);
    exit;
}
$data = unserialize(base64_decode($payload));
echo json_encode($data);
