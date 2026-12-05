<?php
$payload = $_POST['payload'] ?? '';
$sig = $_POST['sig'] ?? '';
$expected = hash_hmac('sha256', $payload, getenv('APP_SECRET'));
if (!hash_equals($expected, $sig)) {
    http_response_code(400);
    exit;
}
$data = unserialize(base64_decode($payload));
echo json_encode($data);
