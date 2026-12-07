<?php
$payload = json_decode($_POST['payload'] ?? '[]', true, 512, JSON_THROW_ON_ERROR);
echo json_encode(['ok' => is_array($payload)]);
