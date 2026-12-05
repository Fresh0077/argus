<?php
$q = $_GET['q'] ?? '';
header('Content-Type: application/json; charset=utf-8');
echo json_encode(['query' => $q]);
