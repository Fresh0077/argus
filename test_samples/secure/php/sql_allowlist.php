<?php
$columns = ['name' => 'name', 'created' => 'created_at'];
$sort = $_GET['sort'] ?? 'name';
$column = $columns[$sort] ?? 'name';
$stmt = $pdo->query("SELECT * FROM users ORDER BY {$column}");
echo json_encode($stmt->fetchAll());
