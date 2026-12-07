<?php
$pdo = new PDO('sqlite::memory:');
$id = $_GET['id'] ?? '';
$statement = $pdo->prepare('SELECT * FROM users WHERE id = ?');
$statement->execute([$id]);
echo json_encode($statement->fetchAll());
