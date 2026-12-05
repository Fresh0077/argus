<?php
$id = $_GET['id'] ?? '';
$sql = "SELECT * FROM users WHERE id = " . $id;
$result = mysqli_query($conn, $sql);
echo json_encode(mysqli_fetch_all($result));
