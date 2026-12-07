<?php
$id = $_GET['id'] ?? '';
$sql = sprintf("SELECT * FROM users WHERE id = %s", $id);
$result = mysqli_query($conn, $sql);
echo json_encode(mysqli_fetch_all($result));
