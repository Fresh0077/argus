<?php
$data = $_POST['state'] ?? '';
$state = json_decode($data, true);
echo json_encode($state);
