<?php
$data = $_POST['state'] ?? '';
$state = unserialize($data);
echo json_encode($state);
