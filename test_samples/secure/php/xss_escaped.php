<?php
$q = $_GET['q'] ?? '';
echo '<p>' . htmlspecialchars($q, ENT_QUOTES, 'UTF-8') . '</p>';
