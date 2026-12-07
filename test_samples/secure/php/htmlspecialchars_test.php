<?php
$q = $_GET['q'] ?? '';
echo htmlspecialchars($q, ENT_QUOTES, 'UTF-8');
