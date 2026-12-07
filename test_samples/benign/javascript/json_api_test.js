const express = require('express');

const app = express();

app.get('/api/items', (req, res) => {
  res.json({ page: req.query.page ?? '1', items: [] });
});
