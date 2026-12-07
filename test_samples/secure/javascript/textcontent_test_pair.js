const express = require('express');

const app = express();

app.get('/render', (req, res) => {
  const q = req.query.q;
  document.getElementById('out').textContent = q;
  res.send('ok');
});
