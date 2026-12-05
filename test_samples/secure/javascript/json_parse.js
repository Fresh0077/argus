const express = require('express');

const app = express();

app.post('/state', (req, res) => {
  const state = JSON.parse(req.body.state);
  res.json(state);
});
