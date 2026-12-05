const express = require('express');
const serialize = require('node-serialize');

const app = express();

app.post('/state', (req, res) => {
  const state = serialize.unserialize(req.body.state);
  res.json(state);
});
