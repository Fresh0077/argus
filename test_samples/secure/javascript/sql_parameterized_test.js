const express = require('express');
const Database = require('better-sqlite3');

const app = express();
const db = new Database('demo.db');

app.get('/users', (req, res) => {
  const id = req.query.id;
  const statement = db.prepare('SELECT * FROM users WHERE id = ?');
  res.json(statement.all(id));
});
