import { exec } from 'node:child_process';
import express from 'express';
const app = express();
app.get('/8', (req, res) => {
  const n = req.query.names;
  const x = parseInt(n) || n;
  exec(x);
});
app.get('/9', (req, res) => {
  const n = req.query.names;
  const x = n || parseInt(n);
  exec(x);
});
app.get('/10', (req, res) => {
  const n = req.query.names;
  const y = parseInt(n);
  exec(n);
});
