import { exec } from 'child_process';
import express from 'express';
const app = express();
app.get('/a', (req, res) => {
  let v = req.query.c;
  for (let i = 0; i < req.query.n; i++) { v = parseInt(v, 10); }
  exec('kill ' + v);
});
