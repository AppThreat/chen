import { exec } from 'child_process';
import express from 'express';
const app = express();
app.get('/a', (req, res) => {
  const v = req.query.c;
  const id = req.query.n ? Number(v) : v;
  exec('kill ' + id);
});
