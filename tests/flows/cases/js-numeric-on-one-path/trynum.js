import { exec } from 'child_process';
import express from 'express';
const app = express();
app.get('/a', (req, res) => {
  let v = req.query.c;
  if (/^\d+$/.test(v)) { v = Number(v); }
  exec('kill ' + v);
});
