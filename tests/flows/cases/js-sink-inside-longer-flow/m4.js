import { exec, execSync } from 'child_process';
import express from 'express';
import knex from 'knex';
const db = knex({});
const app = express();
app.get('/a', (req, res) => {
  const out = eval(req.body.code);
  res.send(out);
});
