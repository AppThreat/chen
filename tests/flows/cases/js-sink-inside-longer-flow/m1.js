import { exec, execSync } from 'child_process';
import express from 'express';
import knex from 'knex';
const db = knex({});
const app = express();
app.get('/a', (req, res) => {
  const out = execSync(req.query.c);
  res.send(out);
});
